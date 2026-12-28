package io.mazewall.portal.internal

import io.mazewall.portal.PortalInstanceMode
import io.mazewall.portal.PortalNativeImageSpec
import io.mazewall.portal.PortalNativeLibrarySpec
import io.mazewall.portal.PortalRestartBudget
import io.mazewall.portal.PortalScratchPolicy
import io.mazewall.portal.PortalWorkerLogSink
import io.mazewall.portal.spi.PortalGrantIssuer
import io.mazewall.portal.spi.RawPortalLaunchSpec
import io.mazewall.portal.spi.RuntimePortalLaunchSpec
import io.mazewall.portal.wire.PortalReplyBudget

internal data class PortalBrokerPolicy(
    val instanceMode: PortalInstanceMode = PortalInstanceMode.STATELESS,
    val restartBudget: PortalRestartBudget? = null,
    val requestBytes: PortalRequestByteBudget.Group = PortalRequestByteBudget().group(),
    val audit: PortalAuditMonitor? = null,
    val grantIssuer: PortalGrantIssuer? = null,
    val replyBytes: PortalReplyBudget.Group = PortalReplyBudget().group(),
    val rawLaunch: RawPortalLaunchSpec? = null,
    val runtimeLaunch: RuntimePortalLaunchSpec? = null,
    val scratchPolicy: PortalScratchPolicy = PortalScratchPolicy.Disabled,
    val logSink: PortalWorkerLogSink? = null,
    val nativeImage: PortalNativeImageSpec? = null,
    val nativeLibrary: PortalNativeLibrarySpec? = null,
) {
    fun validateLaunchPolicy(
        hasWorkerLaunch: Boolean,
        hasIsolatedEndpoint: Boolean,
        isStrictLaunch: Boolean,
        hasScopedGrantRoots: Boolean,
    ) {
        require(nativeImage == null || nativeLibrary == null) {
            "portal cannot combine PortalNativeImageSpec with PortalNativeLibrarySpec"
        }
        if (nativeImage != null) {
            require(rawLaunch == null && runtimeLaunch == null) {
                "native image portal cannot be combined with raw or runtime JVM launch"
            }
            require(!hasWorkerLaunch) { "native image portal cannot be combined with codegen worker launch" }
            require(!hasIsolatedEndpoint) { "native image portal does not support isolated launcher endpoints" }
            require(isStrictLaunch) { "native image portal requires strict launch profile" }
            require(!hasScopedGrantRoots) { "native image portal does not support service-scoped grant roots" }
            return
        }
        val label =
            when {
                rawLaunch != null -> {
                    require(runtimeLaunch == null) { "raw portal cannot be combined with runtime portal launch" }
                    "raw portal"
                }
                runtimeLaunch != null -> "runtime portal"
                else -> return
            }
        require(!hasWorkerLaunch) { "$label cannot be combined with codegen worker launch" }
        require(!hasIsolatedEndpoint) { "$label does not support isolated launcher endpoints" }
        require(isStrictLaunch) { "$label requires strict launch profile" }
        requireNotNull(grantIssuer) { "$label requires a dedicated grant issuer" }
        require(!hasScopedGrantRoots) { "$label does not support service-scoped grant roots" }
    }
}

internal enum class RestartCrashKind {
    BOOT,
    CALL,
}

internal sealed interface RestartCircuitPhase {
    data object Closed : RestartCircuitPhase

    data class Backoff(
        val untilNanos: Long,
    ) : RestartCircuitPhase

    data class Cooldown(
        val untilNanos: Long,
    ) : RestartCircuitPhase

    data class HalfOpen(
        val probeInFlight: Boolean,
    ) : RestartCircuitPhase
}

internal class ReplacementState {
    var budgetState = RestartBudgetState()
    var lastSpawnWasProbe = false
    var cooldownUntilNanos: Long? = null
}

internal data class RestartBudgetState(
    val bootAttempts: List<Long> = emptyList(),
    val callAttempts: List<Long> = emptyList(),
    val tenantCallAttempts: Map<String, List<Long>> = emptyMap(),
    val consecutiveFailures: Int = 0,
    val phase: RestartCircuitPhase = RestartCircuitPhase.Closed,
)

internal sealed interface RestartBudgetDecision {
    data class Allowed(
        val attempts: List<Long>,
        val isHalfOpenProbe: Boolean = false,
    ) : RestartBudgetDecision

    data class CooldownUntil(
        val untilNanos: Long,
    ) : RestartBudgetDecision

    data object Exhausted : RestartBudgetDecision
}

internal data class RestartBudgetStep(
    val state: RestartBudgetState,
    val decision: RestartBudgetDecision,
)

internal object RestartBudgetWindow {
    fun request(
        budget: PortalRestartBudget,
        attempts: List<Long>,
        nowNanos: Long,
    ): RestartBudgetDecision {
        if (budget.maxRestarts == 0) return RestartBudgetDecision.Exhausted
        val inWindow = attempts.dropWhile { nowNanos - it >= budget.windowNanos }
        return if (inWindow.size < budget.maxRestarts) {
            RestartBudgetDecision.Allowed(inWindow + nowNanos)
        } else {
            val expiring = inWindow[inWindow.size - budget.maxRestarts]
            RestartBudgetDecision.CooldownUntil(expiring + budget.windowNanos)
        }
    }

    fun request(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        kind: RestartCrashKind,
        nowNanos: Long,
        tenantId: String? = null,
        jitterSample: Double = 0.5,
    ): RestartBudgetStep {
        val maxForKind = when (kind) {
            RestartCrashKind.BOOT -> budget.maxBootRestarts
            RestartCrashKind.CALL -> budget.maxCallRestarts
        }
        if (maxForKind == 0) {
            return RestartBudgetStep(state, RestartBudgetDecision.Exhausted)
        }
        return when (val phase = state.phase) {
            is RestartCircuitPhase.HalfOpen -> handleHalfOpen(budget, state, phase, nowNanos)
            is RestartCircuitPhase.Cooldown -> handleCooldown(state, phase, nowNanos)
            is RestartCircuitPhase.Backoff -> handleBackoff(budget, state, phase, kind, maxForKind, nowNanos, tenantId, jitterSample)
            RestartCircuitPhase.Closed -> handleClosed(budget, state, kind, maxForKind, nowNanos, tenantId, jitterSample)
        }
    }

    fun onWorkerReady(state: RestartBudgetState): RestartBudgetState =
        state.copy(
            consecutiveFailures = 0,
            phase = RestartCircuitPhase.Closed,
        )

    fun onProbeFailed(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        nowNanos: Long,
        jitterSample: Double = 0.5,
    ): RestartBudgetState {
        val nextFailures = state.consecutiveFailures + 1
        val backoffNanos = computeBackoffNanos(budget, nextFailures, jitterSample)
        val cooldownDuration = if (backoffNanos > 0L) backoffNanos else budget.windowNanos
        return state.copy(
            consecutiveFailures = nextFailures,
            phase = RestartCircuitPhase.Cooldown(nowNanos + cooldownDuration),
        )
    }

    internal fun computeBackoffNanos(
        budget: PortalRestartBudget,
        failureCount: Int,
        jitterSample: Double,
    ): Long {
        if (budget.initialBackoffNanos <= 0L || failureCount <= 0) return 0L
        val shift = (failureCount - 1).coerceAtMost(Long.SIZE_BITS - 2)
        val raw =
            if (shift == 0) {
                budget.initialBackoffNanos
            } else {
                val multiplier = 1L shl shift
                if (budget.initialBackoffNanos > budget.maxBackoffNanos / multiplier) {
                    budget.maxBackoffNanos
                } else {
                    (budget.initialBackoffNanos * multiplier).coerceAtMost(budget.maxBackoffNanos)
                }
            }
        val clampedSample = jitterSample.coerceIn(0.0, 1.0)
        val rawDouble = raw.toDouble()
        val jitterDelta = rawDouble * budget.jitterRatio * (clampedSample * 2.0 - 1.0)
        val adjusted = (rawDouble + jitterDelta).coerceIn(1.0, budget.maxBackoffNanos.toDouble())
        return adjusted.toLong()
    }

    private fun handleHalfOpen(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        phase: RestartCircuitPhase.HalfOpen,
        nowNanos: Long,
    ): RestartBudgetStep {
        if (phase.probeInFlight) {
            val waitNanos = budget.maxBackoffNanos.takeIf { it > 0L } ?: budget.windowNanos
            return RestartBudgetStep(state, RestartBudgetDecision.CooldownUntil(nowNanos + waitNanos))
        }
        val probing = state.copy(phase = RestartCircuitPhase.HalfOpen(probeInFlight = true))
        return RestartBudgetStep(probing, RestartBudgetDecision.Allowed(state.bootAttempts, isHalfOpenProbe = true))
    }

    private fun handleCooldown(
        state: RestartBudgetState,
        phase: RestartCircuitPhase.Cooldown,
        nowNanos: Long,
    ): RestartBudgetStep {
        if (nowNanos - phase.untilNanos < 0L) {
            return RestartBudgetStep(state, RestartBudgetDecision.CooldownUntil(phase.untilNanos))
        }
        val probing = state.copy(phase = RestartCircuitPhase.HalfOpen(probeInFlight = true))
        return RestartBudgetStep(probing, RestartBudgetDecision.Allowed(state.bootAttempts, isHalfOpenProbe = true))
    }

    private fun handleBackoff(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        phase: RestartCircuitPhase.Backoff,
        kind: RestartCrashKind,
        maxForKind: Int,
        nowNanos: Long,
        tenantId: String?,
        jitterSample: Double,
    ): RestartBudgetStep {
        if (nowNanos - phase.untilNanos < 0L) {
            return RestartBudgetStep(state, RestartBudgetDecision.CooldownUntil(phase.untilNanos))
        }
        return handleClosed(budget, state.copy(phase = RestartCircuitPhase.Closed), kind, maxForKind, nowNanos, tenantId, jitterSample)
    }

    private fun handleClosed(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        kind: RestartCrashKind,
        maxForKind: Int,
        nowNanos: Long,
        tenantId: String?,
        jitterSample: Double,
    ): RestartBudgetStep {
        val attempts =
            when {
                kind == RestartCrashKind.BOOT -> state.bootAttempts
                tenantId != null -> state.tenantCallAttempts[tenantId].orEmpty()
                else -> state.callAttempts
            }
        val inWindow = attempts.dropWhile { nowNanos - it >= budget.windowNanos }
        if (inWindow.size < maxForKind) {
            val updatedAttempts = inWindow + nowNanos
            val nextFailures = state.consecutiveFailures + 1
            val backoffNanos = computeBackoffNanos(budget, nextFailures, jitterSample)
            val nextState =
                updateAttempts(state, kind, tenantId, updatedAttempts).copy(
                    consecutiveFailures = nextFailures,
                    phase = if (backoffNanos > 0L) RestartCircuitPhase.Backoff(nowNanos + backoffNanos) else RestartCircuitPhase.Closed,
                )
            return RestartBudgetStep(nextState, RestartBudgetDecision.Allowed(updatedAttempts))
        }
        val expiring = inWindow[inWindow.size - maxForKind]
        val windowCooldownUntil = expiring + budget.windowNanos
        val nextFailures = state.consecutiveFailures + 1
        val backoffNanos = computeBackoffNanos(budget, nextFailures, jitterSample)
        val cooldownUntil =
            if (backoffNanos > 0L && (nowNanos + backoffNanos) - windowCooldownUntil > 0L) {
                nowNanos + backoffNanos
            } else {
                windowCooldownUntil
            }
        val cooled =
            updateAttempts(state, kind, tenantId, inWindow).copy(
                consecutiveFailures = nextFailures,
                phase = RestartCircuitPhase.Cooldown(cooldownUntil),
            )
        return RestartBudgetStep(cooled, RestartBudgetDecision.CooldownUntil(cooldownUntil))
    }

    private fun updateAttempts(
        state: RestartBudgetState,
        kind: RestartCrashKind,
        tenantId: String?,
        updated: List<Long>,
    ): RestartBudgetState =
        when {
            kind == RestartCrashKind.BOOT -> state.copy(bootAttempts = updated)
            tenantId != null -> state.copy(tenantCallAttempts = state.tenantCallAttempts + (tenantId to updated))
            else -> state.copy(callAttempts = updated)
        }
}
