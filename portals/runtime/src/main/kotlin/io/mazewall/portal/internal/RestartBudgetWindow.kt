package io.mazewall.portal.internal

import io.mazewall.portal.PortalContainmentPolicy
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
import java.util.Collections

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
    val containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    val additionalJdkModules: Set<String> = emptySet(),
) {
    fun validateLaunchPolicy(
        hasWorkerLaunch: Boolean,
        hasIsolatedEndpoint: Boolean,
        isStrictLaunch: Boolean,
        hasScopedGrantRoots: Boolean,
        hasSealedSpawner: Boolean = false,
        hasCgroup: Boolean = false,
        hasGrantRoots: Boolean = false,
        hasOpenFileLimit: Boolean = false,
    ) {
        PortalContainmentPolicy.requireAllowed(containmentPolicy)
        check(PortalWorkerModulePath.validateAdditionalJdkModules(additionalJdkModules).size == additionalJdkModules.size)
        validateContainmentPolicyCompatibility(
            hasIsolatedEndpoint = hasIsolatedEndpoint,
            hasSealedSpawner = hasSealedSpawner,
            hasCgroup = hasCgroup,
            hasGrantRoots = hasGrantRoots,
            hasOpenFileLimit = hasOpenFileLimit,
        )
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

    private fun validateContainmentPolicyCompatibility(
        hasIsolatedEndpoint: Boolean,
        hasSealedSpawner: Boolean,
        hasCgroup: Boolean,
        hasGrantRoots: Boolean,
        hasOpenFileLimit: Boolean,
    ) {
        when (containmentPolicy) {
            PortalContainmentPolicy.LinuxKernelStrict -> Unit
            PortalContainmentPolicy.LinuxContainerSeccompOnly -> {
                require(nativeImage == null) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalNativeImageSpec"
                }
                require(nativeLibrary == null) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalNativeLibrarySpec"
                }
                require(audit == null) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalDenialObservation"
                }
                require(scratchPolicy is PortalScratchPolicy.Disabled) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support ephemeral scratch directories"
                }
                require(!hasIsolatedEndpoint) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalLaunchProfile.isolated"
                }
                require(!hasSealedSpawner) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalSealedSpawner"
                }
            }
            PortalContainmentPolicy.CrossPlatformDevOnly -> {
                require(!hasGrantRoots) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support Capability.ReadFd or non-empty PortalGrantRoots"
                }
                require(nativeImage == null) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalNativeImageSpec"
                }
                require(nativeLibrary == null) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalNativeLibrarySpec"
                }
                require(audit == null) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalDenialObservation"
                }
                require(scratchPolicy is PortalScratchPolicy.Disabled) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support ephemeral scratch directories"
                }
                require(!hasIsolatedEndpoint) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalLaunchProfile.isolated"
                }
                require(!hasSealedSpawner) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalSealedSpawner"
                }
                require(!hasCgroup) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support Linux cgroups"
                }
                require(!hasOpenFileLimit) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support RLIMIT_NOFILE worker resource limits"
                }
            }
        }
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

internal sealed interface ReplacementReservation {
    data class Reserved(
        val isProbe: Boolean,
    ) : ReplacementReservation

    data class Cooldown(
        val untilNanos: Long,
        val delayNanos: Long,
    ) : ReplacementReservation

    data object Exhausted : ReplacementReservation

    data object Skip : ReplacementReservation
}

internal sealed interface SpawnFailureAction {
    data object None : SpawnFailureAction

    data class EnterCooldown(
        val untilNanos: Long,
        val delayNanos: Long,
        val tenantId: String?,
        val crashKind: RestartCrashKind,
    ) : SpawnFailureAction

    data class StopAdmission(
        val reason: String,
    ) : SpawnFailureAction
}

internal class ReplacementState {
    var budgetState = RestartBudgetState()
    var cooldownUntilNanos: Long? = null
    val scheduledTenantCooldowns = LinkedHashMap<String, Long>()

    fun reserveAttemptLocked(
        budget: PortalRestartBudget,
        tenantId: String?,
        crashKind: RestartCrashKind,
        nowNanos: Long,
    ): ReplacementReservation {
        val step = RestartBudgetWindow.request(budget, budgetState, crashKind, nowNanos, tenantId = tenantId)
        budgetState = step.state
        return when (val decision = step.decision) {
            is RestartBudgetDecision.Allowed -> {
                clearCooldownMarkerLocked(tenantId, crashKind)
                ReplacementReservation.Reserved(isProbe = decision.isHalfOpenProbe)
            }
            is RestartBudgetDecision.CooldownUntil ->
                ReplacementReservation.Cooldown(decision.untilNanos, (decision.untilNanos - nowNanos).coerceAtLeast(1L))
            RestartBudgetDecision.Exhausted -> ReplacementReservation.Exhausted
        }
    }

    fun recordSpawnFailureLocked(
        budget: PortalRestartBudget,
        depleted: Boolean,
        tenantId: String?,
        crashKind: RestartCrashKind,
        nowNanos: Long,
        reason: String,
    ): SpawnFailureAction {
        val bootStep = RestartBudgetWindow.request(budget, budgetState, RestartCrashKind.BOOT, nowNanos)
        budgetState = bootStep.state
        return when (val decision = bootStep.decision) {
            is RestartBudgetDecision.CooldownUntil ->
                SpawnFailureAction.EnterCooldown(
                    decision.untilNanos,
                    (decision.untilNanos - nowNanos).coerceAtLeast(1L),
                    tenantId = null,
                    crashKind = RestartCrashKind.BOOT,
                )
            RestartBudgetDecision.Exhausted ->
                if (depleted) SpawnFailureAction.StopAdmission("Portal worker restart budget exhausted") else SpawnFailureAction.None
            is RestartBudgetDecision.Allowed ->
                handleAllowedBootFailureLocked(budget, decision, depleted, tenantId, crashKind, nowNanos, reason)
        }
    }

    fun recordProbeFailureLocked(
        budget: PortalRestartBudget,
        probeTenantId: String?,
        nowNanos: Long,
    ): Long {
        val updated = RestartBudgetWindow.onProbeFailed(budget, budgetState, nowNanos, tenantId = probeTenantId)
        budgetState = updated
        return (RestartBudgetWindow.phaseFor(updated, probeTenantId) as? RestartCircuitPhase.Cooldown)?.untilNanos
            ?: (nowNanos + budget.windowNanos)
    }

    fun recordCooldownScheduleLocked(
        tenantScope: String?,
        untilNanos: Long,
    ): Boolean =
        if (tenantScope == null) {
            val previous = cooldownUntilNanos
            cooldownUntilNanos = untilNanos
            previous != untilNanos
        } else {
            val previous = scheduledTenantCooldowns.remove(tenantScope)
            scheduledTenantCooldowns[tenantScope] = untilNanos
            if (scheduledTenantCooldowns.size > RestartBudgetWindow.MAX_TRACKED_TENANTS) {
                scheduledTenantCooldowns.keys.firstOrNull()?.let(scheduledTenantCooldowns::remove)
            }
            previous != untilNanos
        }

    fun isDepletedInCooldownLocked(
        deadlineNanos: Long,
        nowNanos: Long,
        tenantId: String?,
    ): Boolean {
        val globalUntil = cooldownUntilNanos
        val globalBlocked =
            if (globalUntil == null) {
                false
            } else if (globalUntil - nowNanos <= 0L) {
                cooldownUntilNanos = null
                false
            } else {
                globalUntil - deadlineNanos >= 0L
            }
        if (globalBlocked || tenantId == null) return globalBlocked
        val tenantUntil =
            when (val phase = RestartBudgetWindow.phaseFor(budgetState, tenantId)) {
                is RestartCircuitPhase.Cooldown -> phase.untilNanos
                is RestartCircuitPhase.Backoff -> phase.untilNanos
                RestartCircuitPhase.Closed,
                is RestartCircuitPhase.HalfOpen,
                -> null
            }
        return tenantUntil != null && tenantUntil - nowNanos > 0L && tenantUntil - deadlineNanos >= 0L
    }

    fun clearCooldownMarkerLocked(
        tenantId: String?,
        crashKind: RestartCrashKind = RestartCrashKind.CALL,
    ) {
        if (crashKind == RestartCrashKind.BOOT || tenantId == null) {
            cooldownUntilNanos = null
        } else {
            scheduledTenantCooldowns.remove(tenantId)
        }
    }

    private fun handleAllowedBootFailureLocked(
        budget: PortalRestartBudget,
        decision: RestartBudgetDecision.Allowed,
        depleted: Boolean,
        tenantId: String?,
        crashKind: RestartCrashKind,
        nowNanos: Long,
        reason: String,
    ): SpawnFailureAction {
        if (decision.isHalfOpenProbe) {
            val until = recordProbeFailureLocked(budget, probeTenantId = null, nowNanos = nowNanos)
            return SpawnFailureAction.EnterCooldown(until, (until - nowNanos).coerceAtLeast(1L), tenantId = null, crashKind = RestartCrashKind.BOOT)
        }
        if (!depleted) return SpawnFailureAction.None
        val capacityCooldown = RestartBudgetWindow.cooldownIfAtCapacity(budget, budgetState, crashKind, nowNanos, tenantId)
        return if (capacityCooldown != null) {
            budgetState = capacityCooldown.first
            SpawnFailureAction.EnterCooldown(
                capacityCooldown.second,
                (capacityCooldown.second - nowNanos).coerceAtLeast(1L),
                tenantId = tenantId,
                crashKind = crashKind,
            )
        } else {
            SpawnFailureAction.StopAdmission(reason)
        }
    }
}

internal data class TenantCircuitState(
    val attempts: List<Long> = emptyList(),
    val consecutiveFailures: Int = 0,
    val phase: RestartCircuitPhase = RestartCircuitPhase.Closed,
    val lastAccessNanos: Long = Long.MIN_VALUE,
)

internal data class RestartBudgetState(
    val bootAttempts: List<Long> = emptyList(),
    val callAttempts: List<Long> = emptyList(),
    val tenantStates: Map<String, TenantCircuitState> = emptyMap(),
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
    internal const val MAX_TRACKED_TENANTS: Int = 1024

    private data class CircuitEvaluation(
        val attempts: List<Long>,
        val consecutiveFailures: Int,
        val phase: RestartCircuitPhase,
        val decision: RestartBudgetDecision,
    )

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
        return if (kind == RestartCrashKind.CALL && tenantId != null) {
            requestTenant(budget, state, tenantId, maxForKind, nowNanos, jitterSample)
        } else {
            requestGlobal(budget, state, kind, maxForKind, nowNanos, jitterSample)
        }
    }

    fun onWorkerReady(
        state: RestartBudgetState,
        tenantId: String? = null,
    ): RestartBudgetState {
        if (tenantId == null) {
            return state.copy(
                consecutiveFailures = 0,
                phase = RestartCircuitPhase.Closed,
            )
        }
        val existing = state.tenantStates[tenantId] ?: return state
        val updated = existing.copy(consecutiveFailures = 0, phase = RestartCircuitPhase.Closed)
        return state.copy(tenantStates = replaceTenantInPlace(state.tenantStates, tenantId, updated))
    }

    fun onProbeFailed(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        nowNanos: Long,
        jitterSample: Double = 0.5,
        tenantId: String? = null,
    ): RestartBudgetState {
        if (tenantId == null) {
            val nextFailures = state.consecutiveFailures + 1
            val backoffNanos = computeBackoffNanos(budget, nextFailures, jitterSample)
            val cooldownDuration = if (backoffNanos > 0L) backoffNanos else budget.windowNanos
            return state.copy(
                consecutiveFailures = nextFailures,
                phase = RestartCircuitPhase.Cooldown(nowNanos + cooldownDuration),
            )
        }
        val existing = state.tenantStates[tenantId] ?: TenantCircuitState()
        val nextFailures = existing.consecutiveFailures + 1
        val backoffNanos = computeBackoffNanos(budget, nextFailures, jitterSample)
        val cooldownDuration = if (backoffNanos > 0L) backoffNanos else budget.windowNanos
        val updated =
            existing.copy(
                consecutiveFailures = nextFailures,
                phase = RestartCircuitPhase.Cooldown(nowNanos + cooldownDuration),
                lastAccessNanos = nowNanos,
            )
        val nextTenants = putAndBoundTenant(state.tenantStates, tenantId, updated, budget.windowNanos, nowNanos)
        return state.copy(tenantStates = nextTenants)
    }

    fun onProbeCancelled(
        state: RestartBudgetState,
        tenantId: String? = null,
    ): RestartBudgetState =
        if (tenantId == null) {
            val phase = state.phase
            if (phase is RestartCircuitPhase.HalfOpen && phase.probeInFlight) {
                state.copy(phase = RestartCircuitPhase.HalfOpen(probeInFlight = false))
            } else {
                state
            }
        } else {
            val existing = state.tenantStates[tenantId]
            val phase = existing?.phase
            if (existing != null && phase is RestartCircuitPhase.HalfOpen && phase.probeInFlight) {
                val updated = existing.copy(phase = RestartCircuitPhase.HalfOpen(probeInFlight = false))
                state.copy(tenantStates = replaceTenantInPlace(state.tenantStates, tenantId, updated))
            } else {
                state
            }
        }

    fun phaseFor(
        state: RestartBudgetState,
        tenantId: String? = null,
    ): RestartCircuitPhase =
        if (tenantId == null) {
            state.phase
        } else {
            state.tenantStates[tenantId]?.phase ?: RestartCircuitPhase.Closed
        }

    internal fun cooldownIfAtCapacity(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        kind: RestartCrashKind,
        nowNanos: Long,
        tenantId: String? = null,
        jitterSample: Double = 0.5,
    ): Pair<RestartBudgetState, Long>? {
        if (kind == RestartCrashKind.BOOT || budget.maxCallRestarts == 0) return null
        return if (tenantId != null) {
            cooldownTenantIfAtCapacity(budget, state, tenantId, nowNanos, jitterSample)
        } else {
            cooldownGlobalCallIfAtCapacity(budget, state, nowNanos, jitterSample)
        }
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

    private fun requestTenant(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        tenantId: String,
        maxForKind: Int,
        nowNanos: Long,
        jitterSample: Double,
    ): RestartBudgetStep {
        val current = state.tenantStates[tenantId] ?: TenantCircuitState()
        val evaluated =
            evaluateCircuit(
                budget = budget,
                attempts = current.attempts,
                consecutiveFailures = current.consecutiveFailures,
                phase = current.phase,
                maxForKind = maxForKind,
                nowNanos = nowNanos,
                jitterSample = jitterSample,
            )
        val updatedTenant =
            TenantCircuitState(
                attempts = evaluated.attempts,
                consecutiveFailures = evaluated.consecutiveFailures,
                phase = evaluated.phase,
                lastAccessNanos = nowNanos,
            )
        val nextTenants = putAndBoundTenant(state.tenantStates, tenantId, updatedTenant, budget.windowNanos, nowNanos)
        return RestartBudgetStep(state.copy(tenantStates = nextTenants), evaluated.decision)
    }

    private fun requestGlobal(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        kind: RestartCrashKind,
        maxForKind: Int,
        nowNanos: Long,
        jitterSample: Double,
    ): RestartBudgetStep {
        val attempts =
            when (kind) {
                RestartCrashKind.BOOT -> state.bootAttempts
                RestartCrashKind.CALL -> state.callAttempts
            }
        val evaluated =
            evaluateCircuit(
                budget = budget,
                attempts = attempts,
                consecutiveFailures = state.consecutiveFailures,
                phase = state.phase,
                maxForKind = maxForKind,
                nowNanos = nowNanos,
                jitterSample = jitterSample,
            )
        val updatedState =
            when (kind) {
                RestartCrashKind.BOOT -> state.copy(bootAttempts = evaluated.attempts)
                RestartCrashKind.CALL -> state.copy(callAttempts = evaluated.attempts)
            }.copy(
                consecutiveFailures = evaluated.consecutiveFailures,
                phase = evaluated.phase,
            )
        return RestartBudgetStep(updatedState, evaluated.decision)
    }

    private fun evaluateCircuit(
        budget: PortalRestartBudget,
        attempts: List<Long>,
        consecutiveFailures: Int,
        phase: RestartCircuitPhase,
        maxForKind: Int,
        nowNanos: Long,
        jitterSample: Double,
    ): CircuitEvaluation =
        when (phase) {
            is RestartCircuitPhase.HalfOpen ->
                if (phase.probeInFlight) {
                    val waitNanos = budget.maxBackoffNanos.takeIf { it > 0L } ?: budget.windowNanos
                    CircuitEvaluation(attempts, consecutiveFailures, phase, RestartBudgetDecision.CooldownUntil(nowNanos + waitNanos))
                } else {
                    CircuitEvaluation(
                        attempts,
                        consecutiveFailures,
                        RestartCircuitPhase.HalfOpen(probeInFlight = true),
                        RestartBudgetDecision.Allowed(attempts, isHalfOpenProbe = true),
                    )
                }
            is RestartCircuitPhase.Cooldown ->
                if (nowNanos - phase.untilNanos < 0L) {
                    CircuitEvaluation(attempts, consecutiveFailures, phase, RestartBudgetDecision.CooldownUntil(phase.untilNanos))
                } else {
                    CircuitEvaluation(
                        attempts,
                        consecutiveFailures,
                        RestartCircuitPhase.HalfOpen(probeInFlight = true),
                        RestartBudgetDecision.Allowed(attempts, isHalfOpenProbe = true),
                    )
                }
            is RestartCircuitPhase.Backoff ->
                if (nowNanos - phase.untilNanos < 0L) {
                    CircuitEvaluation(attempts, consecutiveFailures, phase, RestartBudgetDecision.CooldownUntil(phase.untilNanos))
                } else {
                    evaluateClosed(budget, attempts, consecutiveFailures, maxForKind, nowNanos, jitterSample)
                }
            RestartCircuitPhase.Closed ->
                evaluateClosed(budget, attempts, consecutiveFailures, maxForKind, nowNanos, jitterSample)
        }

    private fun evaluateClosed(
        budget: PortalRestartBudget,
        attempts: List<Long>,
        consecutiveFailures: Int,
        maxForKind: Int,
        nowNanos: Long,
        jitterSample: Double,
    ): CircuitEvaluation {
        val inWindow = attempts.dropWhile { nowNanos - it >= budget.windowNanos }
        if (inWindow.size < maxForKind) {
            val updatedAttempts = inWindow + nowNanos
            val nextFailures = consecutiveFailures + 1
            val backoffNanos = computeBackoffNanos(budget, nextFailures, jitterSample)
            val nextPhase =
                if (backoffNanos > 0L) RestartCircuitPhase.Backoff(nowNanos + backoffNanos) else RestartCircuitPhase.Closed
            return CircuitEvaluation(updatedAttempts, nextFailures, nextPhase, RestartBudgetDecision.Allowed(updatedAttempts))
        }
        val cooldownUntil = computeWindowCooldownUntil(budget, inWindow, maxForKind, consecutiveFailures + 1, nowNanos, jitterSample)
        return CircuitEvaluation(
            inWindow,
            consecutiveFailures + 1,
            RestartCircuitPhase.Cooldown(cooldownUntil),
            RestartBudgetDecision.CooldownUntil(cooldownUntil),
        )
    }

    private fun computeWindowCooldownUntil(
        budget: PortalRestartBudget,
        inWindow: List<Long>,
        maxForKind: Int,
        nextFailures: Int,
        nowNanos: Long,
        jitterSample: Double,
    ): Long {
        val expiring = inWindow[inWindow.size - maxForKind]
        val windowCooldownUntil = expiring + budget.windowNanos
        val backoffNanos = computeBackoffNanos(budget, nextFailures, jitterSample)
        return if (backoffNanos > 0L && (nowNanos + backoffNanos) - windowCooldownUntil > 0L) {
            nowNanos + backoffNanos
        } else {
            windowCooldownUntil
        }
    }

    private fun cooldownTenantIfAtCapacity(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        tenantId: String,
        nowNanos: Long,
        jitterSample: Double,
    ): Pair<RestartBudgetState, Long>? {
        val current = state.tenantStates[tenantId] ?: return null
        val activeWait = activeWaitUntilOrNull(current.phase, nowNanos)
        if (activeWait != null) return state to activeWait
        val inWindow = current.attempts.dropWhile { nowNanos - it >= budget.windowNanos }
        return if (inWindow.size < budget.maxCallRestarts) {
            null
        } else {
            val cooldownUntil = computeWindowCooldownUntil(budget, inWindow, budget.maxCallRestarts, current.consecutiveFailures + 1, nowNanos, jitterSample)
            val updated =
                current.copy(
                    attempts = inWindow,
                    consecutiveFailures = current.consecutiveFailures + 1,
                    phase = RestartCircuitPhase.Cooldown(cooldownUntil),
                    lastAccessNanos = nowNanos,
                )
            val nextTenants = putAndBoundTenant(state.tenantStates, tenantId, updated, budget.windowNanos, nowNanos)
            state.copy(tenantStates = nextTenants) to cooldownUntil
        }
    }

    private fun cooldownGlobalCallIfAtCapacity(
        budget: PortalRestartBudget,
        state: RestartBudgetState,
        nowNanos: Long,
        jitterSample: Double,
    ): Pair<RestartBudgetState, Long>? {
        val activeWait = activeWaitUntilOrNull(state.phase, nowNanos)
        if (activeWait != null) return state to activeWait
        val inWindow = state.callAttempts.dropWhile { nowNanos - it >= budget.windowNanos }
        if (inWindow.size < budget.maxCallRestarts) return null
        val cooldownUntil = computeWindowCooldownUntil(budget, inWindow, budget.maxCallRestarts, state.consecutiveFailures + 1, nowNanos, jitterSample)
        val cooled =
            state.copy(
                callAttempts = inWindow,
                consecutiveFailures = state.consecutiveFailures + 1,
                phase = RestartCircuitPhase.Cooldown(cooldownUntil),
            )
        return cooled to cooldownUntil
    }

    private fun activeWaitUntilOrNull(
        phase: RestartCircuitPhase,
        nowNanos: Long,
    ): Long? =
        when (phase) {
            is RestartCircuitPhase.Cooldown -> phase.untilNanos.takeIf { nowNanos - it < 0L }
            is RestartCircuitPhase.Backoff -> phase.untilNanos.takeIf { nowNanos - it < 0L }
            RestartCircuitPhase.Closed,
            is RestartCircuitPhase.HalfOpen,
            -> null
        }

    private fun putAndBoundTenant(
        existing: Map<String, TenantCircuitState>,
        tenantId: String,
        updated: TenantCircuitState,
        windowNanos: Long,
        nowNanos: Long,
    ): Map<String, TenantCircuitState> {
        val next = LinkedHashMap<String, TenantCircuitState>(minOf(existing.size + 1, MAX_TRACKED_TENANTS + 1))
        for ((key, value) in existing) {
            if (key != tenantId && !isTenantStateExpired(value, windowNanos, nowNanos)) {
                next[key] = value
            }
        }
        next[tenantId] = updated
        while (next.size > MAX_TRACKED_TENANTS) {
            val victim = findLruEvictionCandidate(next) ?: break
            next.remove(victim)
        }
        return Collections.unmodifiableMap(next)
    }

    private fun replaceTenantInPlace(
        existing: Map<String, TenantCircuitState>,
        tenantId: String,
        updated: TenantCircuitState,
    ): Map<String, TenantCircuitState> {
        val next = LinkedHashMap<String, TenantCircuitState>(existing.size)
        next.putAll(existing)
        next[tenantId] = updated
        return Collections.unmodifiableMap(next)
    }

    private fun isTenantStateExpired(
        state: TenantCircuitState,
        windowNanos: Long,
        nowNanos: Long,
    ): Boolean {
        val hasActiveAttempt = state.attempts.any { nowNanos - it < windowNanos }
        if (hasActiveAttempt) return false
        return when (val phase = state.phase) {
            RestartCircuitPhase.Closed -> true
            is RestartCircuitPhase.Backoff -> nowNanos - phase.untilNanos >= windowNanos
            is RestartCircuitPhase.Cooldown -> nowNanos - phase.untilNanos >= windowNanos
            is RestartCircuitPhase.HalfOpen -> !phase.probeInFlight && nowNanos - state.lastAccessNanos >= windowNanos
        }
    }

    private fun findLruEvictionCandidate(entries: Map<String, TenantCircuitState>): String? =
        entries.entries
            .firstOrNull { (_, value) ->
                val phase = value.phase
                phase !is RestartCircuitPhase.HalfOpen || !phase.probeInFlight
            }?.key
            ?: entries.keys.firstOrNull()
}
