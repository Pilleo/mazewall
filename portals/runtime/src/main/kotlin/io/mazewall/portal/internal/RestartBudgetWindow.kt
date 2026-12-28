package io.mazewall.portal.internal

import io.mazewall.portal.PortalInstanceMode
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
) {
    fun validateLaunchPolicy(
        hasWorkerLaunch: Boolean,
        hasIsolatedEndpoint: Boolean,
        isStrictLaunch: Boolean,
        hasScopedGrantRoots: Boolean,
    ) {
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

internal sealed interface RestartBudgetDecision {
    data class Allowed(
        val attempts: List<Long>,
    ) : RestartBudgetDecision

    data class CooldownUntil(
        val untilNanos: Long,
    ) : RestartBudgetDecision

    data object Exhausted : RestartBudgetDecision
}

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
}
