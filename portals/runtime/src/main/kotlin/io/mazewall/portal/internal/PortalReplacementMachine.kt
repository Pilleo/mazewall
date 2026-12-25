package io.mazewall.portal.internal

import io.mazewall.portal.PortalInstanceMode
import io.mazewall.portal.PortalRestartBudget
import io.mazewall.portal.spi.PortalGrantIssuer
import io.mazewall.portal.spi.RawPortalLaunchSpec
import io.mazewall.portal.wire.PortalReplyBudget

internal data class PortalBrokerPolicy(
    val instanceMode: PortalInstanceMode = PortalInstanceMode.STATELESS,
    val restartBudget: PortalRestartBudget? = null,
    val requestBytes: PortalRequestByteBudget.Group = PortalRequestByteBudget().group(),
    val audit: PortalAuditMonitor? = null,
    val grantIssuer: PortalGrantIssuer? = null,
    val replyBytes: PortalReplyBudget.Group = PortalReplyBudget().group(),
    val rawLaunch: RawPortalLaunchSpec? = null,
)

internal sealed interface PortalReplacementDecision {
    data class Allowed(
        val attempts: List<Long>,
    ) : PortalReplacementDecision

    data class CooldownUntil(
        val untilNanos: Long,
    ) : PortalReplacementDecision

    data object Exhausted : PortalReplacementDecision
}

internal object PortalReplacementMachine {
    fun request(
        budget: PortalRestartBudget,
        attempts: List<Long>,
        nowNanos: Long,
    ): PortalReplacementDecision {
        if (budget.maxRestarts == 0) return PortalReplacementDecision.Exhausted
        val inWindow = attempts.dropWhile { nowNanos - it >= budget.windowNanos }
        return if (inWindow.size < budget.maxRestarts) {
            PortalReplacementDecision.Allowed(inWindow + nowNanos)
        } else {
            val expiring = inWindow[inWindow.size - budget.maxRestarts]
            PortalReplacementDecision.CooldownUntil(expiring + budget.windowNanos)
        }
    }
}
