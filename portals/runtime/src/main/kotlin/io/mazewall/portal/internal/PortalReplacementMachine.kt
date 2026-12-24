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

    data object Exhausted : PortalReplacementDecision
}

internal object PortalReplacementMachine {
    fun request(
        budget: PortalRestartBudget,
        attempts: List<Long>,
        nowNanos: Long,
    ): PortalReplacementDecision {
        val inWindow = attempts.dropWhile { nowNanos - it >= budget.windowNanos }
        return if (inWindow.size < budget.maxRestarts) {
            PortalReplacementDecision.Allowed(inWindow + nowNanos)
        } else {
            PortalReplacementDecision.Exhausted
        }
    }
}
