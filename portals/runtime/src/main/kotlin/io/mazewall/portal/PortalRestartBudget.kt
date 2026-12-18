package io.mazewall.portal

import java.time.Duration

/** Per-group limit on replacement attempts within a rolling monotonic time window. */
public data class PortalRestartBudget(
    public val maxRestarts: Int,
    public val window: Duration,
) {
    init {
        require(maxRestarts >= 0) { "Portal restart limit must not be negative" }
        require(window > Duration.ZERO && window <= Duration.ofNanos(Long.MAX_VALUE)) {
            "Portal restart window must be positive and representable in nanoseconds"
        }
    }

    internal val windowNanos: Long = window.toNanos()
}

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
