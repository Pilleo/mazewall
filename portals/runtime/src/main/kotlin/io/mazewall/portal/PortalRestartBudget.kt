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
