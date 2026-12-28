package io.mazewall.portal

import java.time.Duration

/**
 * Per-group limit on replacement attempts within a rolling monotonic time window,
 * with bounded exponential backoff, jitter, `HalfOpen` single-probe recovery, and
 * separate budgets for startup boot crashes versus post-`READY` call crashes.
 */
public data class PortalRestartBudget
    @JvmOverloads
    constructor(
        public val maxRestarts: Int,
        public val window: Duration,
        public val initialBackoff: Duration = Duration.ZERO,
        public val maxBackoff: Duration = Duration.ZERO,
        public val jitterRatio: Double = 0.0,
        public val maxBootRestarts: Int = maxRestarts,
        public val maxCallRestarts: Int = maxRestarts,
    ) {
        init {
            require(maxRestarts >= 0) { "Portal restart limit must not be negative" }
            require(maxBootRestarts >= 0) { "Portal boot restart limit must not be negative" }
            require(maxCallRestarts >= 0) { "Portal call restart limit must not be negative" }
            require(window > Duration.ZERO && window <= Duration.ofNanos(Long.MAX_VALUE)) {
                "Portal restart window must be positive and representable in nanoseconds"
            }
            require(!initialBackoff.isNegative && initialBackoff <= Duration.ofNanos(Long.MAX_VALUE)) {
                "Portal initialBackoff must not be negative and must fit in nanoseconds"
            }
            require(!maxBackoff.isNegative && maxBackoff <= Duration.ofNanos(Long.MAX_VALUE)) {
                "Portal maxBackoff must not be negative and must fit in nanoseconds"
            }
            require(initialBackoff <= maxBackoff) {
                "Portal initialBackoff ($initialBackoff) must not exceed maxBackoff ($maxBackoff)"
            }
            require(jitterRatio in 0.0..1.0 && !jitterRatio.isNaN()) {
                "Portal jitterRatio must be in 0.0..1.0: $jitterRatio"
            }
        }

        internal val windowNanos: Long = window.toNanos()
        internal val initialBackoffNanos: Long = initialBackoff.toNanos()
        internal val maxBackoffNanos: Long = maxBackoff.toNanos()

        public class Builder(
            private val maxRestarts: Int,
            private val window: Duration,
        ) {
            private var initialBackoff: Duration = Duration.ZERO
            private var maxBackoff: Duration = Duration.ZERO
            private var jitterRatio: Double = 0.0
            private var maxBootRestarts: Int = maxRestarts
            private var maxCallRestarts: Int = maxRestarts

            public fun initialBackoff(value: Duration): Builder = apply { this.initialBackoff = value }

            public fun maxBackoff(value: Duration): Builder = apply { this.maxBackoff = value }

            public fun jitterRatio(value: Double): Builder = apply { this.jitterRatio = value }

            public fun maxBootRestarts(value: Int): Builder = apply { this.maxBootRestarts = value }

            public fun maxCallRestarts(value: Int): Builder = apply { this.maxCallRestarts = value }

            public fun build(): PortalRestartBudget =
                PortalRestartBudget(
                    maxRestarts = maxRestarts,
                    window = window,
                    initialBackoff = initialBackoff,
                    maxBackoff = maxBackoff,
                    jitterRatio = jitterRatio,
                    maxBootRestarts = maxBootRestarts,
                    maxCallRestarts = maxCallRestarts,
                )
        }

        public companion object {
            @JvmStatic
            public fun builder(
                maxRestarts: Int,
                window: Duration,
            ): Builder = Builder(maxRestarts, window)
        }
    }
