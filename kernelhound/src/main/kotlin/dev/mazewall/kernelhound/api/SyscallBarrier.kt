package dev.mazewall.kernelhound.api

import java.time.Duration
import java.util.Objects

// @ref: docs/architecture/proposal-testing-profiler.md

/** Immutable specification for a deterministic `seccomp_unotify` syscall barrier (Feature 4). */
public class SyscallBarrier private constructor(
    public val parties: Int,
    public val timeout: Duration,
    public val matcher: SyscallMatcher,
    public val releaseOrder: BarrierReleaseOrder,
    public val staggerDelay: Duration,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is SyscallBarrier &&
                    parties == other.parties &&
                    timeout == other.timeout &&
                    matcher == other.matcher &&
                    releaseOrder == other.releaseOrder &&
                    staggerDelay == other.staggerDelay &&
                    onUnsupportedPlatform == other.onUnsupportedPlatform
            )

    override fun hashCode(): Int =
        Objects.hash(
            parties,
            timeout,
            matcher,
            releaseOrder,
            staggerDelay,
            onUnsupportedPlatform,
        )

    override fun toString(): String =
        "SyscallBarrier(parties=$parties, timeout=$timeout, matcher=$matcher, " +
            "releaseOrder=$releaseOrder, staggerDelay=$staggerDelay, onUnsupportedPlatform=$onUnsupportedPlatform)"

    public class Builder internal constructor() {
        private var parties: Int = DEFAULT_PARTIES
        private var timeout: Duration = Duration.ofSeconds(DEFAULT_TIMEOUT_SECONDS)
        private var matcher: SyscallMatcher? = null
        private var releaseOrder: BarrierReleaseOrder = BarrierReleaseOrder.SIMULTANEOUS
        private var staggerDelay: Duration = Duration.ZERO
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX

        public fun parties(count: Int): Builder =
            apply {
                require(count >= 1) { "parties must be >= 1" }
                this.parties = count
            }

        public fun timeout(duration: Duration): Builder =
            apply {
                require(!duration.isZero && !duration.isNegative) { "timeout must be positive" }
                require(duration <= MAX_TIMEOUT) { "timeout must be <= ${MAX_TIMEOUT_SECONDS}s (got $duration)" }
                this.timeout = duration
            }

        public fun matcher(matcher: SyscallMatcher): Builder = apply { this.matcher = matcher }

        public fun releaseOrder(order: BarrierReleaseOrder): Builder = apply { this.releaseOrder = order }

        public fun staggerDelay(duration: Duration): Builder =
            apply {
                require(!duration.isNegative) { "staggerDelay must be non-negative" }
                this.staggerDelay = duration
            }

        public fun onUnsupportedPlatform(policy: OnUnsupportedPlatform): Builder = apply { this.onUnsupportedPlatform = policy }

        public fun build(): SyscallBarrier {
            val resolvedMatcher = checkNotNull(matcher) { "SyscallBarrier requires a matcher" }
            return SyscallBarrier(
                parties = parties,
                timeout = timeout,
                matcher = resolvedMatcher,
                releaseOrder = releaseOrder,
                staggerDelay = staggerDelay,
                onUnsupportedPlatform = onUnsupportedPlatform,
            )
        }
    }

    public companion object {
        private const val DEFAULT_PARTIES = 2
        private const val DEFAULT_TIMEOUT_SECONDS = 3L
        private const val MAX_TIMEOUT_SECONDS = 60L
        private val MAX_TIMEOUT: Duration = Duration.ofSeconds(MAX_TIMEOUT_SECONDS)

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
