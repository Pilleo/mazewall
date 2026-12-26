package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus
import java.time.Duration
import kotlin.time.toJavaDuration

// @ref: docs/architecture/proposal-testing-profiler.md

/** Release ordering once all expected parties reach a [SyscallBarrier]. */
@MazewallExperimental
@ApiStatus.Experimental
public enum class BarrierReleaseOrder {
    SIMULTANEOUS,
    FIFO_STAGGERED,
}

/** Read-only context supplied to a [SyscallMatcher] for one intercepted syscall notification. */
@MazewallExperimental
@ApiStatus.Experimental
public class SyscallMatchContext internal constructor(
    public val syscallName: String,
    public val isWriteLike: Boolean,
    public val fdMetadata: ObservedFdMetadata?,
    public val pathOperand: String?,
    public val payloadPreview: String,
    public val looksLikeTlsAppData: Boolean,
    stackProvider: () -> List<StackTraceElement>,
) {
    /** Lazily captured Java stack frames so payload matchers avoid walking stacks unnecessarily. */
    public val stackTrace: List<StackTraceElement> by lazy(LazyThreadSafetyMode.NONE) {
        java.util.List.copyOf(stackProvider())
    }
}

/** Predicate matching syscalls to hold inside a [SyscallBarrier]. */
@MazewallExperimental
@ApiStatus.Experimental
@FunctionalInterface
public fun interface SyscallMatcher {
    public fun matches(context: SyscallMatchContext): Boolean
}

/** Internal marker allowing [SyscallBarrierCoordinator] to skip forwarding open/path syscalls for write-only matchers. */
@MazewallExperimental
internal interface WriteOnlySyscallMatcher : SyscallMatcher {
    val targetPort: Int?
}

/** Internal marker allowing [SyscallBarrierCoordinator] to forward write and path-open syscalls without forwarding unrelated syscalls. */
@MazewallExperimental
internal interface PathOpenSyscallMatcher : SyscallMatcher

/** Factory helpers for common [SyscallMatcher] predicates. */
@MazewallExperimental
@ApiStatus.Experimental
public object SyscallMatchers {
    /** Matches socket write-like syscalls (`write`, `writev`, `sendto`, `sendmsg`) targeting [port] whose wire preview contains [asciiSubstring]. */
    @JvmStatic
    public fun socketWriteContaining(
        port: Int,
        asciiSubstring: String,
    ): SyscallMatcher {
        require(port in MIN_PORT..MAX_PORT) { "port out of range: $port" }
        require(asciiSubstring.isNotEmpty()) { "asciiSubstring must not be empty" }
        return object : WriteOnlySyscallMatcher {
            override val targetPort: Int = port

            override fun matches(context: SyscallMatchContext): Boolean =
                context.isWriteLike &&
                    context.fdMetadata?.peer?.port == port &&
                    asciiSubstring in context.payloadPreview
        }
    }

    /** Matches any socket write-like syscall targeting [port]. */
    @JvmStatic
    public fun socketWriteToPort(port: Int): SyscallMatcher {
        require(port in MIN_PORT..MAX_PORT) { "port out of range: $port" }
        return object : WriteOnlySyscallMatcher {
            override val targetPort: Int = port

            override fun matches(context: SyscallMatchContext): Boolean = context.isWriteLike && context.fdMetadata?.peer?.port == port
        }
    }

    /** Matches file open-for-write/create/unlink/write syscalls whose path contains [pathSubstring]. */
    @JvmStatic
    public fun fileWritePathContaining(pathSubstring: String): SyscallMatcher {
        require(pathSubstring.isNotEmpty()) { "pathSubstring must not be empty" }
        return object : PathOpenSyscallMatcher {
            override fun matches(context: SyscallMatchContext): Boolean {
                if (!context.isWriteLike) return false
                val target = context.pathOperand ?: context.fdMetadata?.path
                return target != null && pathSubstring in target
            }
        }
    }

    /** Matches syscalls invoked from a stack frame matching [classNamePrefix] and [methodName]. */
    @JvmStatic
    public fun stackFrameMatching(
        classNamePrefix: String,
        methodName: String,
    ): SyscallMatcher {
        require(classNamePrefix.isNotEmpty()) { "classNamePrefix must not be empty" }
        require(methodName.isNotEmpty()) { "methodName must not be empty" }
        return SyscallMatcher { ctx ->
            ctx.stackTrace.any { it.className.startsWith(classNamePrefix) && it.methodName == methodName }
        }
    }

    private const val MIN_PORT = 1
    private const val MAX_PORT = 65_535
}

/** Immutable specification for a deterministic `seccomp_unotify` syscall barrier (Feature 4). */
@MazewallExperimental
@ApiStatus.Experimental
public class SyscallBarrier private constructor(
    public val parties: Int,
    public val timeout: Duration,
    public val matcher: SyscallMatcher,
    public val releaseOrder: BarrierReleaseOrder,
    public val staggerDelay: Duration,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
) {
    @MazewallExperimental
    @ApiStatus.Experimental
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

        @JvmSynthetic
        public fun timeout(duration: kotlin.time.Duration): Builder = timeout(duration.toJavaDuration())

        public fun matcher(matcher: SyscallMatcher): Builder = apply { this.matcher = matcher }

        public fun releaseOrder(order: BarrierReleaseOrder): Builder = apply { this.releaseOrder = order }

        public fun staggerDelay(duration: Duration): Builder =
            apply {
                require(!duration.isNegative) { "staggerDelay must be non-negative" }
                this.staggerDelay = duration
            }

        @JvmSynthetic
        public fun staggerDelay(duration: kotlin.time.Duration): Builder = staggerDelay(duration.toJavaDuration())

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
        @JvmOverloads
        public fun create(
            parties: Int,
            timeout: Duration = Duration.ofSeconds(DEFAULT_TIMEOUT_SECONDS),
            matcher: SyscallMatcher,
            releaseOrder: BarrierReleaseOrder = BarrierReleaseOrder.SIMULTANEOUS,
            staggerDelay: Duration = Duration.ZERO,
            onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
        ): SyscallBarrier =
            Builder()
                .parties(parties)
                .timeout(timeout)
                .matcher(matcher)
                .releaseOrder(releaseOrder)
                .staggerDelay(staggerDelay)
                .onUnsupportedPlatform(onUnsupportedPlatform)
                .build()

        @JvmSynthetic
        public fun create(
            parties: Int,
            timeout: kotlin.time.Duration,
            matcher: SyscallMatcher,
            releaseOrder: BarrierReleaseOrder = BarrierReleaseOrder.SIMULTANEOUS,
            staggerDelay: kotlin.time.Duration = kotlin.time.Duration.ZERO,
            onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
        ): SyscallBarrier =
            create(
                parties = parties,
                timeout = timeout.toJavaDuration(),
                matcher = matcher,
                releaseOrder = releaseOrder,
                staggerDelay = staggerDelay.toJavaDuration(),
                onUnsupportedPlatform = onUnsupportedPlatform,
            )

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
