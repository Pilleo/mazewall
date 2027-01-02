package dev.mazewall.kernelhound.api

import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import java.util.Objects

// @ref: docs/architecture/proposal-testing-profiler.md

/** Closed Linux positive `errno` representation supported for [SyscallFault] injection. */
public sealed interface FaultErrno {
    public val code: Int
    public val displayName: String

    /** Canonical Linux positive `errno` codes. */
    public enum class Standard(
        override val code: Int,
    ) : FaultErrno {
        EIO(5),
        EAGAIN(11),
        EACCES(13),
        EBUSY(16),
        EMFILE(24),
        ENOSPC(28),
        EPIPE(32),
        ECONNRESET(104),
        ETIMEDOUT(110),
        ECONNREFUSED(111),
        ;

        override val displayName: String get() = name
    }

    /** Validated raw Linux positive `errno` in `1..4095`, rejecting `ENOSYS` (38). */
    public class Raw(
        override val code: Int,
    ) : FaultErrno {
        init {
            require(code in 1..MAX_UAPI_ERRNO) {
                "FaultErrno.Raw code must be in 1..$MAX_UAPI_ERRNO (Linux UAPI errno range), got $code"
            }
            require(code != ENOSYS_ERRNO) {
                "ENOSYS ($ENOSYS_ERRNO) is rejected for fault injection because runtimes treat it as an unimplemented syscall"
            }
        }

        override val displayName: String get() = "ERRNO_$code"

        override fun equals(other: Any?): Boolean = this === other || (other is Raw && code == other.code)

        override fun hashCode(): Int = code

        override fun toString(): String = "FaultErrno.Raw($code)"
    }

    public companion object {
        private const val MAX_UAPI_ERRNO = 4095
        private const val ENOSYS_ERRNO = 38
        private val standardByCode: Map<Int, Standard> = Standard.entries.associateBy { it.code }

        /** Returns the canonical [Standard] entry for [code], or a validated [Raw] instance. */
        @JvmStatic
        public fun of(code: Int): FaultErrno = standardByCode[code] ?: Raw(code)
    }
}

/** Immutable specification for selective negative-`errno` `seccomp_unotify` syscall fault injection. */
public class SyscallFault private constructor(
    public val matcher: SyscallMatcher,
    public val errno: FaultErrno,
    public val skipOccurrences: Int,
    public val maxInjections: Int,
    public val requireMatched: Boolean,
    public val onlyWithinScopeTasks: Boolean,
    public val ignoreJvmAndClasspathReads: Boolean,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is SyscallFault &&
                    matcher == other.matcher &&
                    errno == other.errno &&
                    skipOccurrences == other.skipOccurrences &&
                    maxInjections == other.maxInjections &&
                    requireMatched == other.requireMatched &&
                    onlyWithinScopeTasks == other.onlyWithinScopeTasks &&
                    ignoreJvmAndClasspathReads == other.ignoreJvmAndClasspathReads &&
                    onUnsupportedPlatform == other.onUnsupportedPlatform
            )

    override fun hashCode(): Int =
        Objects.hash(
            matcher,
            errno,
            skipOccurrences,
            maxInjections,
            requireMatched,
            onlyWithinScopeTasks,
            ignoreJvmAndClasspathReads,
            onUnsupportedPlatform,
        )

    override fun toString(): String =
        "SyscallFault(matcher=$matcher, errno=${errno.displayName}(${errno.code}), skipOccurrences=$skipOccurrences, " +
            "maxInjections=$maxInjections, requireMatched=$requireMatched, onlyWithinScopeTasks=$onlyWithinScopeTasks, " +
            "ignoreJvmAndClasspathReads=$ignoreJvmAndClasspathReads, onUnsupportedPlatform=$onUnsupportedPlatform)"

    public class Builder internal constructor() {
        private var matcher: SyscallMatcher? = null
        private var errno: FaultErrno? = null
        private var skipOccurrences: Int = 0
        private var maxInjections: Int = 1
        private var requireMatched: Boolean = true
        private var onlyWithinScopeTasks: Boolean = true
        private var ignoreJvmAndClasspathReads: Boolean = true
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX

        public fun matcher(matcher: SyscallMatcher): Builder = apply { this.matcher = matcher }

        public fun errno(errno: FaultErrno): Builder = apply { this.errno = errno }

        public fun skipOccurrences(count: Int): Builder =
            apply {
                require(count >= 0) { "skipOccurrences must be >= 0, got $count" }
                this.skipOccurrences = count
            }

        public fun maxInjections(count: Int): Builder =
            apply {
                require(count >= 1) { "maxInjections must be >= 1, got $count" }
                this.maxInjections = count
            }

        @JvmOverloads
        public fun requireMatched(required: Boolean = true): Builder = apply { this.requireMatched = required }

        @JvmOverloads
        public fun includeUnboundThreads(enabled: Boolean = true): Builder = apply { this.onlyWithinScopeTasks = !enabled }

        @JvmOverloads
        public fun ignoreJvmAndClasspathReads(ignore: Boolean = true): Builder = apply { this.ignoreJvmAndClasspathReads = ignore }

        public fun onUnsupportedPlatform(policy: OnUnsupportedPlatform): Builder = apply { this.onUnsupportedPlatform = policy }

        public fun build(): SyscallFault {
            val resolvedMatcher = checkNotNull(matcher) { "SyscallFault requires a matcher" }
            val resolvedErrno = checkNotNull(errno) { "SyscallFault requires an errno" }
            return SyscallFault(
                matcher = resolvedMatcher,
                errno = resolvedErrno,
                skipOccurrences = skipOccurrences,
                maxInjections = maxInjections,
                requireMatched = requireMatched,
                onlyWithinScopeTasks = onlyWithinScopeTasks,
                ignoreJvmAndClasspathReads = ignoreJvmAndClasspathReads,
                onUnsupportedPlatform = onUnsupportedPlatform,
            )
        }
    }

    public companion object {
        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}

/** Immutable diagnostic snapshot of one syscall notification replied to with a synthetic fault `errno`. */
public class FaultInjectionArrival internal constructor(
    public val injectionIndex: Int,
    public val elapsedMillis: Long,
    public val tid: Int,
    public val threadName: String,
    public val isVirtualThread: Boolean,
    public val syscallName: String,
    public val errno: FaultErrno,
    public val target: String?,
    public val matchedFrame: String?,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FaultInjectionArrival) return false
        return matchesIdentity(other) && matchesContext(other)
    }

    private fun matchesIdentity(other: FaultInjectionArrival): Boolean =
        injectionIndex == other.injectionIndex &&
            elapsedMillis == other.elapsedMillis &&
            tid == other.tid &&
            threadName == other.threadName &&
            isVirtualThread == other.isVirtualThread

    private fun matchesContext(other: FaultInjectionArrival): Boolean =
        syscallName == other.syscallName &&
            errno == other.errno &&
            target == other.target &&
            matchedFrame == other.matchedFrame

    override fun hashCode(): Int =
        Objects.hash(
            injectionIndex,
            elapsedMillis,
            tid,
            threadName,
            isVirtualThread,
            syscallName,
            errno,
            target,
            matchedFrame,
        )

    override fun toString(): String =
        buildString {
            append("FaultInjectionArrival(#")
            append(injectionIndex)
            append(", t=+")
            append(elapsedMillis)
            append("ms, tid=")
            append(tid)
            append(", thread=")
            append(ViolationDiagnostics.sanitizeAsciiText(threadName))
            append(if (isVirtualThread) " [virtual]" else " [platform]")
            append(", syscall=")
            append(syscallName)
            append(", errno=")
            append(errno.displayName)
            append('(')
            append(errno.code)
            append(')')
            target?.let { append(", ").append(ViolationDiagnostics.sanitizeAsciiText(it)) }
            matchedFrame?.let { append(", frame=").append(ViolationDiagnostics.sanitizeAsciiText(it)) }
            append(')')
        }
}

/** Return value and immutable fault-injection timeline produced by a scoped [SyscallFault] run. */
public class FaultInjectionResult<T> internal constructor(
    public val value: T,
    injected: List<FaultInjectionArrival>,
    public val skippedOccurrences: Int,
    public val staleDrops: Int,
) {
    /** Immutable list of committed fault injections in arrival order. */
    public val injected: List<FaultInjectionArrival> = java.util.List.copyOf(injected)

    public operator fun component1(): T = value

    public operator fun component2(): List<FaultInjectionArrival> = injected

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is FaultInjectionResult<*> &&
                    value == other.value &&
                    injected == other.injected &&
                    skippedOccurrences == other.skippedOccurrences &&
                    staleDrops == other.staleDrops
            )

    override fun hashCode(): Int = Objects.hash(value, injected, skippedOccurrences, staleDrops)

    override fun toString(): String = "FaultInjectionResult(value=${value?.toString() ?: "null"}, injected=$injected, skippedOccurrences=$skippedOccurrences, staleDrops=$staleDrops)"
}

/** Raised when a [SyscallFault] with `requireMatched = true` finishes without committing any fault injection. */
public class FaultNotTriggeredException internal constructor(
    public val skippedOccurrences: Int,
    public val staleDrops: Int,
    message: String,
) : ProfilerAssertionError(message)
