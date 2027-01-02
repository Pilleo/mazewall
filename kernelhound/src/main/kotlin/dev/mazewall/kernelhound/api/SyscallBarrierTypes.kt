package dev.mazewall.kernelhound.api

import java.time.Duration
import java.util.Objects
import java.util.function.Predicate

// @ref: docs/architecture/proposal-testing-profiler.md

private const val STDERR_FD = 2
private const val MIN_PORT = 1
private const val MAX_PORT = 65_535

private val REGULAR_FILE_KINDS: Set<FdKind> =
    setOf(
        FdKind.REGULAR_FILE_APP,
        FdKind.REGULAR_FILE_TEMP,
        FdKind.REGULAR_FILE_CLASSPATH,
        FdKind.REGULAR_FILE_ETC_RESOLVER,
    )

private val SOCKET_FD_KINDS: Set<FdKind> =
    setOf(
        FdKind.DB_SOCKET,
        FdKind.DNS_SOCKET,
        FdKind.EXTERNAL_NETWORK_SOCKET,
    )

private val FSYNC_SYSCALL_NAMES: Set<String> = setOf("fsync", "fdatasync")
private val RENAME_SYSCALL_NAMES: Set<String> = setOf("rename", "renameat", "renameat2")
private val SOCKET_READ_SYSCALL_NAMES: Set<String> = setOf("read", "readv", "recvfrom", "recvmsg", "recvmmsg")
private val FILE_READ_SYSCALL_NAMES: Set<String> = setOf("read", "readv", "pread64", "preadv", "preadv2", "open", "openat", "openat2")
private val OPEN_LIKE_SYSCALL_NAMES: Set<String> = setOf("open", "openat", "openat2", "creat", "socket")
private const val CONNECT_SYSCALL_NAME = "connect"

/** Release ordering once all expected parties reach a [SyscallBarrier]. */
public enum class BarrierReleaseOrder {
    SIMULTANEOUS,
    FIFO_STAGGERED,
}

/** Read-only context supplied to a [SyscallMatcher] for one intercepted syscall notification. */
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

/** Closed syscall target selector for [SyscallMatcher.Targeted]. */
public sealed interface SyscallTarget {
    public fun matches(context: SyscallMatchContext): Boolean

    public fun describe(): String

    /** Matches socket write-like syscalls (`write`, `writev`, `sendto`, `sendmsg`, etc.). */
    public data class SocketWrite
        @JvmOverloads
        constructor(
        public val port: Int? = null,
        public val payloadSubstring: String? = null,
    ) : SyscallTarget {
        init {
            port?.let { require(it in MIN_PORT..MAX_PORT) { "port out of range: $it" } }
            payloadSubstring?.let { require(it.isNotEmpty()) { "payloadSubstring must not be empty" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean =
            context.isWriteLike &&
                (port == null || context.fdMetadata?.peer?.port == port) &&
                (payloadSubstring == null || payloadSubstring in context.payloadPreview)

        override fun describe(): String = formatTarget("SocketWrite", port = port, payloadSubstring = payloadSubstring)
    }

    /** Matches regular-file write-like syscalls (including write-intent `open*`, `rename*`, `unlink*`, `truncate`). */
    public data class FileWrite
        @JvmOverloads
        constructor(
        public val pathSubstring: String? = null,
        public val payloadSubstring: String? = null,
    ) : SyscallTarget {
        init {
            pathSubstring?.let { require(it.isNotEmpty()) { "pathSubstring must not be empty" } }
            payloadSubstring?.let { require(it.isNotEmpty()) { "payloadSubstring must not be empty" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean {
            if (!context.isWriteLike) return false
            val matchesTarget =
                if (pathSubstring != null) {
                    val target = context.pathOperand ?: context.fdMetadata?.path
                    target != null && pathSubstring in target
                } else {
                    isRegularFileTarget(context)
                }
            return matchesTarget && (payloadSubstring == null || payloadSubstring in context.payloadPreview)
        }

        override fun describe(): String = formatTarget("FileWrite", pathSubstring = pathSubstring, payloadSubstring = payloadSubstring)
    }

    /** Matches any socket or file write-like syscall. */
    public data class AnyWrite
        @JvmOverloads
        constructor(
        public val payloadSubstring: String? = null,
        public val nonStdioOnly: Boolean = false,
    ) : SyscallTarget {
        init {
            payloadSubstring?.let { require(it.isNotEmpty()) { "payloadSubstring must not be empty" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean {
            val fdOk = !nonStdioOnly || (context.fdMetadata?.fd ?: -1) > STDERR_FD
            val payloadOk = payloadSubstring == null || payloadSubstring in context.payloadPreview
            return context.isWriteLike && fdOk && payloadOk
        }

        override fun describe(): String = formatTarget("AnyWrite", payloadSubstring = payloadSubstring, nonStdioOnly = nonStdioOnly)
    }

    /** Matches socket read-like syscalls (`read`, `readv`, `recvfrom`, `recvmsg`, `recvmmsg`). */
    public data class SocketRead
        @JvmOverloads
        constructor(
        public val port: Int? = null,
    ) : SyscallTarget {
        init {
            port?.let { require(it in MIN_PORT..MAX_PORT) { "port out of range: $it" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean {
            if (context.syscallName !in SOCKET_READ_SYSCALL_NAMES) return false
            return if (port != null) {
                context.fdMetadata?.peer?.port == port
            } else {
                context.fdMetadata?.kind in SOCKET_FD_KINDS
            }
        }

        override fun describe(): String = formatTarget("SocketRead", port = port)
    }

    /** Matches regular-file read-like syscalls. */
    public data class FileRead
        @JvmOverloads
        constructor(
        public val pathSubstring: String? = null,
    ) : SyscallTarget {
        init {
            pathSubstring?.let { require(it.isNotEmpty()) { "pathSubstring must not be empty" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean {
            if (context.syscallName !in FILE_READ_SYSCALL_NAMES) return false
            return if (pathSubstring != null) {
                val target = context.pathOperand ?: context.fdMetadata?.path
                target != null && pathSubstring in target
            } else {
                isRegularFileTarget(context)
            }
        }

        override fun describe(): String = formatTarget("FileRead", pathSubstring = pathSubstring)
    }

    /** Matches descriptor-creation syscalls (`open`, `openat`, `openat2`, `creat`, `socket`). */
    public data class Open
        @JvmOverloads
        constructor(
        public val pathSubstring: String? = null,
    ) : SyscallTarget {
        init {
            pathSubstring?.let { require(it.isNotEmpty()) { "pathSubstring must not be empty" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean {
            if (context.syscallName !in OPEN_LIKE_SYSCALL_NAMES) return false
            return pathSubstring == null || (context.pathOperand?.contains(pathSubstring) == true)
        }

        override fun describe(): String = formatTarget("Open", pathSubstring = pathSubstring)
    }

    /** Matches `connect(2)` syscalls, optionally restricted to [port]. */
    public data class Connect
        @JvmOverloads
        constructor(
        public val port: Int? = null,
    ) : SyscallTarget {
        init {
            port?.let { require(it in MIN_PORT..MAX_PORT) { "port out of range: $it" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean =
            context.syscallName == CONNECT_SYSCALL_NAME &&
                (port == null || context.fdMetadata?.peer?.port == port)

        override fun describe(): String = formatTarget("Connect", port = port)
    }

    /** Matches durability sync syscalls (`fsync`, `fdatasync`). */
    public data class Fsync
        @JvmOverloads
        constructor(
        public val pathSubstring: String? = null,
    ) : SyscallTarget {
        init {
            pathSubstring?.let { require(it.isNotEmpty()) { "pathSubstring must not be empty" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean {
            if (context.syscallName !in FSYNC_SYSCALL_NAMES) return false
            if (pathSubstring == null) return true
            val target = context.pathOperand ?: context.fdMetadata?.path
            return target != null && pathSubstring in target
        }

        override fun describe(): String = formatTarget("Fsync", pathSubstring = pathSubstring)
    }

    /** Matches atomic rename syscalls (`rename`, `renameat`, `renameat2`). */
    public data class Rename
        @JvmOverloads
        constructor(
        public val pathSubstring: String? = null,
    ) : SyscallTarget {
        init {
            pathSubstring?.let { require(it.isNotEmpty()) { "pathSubstring must not be empty" } }
        }

        override fun matches(context: SyscallMatchContext): Boolean {
            if (context.syscallName !in RENAME_SYSCALL_NAMES) return false
            if (pathSubstring == null) return true
            val target = context.pathOperand ?: context.fdMetadata?.path
            return target != null && pathSubstring in target
        }

        override fun describe(): String = formatTarget("Rename", pathSubstring = pathSubstring)
    }

    /** Matches any trapped syscall. */
    public data object AnyTrapped : SyscallTarget {
        override fun matches(context: SyscallMatchContext): Boolean = true

        override fun describe(): String = "AnyTrapped"
    }
}

/** Closed live-Java stack frame filter for [SyscallMatcher.Targeted]. */
public sealed interface StackFrameFilter {
    public fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement?

    public fun describe(): String

    /** Matches regardless of the calling Java stack trace. */
    public data object AnyFrame : StackFrameFilter {
        override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = null

        override fun describe(): String = "AnyFrame"
    }

    /** Matches when the live Java stack contains a frame starting with [classNamePrefix] (and matching [methodName] if provided). */
    public data class Matching
        @JvmOverloads
        constructor(
        public val classNamePrefix: String,
        public val methodName: String? = null,
    ) : StackFrameFilter {
        init {
            require(classNamePrefix.isNotBlank()) { "classNamePrefix must not be blank" }
            require(methodName == null || methodName.isNotBlank()) { "methodName must not be blank when provided" }
        }

        override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? =
            stack.firstOrNull { frame ->
                frame.className.startsWith(classNamePrefix) &&
                    (methodName == null || frame.methodName == methodName)
            }

        override fun describe(): String =
            buildString {
                append("stack(").append(classNamePrefix)
                if (methodName != null) append('#').append(methodName)
                append(')')
            }

        public companion object {
            @JvmStatic
            @JvmOverloads
            public fun of(
                classNamePrefix: String,
                methodName: String? = null,
            ): Matching = Matching(classNamePrefix, methodName)

            @JvmStatic
            @JvmOverloads
            public fun of(
                callerClass: Class<*>,
                methodName: String? = null,
            ): Matching {
                require(!callerClass.isPrimitive && !callerClass.isArray) {
                    "callerClass must be a non-array, non-primitive class: ${callerClass.name}"
                }
                return Matching(callerClass.name, methodName)
            }
        }
    }
}

/** Closed syscall matcher ADT used by [SyscallBarrier] and [SyscallFault]. */
public sealed interface SyscallMatcher {
    public fun matches(context: SyscallMatchContext): Boolean

    public fun describeForDiagnostics(): String

    /** Structured matcher targeting a closed [SyscallTarget] and optional [StackFrameFilter]. */
    public data class Targeted
        @JvmOverloads
        constructor(
        public val target: SyscallTarget,
        public val stackFilter: StackFrameFilter = StackFrameFilter.AnyFrame,
    ) : SyscallMatcher {
        override fun matches(context: SyscallMatchContext): Boolean {
            if (!target.matches(context)) return false
            return when (stackFilter) {
                StackFrameFilter.AnyFrame -> true
                is StackFrameFilter.Matching -> stackFilter.findMatchingFrame(context.stackTrace) != null
            }
        }

        override fun describeForDiagnostics(): String =
            when (stackFilter) {
                StackFrameFilter.AnyFrame -> target.describe()
                is StackFrameFilter.Matching -> "${target.describe()}@${stackFilter.describe()}"
            }
    }

    /** Custom predicate escape hatch when [SyscallTarget] cannot express a condition. */
    public class Custom(
        public val description: String,
        public val predicate: Predicate<SyscallMatchContext>,
    ) : SyscallMatcher {
        init {
            require(description.isNotBlank()) { "description must not be blank" }
        }

        override fun matches(context: SyscallMatchContext): Boolean = predicate.test(context)

        override fun describeForDiagnostics(): String = "Custom($description)"

        override fun equals(other: Any?): Boolean = this === other || (other is Custom && description == other.description && predicate == other.predicate)

        override fun hashCode(): Int = Objects.hash(description, predicate)

        override fun toString(): String = "SyscallMatcher.Custom($description)"
    }

    public companion object {
        @JvmStatic
        @JvmOverloads
        public fun on(
            target: SyscallTarget,
            stackFilter: StackFrameFilter = StackFrameFilter.AnyFrame,
        ): Targeted = Targeted(target, stackFilter)

        @JvmStatic
        public fun custom(
            description: String,
            predicate: Predicate<SyscallMatchContext>,
        ): Custom = Custom(description, predicate)
    }
}

private fun isRegularFileTarget(context: SyscallMatchContext): Boolean {
    val meta = context.fdMetadata
    return if (meta != null) meta.kind in REGULAR_FILE_KINDS else context.pathOperand != null
}

private fun formatTarget(
    name: String,
    port: Int? = null,
    pathSubstring: String? = null,
    payloadSubstring: String? = null,
    nonStdioOnly: Boolean = false,
): String {
    val args = ArrayList<String>(3)
    port?.let { args += "port=$it" }
    pathSubstring?.let { args += "path=\"$it\"" }
    payloadSubstring?.let { args += "payload=\"$it\"" }
    if (nonStdioOnly) args += "nonStdioOnly=true"
    return if (args.isEmpty()) name else "$name(${args.joinToString(", ")})"
}

/**
 * Manual-release handle supplied to [KernelHound.withBarrierControl] and
 * [KernelHound.withBarrierControlValue].
 *
 * Once `parties` notifications commit, the coordinator enters `ArrivedHeld`, wakes [awaitParties]
 * callers, and keeps those threads frozen in `seccomp_unotify` until either [release] is called,
 * the scoped block exits, or the barrier's watchdog timeout elapses. If the watchdog timeout
 * elapses while already in `ArrivedHeld`, held notifications are released cleanly (transitioning
 * to `Released` rather than failing the test with [BarrierTimeoutException]) so tracees can never
 * remain permanently frozen.
 */
public interface BarrierControl {
    /** Number of committed barrier arrivals observed so far. */
    public val arrivedCount: Int

    /** Returns `true` once held notifications have been released (via [release], scope exit, or timeout). */
    public val isReleased: Boolean

    /**
     * Blocks until `parties` committed arrivals are held (or the barrier times out / exits).
     *
     * Returns an immutable snapshot of committed [BarrierArrival] records. Throws
     * [BarrierTimeoutException] if the barrier times out while still waiting for `parties`.
     */
    @Throws(InterruptedException::class)
    public fun awaitParties(): List<BarrierArrival>

    /**
     * Blocks for up to [timeout] until `parties` committed arrivals are held.
     *
     * Throws [IllegalArgumentException] if [timeout] is zero or negative. Throws
     * [BarrierTimeoutException] if [timeout] elapses while still waiting or if the barrier
     * times out globally; held notifications remain owned by the barrier watchdog until release.
     */
    @Throws(InterruptedException::class)
    public fun awaitParties(timeout: Duration): List<BarrierArrival>

    /**
     * Releases all currently held parties if the barrier has reached `ArrivedHeld`, honoring
     * [SyscallBarrier.releaseOrder] and [SyscallBarrier.staggerDelay].
     *
     * Idempotent: if already released or timed out, returns committed arrivals without
     * double-releasing. If still waiting with fewer than `parties` committed, performs no
     * release and returns the currently committed arrivals.
     */
    public fun release(): List<BarrierArrival>
}

/** Value-returning callback invoked inside [KernelHound.withBarrierControlValue]. */
@FunctionalInterface
public fun interface BarrierControlCallable<T> {
    @Throws(Exception::class)
    public fun call(control: BarrierControl): T
}

/** Void callback invoked inside [KernelHound.withBarrierControl]. */
@FunctionalInterface
public fun interface BarrierControlAction {
    @Throws(Exception::class)
    public fun run(control: BarrierControl)
}
