package dev.mazewall.kernelhound.api

import java.time.Duration
import kotlin.time.toJavaDuration

// @ref: docs/architecture/proposal-testing-profiler.md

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

/** Predicate matching syscalls to hold inside a [SyscallBarrier]. */
@FunctionalInterface
public fun interface SyscallMatcher {
    public fun matches(context: SyscallMatchContext): Boolean
}

/** Internal marker supplying a human-readable matcher description for [BarrierTimeoutException] diagnostics. */
internal interface DiagnosticSyscallMatcher : SyscallMatcher {
    fun describeForDiagnostics(): String
}

/** Internal marker for matchers inspecting live Java stacks, enabling matched-frame and near-miss origin diagnostics. */
internal interface StackAwareSyscallMatcher : DiagnosticSyscallMatcher {
    val stackClassPrefix: String?
        get() = null

    fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement?
}

/** Internal marker allowing [SyscallBarrierCoordinator] to skip forwarding open/path syscalls for write-only matchers. */
internal interface WriteOnlySyscallMatcher : DiagnosticSyscallMatcher {
    val targetPort: Int?
}

/** Internal marker allowing [SyscallBarrierCoordinator] to forward write and path-open syscalls without forwarding unrelated syscalls. */
internal interface PathOpenSyscallMatcher : DiagnosticSyscallMatcher

/**
 * Manual-release handle supplied to [KernelHound.withBarrierControl] and
 * [KernelHound.withBarrierControlVoid].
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

    /** Kotlin [kotlin.time.Duration] overload for [awaitParties]. */
    @JvmSynthetic
    public fun awaitParties(timeout: kotlin.time.Duration): List<BarrierArrival> = awaitParties(timeout.toJavaDuration())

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

/** Value-returning callback invoked inside [KernelHound.withBarrierControl]. */
@FunctionalInterface
public fun interface BarrierControlCallable<T> {
    @Throws(Exception::class)
    public fun call(control: BarrierControl): T
}

/** Void callback invoked inside [KernelHound.withBarrierControlVoid]. */
@FunctionalInterface
public fun interface BarrierControlAction {
    @Throws(Exception::class)
    public fun run(control: BarrierControl)
}

/** Factory helpers for common [SyscallMatcher] predicates. */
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

            override fun describeForDiagnostics(): String = "socketWriteContaining(port=$port, substring=\"$asciiSubstring\")"
        }
    }

    /** Matches any socket write-like syscall targeting [port]. */
    @JvmStatic
    public fun socketWriteToPort(port: Int): SyscallMatcher {
        require(port in MIN_PORT..MAX_PORT) { "port out of range: $port" }
        return object : WriteOnlySyscallMatcher {
            override val targetPort: Int = port

            override fun matches(context: SyscallMatchContext): Boolean = context.isWriteLike && context.fdMetadata?.peer?.port == port

            override fun describeForDiagnostics(): String = "socketWriteToPort(port=$port)"
        }
    }

    /**
     * Protocol-agnostic matcher holding socket write-like syscalls (`write`, `writev`, `sendto`, `sendmsg`,
     * `pwrite64`, `pwritev`, `pwritev2`) targeting [port] when the thread's live Java stack trace contains a
     * frame whose class name starts with [classNamePrefix] (and, when [methodName] is non-null, whose method
     * name equals [methodName]).
     *
     * This is the recommended matcher for TLS/HTTPS connections, binary database drivers, gRPC/protobuf,
     * UTF-16/compressed wire protocols, or any client whose wire bytes cannot be matched as plaintext ASCII:
     * matching is performed entirely against the kernel socket peer port and frozen Java stack without
     * parsing any wire protocol.
     *
     * Because this matcher is write-only, the barrier runtime intercepts only write-like syscalls (never
     * reads, `open*`, or `statx`). Ensure your connection pool and virtual-thread carrier pool have capacity
     * `>= parties` so all participating callers can reach the target socket write simultaneously.
     */
    @JvmStatic
    @JvmOverloads
    public fun socketWriteFromStack(
        port: Int,
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        require(port in MIN_PORT..MAX_PORT) { "port out of range: $port" }
        require(classNamePrefix.isNotBlank()) { "classNamePrefix must not be blank" }
        require(methodName == null || methodName.isNotBlank()) { "methodName must not be blank when provided" }
        return object : WriteOnlySyscallMatcher, StackAwareSyscallMatcher {
            override val targetPort: Int = port
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.isWriteLike &&
                    context.fdMetadata?.peer?.port == port &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String =
                buildString {
                    append("socketWriteFromStack(port=")
                    append(port)
                    append(", classPrefix=\"")
                    append(classNamePrefix)
                    append('"')
                    if (methodName != null) {
                        append(", method=\"")
                        append(methodName)
                        append('"')
                    }
                    append(')')
                }
        }
    }

    /** Type-safe [Class] overload of [socketWriteFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun socketWriteFromStack(
        port: Int,
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = socketWriteFromStack(port, requireStackClassName(callerClass), methodName)

    /**
     * Protocol-agnostic write-only matcher holding any socket or file write-like syscall (`write`, `writev`,
     * `sendto`, `sendmsg`, `pwrite64`, `pwritev`, `pwritev2`) whose live Java stack trace contains a frame
     * matching [classNamePrefix] (and optionally [methodName]).
     *
     * Useful when writes go to a Unix domain socket, dynamic port, pipe, or local file and you want
     * write-only interception without trapping reads or `open*`/`statx` syscalls.
     */
    @JvmStatic
    @JvmOverloads
    public fun writeFromStack(
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        require(classNamePrefix.isNotBlank()) { "classNamePrefix must not be blank" }
        require(methodName == null || methodName.isNotBlank()) { "methodName must not be blank when provided" }
        return object : WriteOnlySyscallMatcher, StackAwareSyscallMatcher {
            override val targetPort: Int? = null
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean = context.isWriteLike && findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String =
                buildString {
                    append("writeFromStack(classPrefix=\"")
                    append(classNamePrefix)
                    append('"')
                    if (methodName != null) {
                        append(", method=\"")
                        append(methodName)
                        append('"')
                    }
                    append(')')
                }
        }
    }

    /** Type-safe [Class] overload of [writeFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun writeFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = writeFromStack(requireStackClassName(callerClass), methodName)

    /**
     * Protocol-agnostic write-only matcher holding any non-stdio (`fd > 2`) socket or file write-like
     * syscall (`write`, `writev`, `sendto`, `sendmsg`, `pwrite64`, `pwritev`, `pwritev2`) whose live
     * Java stack trace contains a frame matching [classNamePrefix] (and optionally [methodName]).
     *
     * Fails closed when `fdMetadata` is `null` or `fd <= 2`, preventing stdin/stdout/stderr logging
     * (such as SLF4J writes to `fd=2`) from triggering barriers or fault injections meant for sockets,
     * pipes, or regular files. Use [writeFromStack] when targeting `fd=1` stdout or `fd=2` stderr.
     */
    @JvmStatic
    @JvmOverloads
    public fun nonStdioWriteFromStack(
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        validateStackFilter(classNamePrefix, methodName)
        return object : WriteOnlySyscallMatcher, StackAwareSyscallMatcher {
            override val targetPort: Int? = null
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean {
                val fd = context.fdMetadata?.fd ?: return false
                return context.isWriteLike && fd > STDERR_FD && findMatchingFrame(context.stackTrace) != null
            }

            override fun describeForDiagnostics(): String = formatStackMatcher("nonStdioWriteFromStack", classNamePrefix, methodName)
        }
    }

    /** Type-safe [Class] overload of [nonStdioWriteFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun nonStdioWriteFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = nonStdioWriteFromStack(requireStackClassName(callerClass), methodName)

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

            override fun describeForDiagnostics(): String = "fileWritePathContaining(\"$pathSubstring\")"
        }
    }

    /**
     * Protocol-agnostic matcher matching regular-file write-like syscalls (including write-intent
     * `open*`, `rename*`, `unlink*`, `truncate`, and writes to regular-file descriptors) whose live
     * Java stack trace contains a frame whose class name starts with [classNamePrefix] (and, when
     * [methodName] is non-null, whose method name equals [methodName]).
     *
     * Descriptors classified as sockets or event-loop selectors are excluded.
     */
    @JvmStatic
    @JvmOverloads
    public fun fileWriteFromStack(
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        validateStackFilter(classNamePrefix, methodName)
        return object : PathOpenSyscallMatcher, StackAwareSyscallMatcher {
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.isWriteLike &&
                    isRegularFileTarget(context) &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String = formatStackMatcher("fileWriteFromStack", classNamePrefix, methodName)
        }
    }

    /** Type-safe [Class] overload of [fileWriteFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun fileWriteFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = fileWriteFromStack(requireStackClassName(callerClass), methodName)

    /**
     * Protocol-agnostic matcher matching descriptor-creation syscalls (`open`, `openat`, `openat2`,
     * `creat`, `socket`) whose live Java stack trace contains a frame whose class name starts with
     * [classNamePrefix] (and, when [methodName] is non-null, whose method name equals [methodName]).
     *
     * Primarily intended for [SyscallFault] injection (such as `EMFILE` or `EACCES`).
     */
    @JvmStatic
    @JvmOverloads
    public fun openFromStack(
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        validateStackFilter(classNamePrefix, methodName)
        return object : PathOpenSyscallMatcher, StackAwareSyscallMatcher {
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.syscallName in OPEN_LIKE_SYSCALL_NAMES &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String = formatStackMatcher("openFromStack", classNamePrefix, methodName)
        }
    }

    /** Type-safe [Class] overload of [openFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun openFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = openFromStack(requireStackClassName(callerClass), methodName)

    /**
     * Protocol-agnostic matcher matching `connect(2)` syscalls (optionally restricted to [port])
     * whose live Java stack trace contains a frame whose class name starts with [classNamePrefix]
     * (and, when [methodName] is non-null, whose method name equals [methodName]).
     *
     * Usable in both [KernelHound.withBarrier] / [KernelHound.withBarrierControl] and
     * [KernelHound.withFault].
     */
    @JvmStatic
    @JvmOverloads
    public fun connectFromStack(
        classNamePrefix: String,
        methodName: String? = null,
        port: Int? = null,
    ): SyscallMatcher {
        validateStackFilter(classNamePrefix, methodName)
        port?.let { require(it in MIN_PORT..MAX_PORT) { "port out of range: $it" } }
        return object : PathOpenSyscallMatcher, StackAwareSyscallMatcher {
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.syscallName == CONNECT_SYSCALL_NAME &&
                    (port == null || context.fdMetadata?.peer?.port == port) &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String =
                buildString {
                    append("connectFromStack(")
                    if (port != null) {
                        append("port=").append(port).append(", ")
                    }
                    append("classPrefix=\"").append(classNamePrefix).append('"')
                    if (methodName != null) {
                        append(", method=\"").append(methodName).append('"')
                    }
                    append(')')
                }
        }
    }

    /** Type-safe [Class] overload of [connectFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun connectFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
        port: Int? = null,
    ): SyscallMatcher = connectFromStack(requireStackClassName(callerClass), methodName, port)

    /**
     * Matches `connect(2)` syscalls targeting [port].
     *
     * Usable in both [KernelHound.withBarrier] / [KernelHound.withBarrierControl] and
     * [KernelHound.withFault].
     */
    @JvmStatic
    public fun connectToPort(port: Int): SyscallMatcher {
        require(port in MIN_PORT..MAX_PORT) { "port out of range: $port" }
        return object : PathOpenSyscallMatcher {
            override fun matches(context: SyscallMatchContext): Boolean =
                context.syscallName == CONNECT_SYSCALL_NAME &&
                    context.fdMetadata?.peer?.port == port

            override fun describeForDiagnostics(): String = "connectToPort(port=$port)"
        }
    }

    /** Matches syscalls invoked from a stack frame matching [classNamePrefix] and [methodName]. */
    @JvmStatic
    public fun stackFrameMatching(
        classNamePrefix: String,
        methodName: String,
    ): SyscallMatcher {
        require(classNamePrefix.isNotBlank()) { "classNamePrefix must not be blank" }
        require(methodName.isNotBlank()) { "methodName must not be blank" }
        return object : StackAwareSyscallMatcher {
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean = findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String = "stackFrameMatching(classPrefix=\"$classNamePrefix\", method=\"$methodName\")"
        }
    }

    /** Type-safe [Class] overload of [stackFrameMatching] matching frames starting with `callerClass.name`. */
    @JvmStatic
    public fun stackFrameMatching(
        callerClass: Class<*>,
        methodName: String,
    ): SyscallMatcher = stackFrameMatching(requireStackClassName(callerClass), methodName)

    private fun requireStackClassName(callerClass: Class<*>): String {
        require(!callerClass.isPrimitive && !callerClass.isArray) {
            "callerClass must be a non-array, non-primitive class: ${callerClass.name}"
        }
        return callerClass.name
    }

    private fun validateStackFilter(
        classNamePrefix: String,
        methodName: String?,
    ) {
        require(classNamePrefix.isNotBlank()) { "classNamePrefix must not be blank" }
        require(methodName == null || methodName.isNotBlank()) { "methodName must not be blank when provided" }
    }

    private fun isRegularFileTarget(context: SyscallMatchContext): Boolean {
        val meta = context.fdMetadata
        return if (meta != null) {
            meta.kind in REGULAR_FILE_KINDS
        } else {
            context.pathOperand != null
        }
    }

    private fun formatStackMatcher(
        factoryName: String,
        classNamePrefix: String,
        methodName: String?,
    ): String =
        buildString {
            append(factoryName)
            append("(classPrefix=\"")
            append(classNamePrefix)
            append('"')
            if (methodName != null) {
                append(", method=\"")
                append(methodName)
                append('"')
            }
            append(')')
        }

    private fun findStackFrame(
        stack: List<StackTraceElement>,
        classNamePrefix: String,
        methodName: String?,
    ): StackTraceElement? =
        stack.firstOrNull { frame ->
            frame.className.startsWith(classNamePrefix) &&
                (methodName == null || frame.methodName == methodName)
        }

    private val REGULAR_FILE_KINDS: Set<FdKind> =
        setOf(
            FdKind.REGULAR_FILE_APP,
            FdKind.REGULAR_FILE_TEMP,
            FdKind.REGULAR_FILE_CLASSPATH,
            FdKind.REGULAR_FILE_ETC_RESOLVER,
        )

    private val OPEN_LIKE_SYSCALL_NAMES: Set<String> =
        setOf(
            "open",
            "openat",
            "openat2",
            "creat",
            "socket",
        )

    private const val CONNECT_SYSCALL_NAME = "connect"
    private const val STDERR_FD = 2
    private const val MIN_PORT = 1
    private const val MAX_PORT = 65_535
}

/** Immutable specification for a deterministic `seccomp_unotify` syscall barrier (Feature 4). */
public class SyscallBarrier private constructor(
    public val parties: Int,
    public val timeout: Duration,
    public val matcher: SyscallMatcher,
    public val releaseOrder: BarrierReleaseOrder,
    public val staggerDelay: Duration,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
) {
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
