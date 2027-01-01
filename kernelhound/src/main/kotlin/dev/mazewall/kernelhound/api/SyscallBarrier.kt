package dev.mazewall.kernelhound.api

import java.time.Duration
import kotlin.time.toJavaDuration

// @ref: docs/architecture/proposal-testing-profiler.md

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

    /**
     * Protocol-agnostic matcher matching durability sync syscalls (`fsync`, `fdatasync`) whose live
     * Java stack trace contains a frame matching [classNamePrefix] (and optionally [methodName]).
     *
     * Intended for WAL/commit crash-consistency testing via [KernelHound.withFault] (`EIO`/`ENOSPC`)
     * or deterministic hold points via [KernelHound.withBarrier].
     */
    @JvmStatic
    @JvmOverloads
    public fun fsyncFromStack(
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        validateStackFilter(classNamePrefix, methodName)
        return object : PathOpenSyscallMatcher, StackAwareSyscallMatcher {
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.syscallName in FSYNC_SYSCALL_NAMES &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String = formatStackMatcher("fsyncFromStack", classNamePrefix, methodName)
        }
    }

    /** Type-safe [Class] overload of [fsyncFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun fsyncFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = fsyncFromStack(requireStackClassName(callerClass), methodName)

    /**
     * Protocol-agnostic matcher matching atomic rename syscalls (`rename`, `renameat`, `renameat2`)
     * whose live Java stack trace contains a frame matching [classNamePrefix] (and optionally [methodName]).
     */
    @JvmStatic
    @JvmOverloads
    public fun renameFromStack(
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        validateStackFilter(classNamePrefix, methodName)
        return object : PathOpenSyscallMatcher, StackAwareSyscallMatcher {
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.syscallName in RENAME_SYSCALL_NAMES &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String = formatStackMatcher("renameFromStack", classNamePrefix, methodName)
        }
    }

    /** Type-safe [Class] overload of [renameFromStack] matching frames starting with `callerClass.name`. */
    @JvmStatic
    @JvmOverloads
    public fun renameFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = renameFromStack(requireStackClassName(callerClass), methodName)

    /**
     * Protocol-agnostic read-only matcher targeting socket read-like syscalls (`read`, `readv`,
     * `recvfrom`, `recvmsg`, `recvmmsg`) connected to [port] whose live Java stack trace contains a
     * frame matching [classNamePrefix] (and optionally [methodName]).
     *
     * Primarily intended for mid-response fault injection (`ECONNRESET`/`ETIMEDOUT`) and read-phase
     * barrier holds without forwarding unrelated write or path syscalls.
     */
    @JvmStatic
    @JvmOverloads
    public fun socketReadFromStack(
        port: Int,
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        require(port in MIN_PORT..MAX_PORT) { "port out of range: $port" }
        validateStackFilter(classNamePrefix, methodName)
        return object : ReadOnlySyscallMatcher, StackAwareSyscallMatcher {
            override val targetPort: Int = port
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.syscallName in SOCKET_READ_SYSCALL_NAMES &&
                    context.fdMetadata?.peer?.port == port &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String =
                buildString {
                    append("socketReadFromStack(port=").append(port)
                    append(", classPrefix=\"").append(classNamePrefix).append('"')
                    if (methodName != null) {
                        append(", method=\"").append(methodName).append('"')
                    }
                    append(')')
                }
        }
    }

    /** Type-safe [Class] overload of port-filtered [socketReadFromStack]. */
    @JvmStatic
    @JvmOverloads
    public fun socketReadFromStack(
        port: Int,
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = socketReadFromStack(port, requireStackClassName(callerClass), methodName)

    /**
     * Port-optional [socketReadFromStack] matching socket read-like syscalls on any network/DB/DNS
     * socket FD whose live Java stack trace matches [classNamePrefix] (and optionally [methodName]).
     */
    @JvmStatic
    @JvmOverloads
    public fun socketReadFromStack(
        classNamePrefix: String,
        methodName: String? = null,
    ): SyscallMatcher {
        validateStackFilter(classNamePrefix, methodName)
        return object : ReadOnlySyscallMatcher, StackAwareSyscallMatcher {
            override val targetPort: Int? = null
            override val stackClassPrefix: String = classNamePrefix

            override fun findMatchingFrame(stack: List<StackTraceElement>): StackTraceElement? = findStackFrame(stack, classNamePrefix, methodName)

            override fun matches(context: SyscallMatchContext): Boolean =
                context.syscallName in SOCKET_READ_SYSCALL_NAMES &&
                    context.fdMetadata?.kind in SOCKET_FD_KINDS &&
                    findMatchingFrame(context.stackTrace) != null

            override fun describeForDiagnostics(): String = formatStackMatcher("socketReadFromStack", classNamePrefix, methodName)
        }
    }

    /** Type-safe [Class] overload of port-optional [socketReadFromStack]. */
    @JvmStatic
    @JvmOverloads
    public fun socketReadFromStack(
        callerClass: Class<*>,
        methodName: String? = null,
    ): SyscallMatcher = socketReadFromStack(requireStackClassName(callerClass), methodName)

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
}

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

private val SOCKET_FD_KINDS: Set<FdKind> =
    setOf(
        FdKind.DB_SOCKET,
        FdKind.DNS_SOCKET,
        FdKind.EXTERNAL_NETWORK_SOCKET,
    )

private val FSYNC_SYSCALL_NAMES: Set<String> = setOf("fsync", "fdatasync")

private val RENAME_SYSCALL_NAMES: Set<String> = setOf("rename", "renameat", "renameat2")

private val SOCKET_READ_SYSCALL_NAMES: Set<String> =
    setOf("read", "readv", "recvfrom", "recvmsg", "recvmmsg")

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
