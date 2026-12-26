package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus
import java.time.Instant
import java.util.Locale
import java.util.Objects

// @ref: docs/architecture/proposal-testing-profiler.md

/** Platform/kernel unavailability policy for [TestProfiler] assertions. */
@MazewallExperimental
@ApiStatus.Experimental
public enum class OnUnsupportedPlatform {
    /** Skip via `TestAbortedException` off Linux; fail closed on Linux when `USER_NOTIF` is unavailable. */
    SKIP_NON_LINUX_FAIL_LINUX,

    /** Skip via `TestAbortedException` on any unsupported OS or kernel. */
    SKIP_ALWAYS,

    /** Always throw `UnsupportedPlatformException` / `UnsupportedKernelFeatureException`. */
    FAIL_ALWAYS,
}

/** Rule identifiers reported by [KernelViolation] and [MazewallAssertionError]. */
@MazewallExperimental
@ApiStatus.Experimental
public enum class ViolationRule {
    FORBID_EXTERNAL_NETWORK,
    FORBID_DNS_LOOKUP,
    FORBID_DISK_IO,
    MAX_DB_ROUNDTRIPS_EXCEEDED,
    MAX_DB_BYTES_EXCEEDED,
    CONCURRENT_FD_SHARING,
    ORPHANED_ASYNC_IO,
    FD_LEAK_DETECTED,
    BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
    BLOCKING_SOCKET_ON_NONBLOCKING_THREAD,
    BLOCKING_SLEEP_ON_NONBLOCKING_THREAD,
    BLOCKING_POLL_ON_NONBLOCKING_THREAD,
    CONTENDED_FUTEX_ON_NONBLOCKING_THREAD,
    FUTEX_CONTENTION_BUDGET_EXCEEDED,
}

/** Classified descriptor kinds derived from kernel `fstat`, socket options, and `/proc/self/fd`. */
@MazewallExperimental
@ApiStatus.Experimental
public enum class FdKind {
    DB_SOCKET,
    DNS_SOCKET,
    EXTERNAL_NETWORK_SOCKET,
    REGULAR_FILE_CLASSPATH,
    REGULAR_FILE_TEMP,
    REGULAR_FILE_ETC_RESOLVER,
    REGULAR_FILE_APP,
    EVENT_LOOP_SELECTOR,
    OTHER,
}

/** Immutable snapshot of kernel metadata captured for an inspected file descriptor. */
@MazewallExperimental
@ApiStatus.Experimental
public class ObservedFdMetadata internal constructor(
    public val fd: Int,
    public val kind: FdKind,
    public val nonBlocking: Boolean,
    public val path: String?,
    public val peer: NetworkEndpoint?,
    public val soCookie: Long,
    public val device: Long,
    public val inode: Long,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is ObservedFdMetadata &&
                    fd == other.fd &&
                    kind == other.kind &&
                    nonBlocking == other.nonBlocking &&
                    path == other.path &&
                    peer == other.peer &&
                    soCookie == other.soCookie &&
                    device == other.device &&
                    inode == other.inode
            )

    override fun hashCode(): Int = Objects.hash(fd, kind, nonBlocking, path, peer, soCookie, device, inode)

    override fun toString(): String =
        buildString {
            append("fd=")
            append(fd)
            append(", kind=")
            append(kind)
            if (path != null) {
                append(", path=")
                append(path)
            }
            if (peer != null) {
                append(", peer=")
                append(peer)
            }
            append(", O_NONBLOCK=")
            append(nonBlocking)
            if (soCookie != 0L) {
                append(", cookie=0x")
                append(java.lang.Long.toUnsignedString(soCookie, HEX_RADIX))
            }
        }

    private companion object {
        private const val HEX_RADIX = 16
    }
}

internal data class ViolationThread(
    val tid: Int,
    val logicalThreadId: Long,
    val threadName: String,
    val isVirtualThread: Boolean,
)

internal data class ViolationTiming(
    val offsetMillis: Double,
    val afterScopeClose: Boolean,
    val recordedAt: Instant = Instant.now(),
)

/** Structured diagnostic record for a single kernel-level rule violation. */
@MazewallExperimental
@ApiStatus.Experimental
public class KernelViolation internal constructor(
    public val rule: ViolationRule,
    public val syscallName: String,
    public val syscallNumber: Int,
    private val thread: ViolationThread,
    private val timing: ViolationTiming,
    public val fdMetadata: ObservedFdMetadata?,
    public val detail: String,
    stackTrace: List<StackTraceElement>,
) {
    public val tid: Int get() = thread.tid
    public val logicalThreadId: Long get() = thread.logicalThreadId
    public val threadName: String get() = thread.threadName
    public val isVirtualThread: Boolean get() = thread.isVirtualThread
    public val offsetMillis: Double get() = timing.offsetMillis
    public val afterScopeClose: Boolean get() = timing.afterScopeClose
    public val recordedAt: Instant get() = timing.recordedAt

    /** Immutable snapshot of the offending thread's Java stack frames captured while frozen in kernel space. */
    public val stackTrace: List<StackTraceElement> = java.util.List.copyOf(stackTrace)

    public fun formatReport(): String =
        buildString {
            val formattedOffset = "%.1f".format(Locale.ROOT, offsetMillis)
            val timingLabel = if (afterScopeClose) "+${formattedOffset}ms AFTER scope closed" else "+${formattedOffset}ms"
            append("Rule: ")
            append(rule)
            append(" (")
            append(timingLabel)
            append(")\n")
            append("  Syscall: ")
            append(syscallName)
            append(" (#")
            append(syscallNumber)
            append(") | tid=")
            append(tid)
            append(" | Thread='")
            append(threadName)
            append("' (id=")
            append(logicalThreadId)
            append(", isVirtual=")
            append(isVirtualThread)
            append(")\n")
            if (fdMetadata != null) {
                append("  FD: ")
                append(fdMetadata)
                append('\n')
            }
            if (detail.isNotEmpty()) {
                append("  Detail: ")
                append(detail)
                append('\n')
            }
            if (stackTrace.isNotEmpty()) {
                append("  Stack at syscall freeze:\n")
                for (frame in stackTrace.take(MAX_REPORT_FRAMES)) {
                    append("    at ")
                    append(frame)
                    append('\n')
                }
            }
        }

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is KernelViolation &&
                    rule == other.rule &&
                    syscallName == other.syscallName &&
                    syscallNumber == other.syscallNumber &&
                    thread == other.thread &&
                    afterScopeClose == other.afterScopeClose &&
                    fdMetadata == other.fdMetadata &&
                    detail == other.detail &&
                    stackTrace == other.stackTrace
            )

    override fun hashCode(): Int = Objects.hash(rule, syscallName, syscallNumber, thread, afterScopeClose, fdMetadata, detail, stackTrace)

    override fun toString(): String = formatReport().trimEnd()

    private companion object {
        private const val MAX_REPORT_FRAMES = 16
    }
}

/** Assertion failure raised when one or more [KernelViolation] rules trip. */
@MazewallExperimental
@ApiStatus.Experimental
public class MazewallAssertionError internal constructor(
    public val scopeName: String,
    violations: List<KernelViolation>,
    message: String = formatMessage(scopeName, violations),
) : AssertionError(message) {
    /** Immutable list of all violations recorded before failing the assertion. */
    public val violations: List<KernelViolation> = java.util.List.copyOf(violations)

    public val primaryViolation: KernelViolation?
        get() = violations.firstOrNull()

    private companion object {
        fun formatMessage(
            scopeName: String,
            violations: List<KernelViolation>,
        ): String =
            buildString {
                append("MazewallAssertionError: ")
                append(violations.size)
                append(" kernel boundary violation(s) in scope '")
                append(scopeName)
                append("':\n")
                violations.forEachIndexed { index, v ->
                    append("  [")
                    append(index + 1)
                    append("] ")
                    append(v.formatReport().replace("\n", "\n      "))
                    append('\n')
                }
            }.trimEnd()
    }
}

/** Raised when fewer than [expectedParties] threads reach a `SyscallBarrier` before its timeout expires. */
@MazewallExperimental
@ApiStatus.Experimental
public class BarrierTimeoutException internal constructor(
    public val arrivedParties: Int,
    public val expectedParties: Int,
    public val observedTlsCiphertext: Boolean,
    message: String = formatMessage(arrivedParties, expectedParties, observedTlsCiphertext),
) : AssertionError(message) {
    private companion object {
        fun formatMessage(
            arrived: Int,
            expected: Int,
            tlsDetected: Boolean,
        ): String =
            buildString {
                append("Only ")
                append(arrived)
                append(" of ")
                append(expected)
                append(" parties reached the syscall barrier within timeout. ")
                append("Verify that your connection pool (e.g., HikariCP maximumPoolSize) and carrier pool ")
                append("have >= ")
                append(expected)
                append(" capacity so secondary threads are not blocked in user space waiting for a pooled connection.")
                if (tlsDetected) {
                    append(" TLS application-data ciphertext (0x17 0x03) was observed on matching sockets; ")
                    append("switch to a stack-frame matcher or disable TLS for ASCII payload matching.")
                }
            }
    }
}

/** Java-friendly checked-exception value-returning callable for [TestProfiler]. */
@MazewallExperimental
@ApiStatus.Experimental
@FunctionalInterface
public fun interface ThrowingCallable<T> {
    @Throws(Exception::class)
    public fun call(): T
}

/** Java-friendly checked-exception worker callback receiving worker index for [TestProfiler.assertContentionBudget]. */
@MazewallExperimental
@ApiStatus.Experimental
@FunctionalInterface
public fun interface IntThrowingConsumer {
    @Throws(Exception::class)
    public fun accept(workerIndex: Int)
}
