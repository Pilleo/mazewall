package dev.mazewall.kernelhound.api

import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.platform.NetworkEndpoint
import java.time.Instant
import java.util.Objects

// @ref: docs/architecture/proposal-testing-profiler.md

/** Platform/kernel unavailability policy for [KernelHound] assertions. */
public enum class OnUnsupportedPlatform {
    /** Skip via `TestAbortedException` off Linux; fail closed on Linux when `USER_NOTIF` is unavailable. */
    SKIP_NON_LINUX_FAIL_LINUX,

    /** Skip via `TestAbortedException` on any unsupported OS or kernel. */
    SKIP_ALWAYS,

    /** Always throw `UnsupportedPlatformException` / `UnsupportedKernelFeatureException`. */
    FAIL_ALWAYS,
}

/** Rule identifiers reported by [KernelViolation] and [MazewallAssertionError]. */
public enum class ViolationRule {
    FORBID_EXTERNAL_NETWORK,
    FORBID_DNS_LOOKUP,
    FORBID_DISK_IO,
    MAX_DB_ROUNDTRIPS_EXCEEDED,
    MAX_DB_BYTES_EXCEEDED,
    MAX_ACTIVE_DB_SOCKETS_EXCEEDED,
    CONCURRENT_FD_SHARING,
    ORPHANED_ASYNC_IO,
    ORPHANED_SUBPROCESS,
    FD_LEAK_DETECTED,
    THREAD_LEAK_DETECTED,
    NATIVE_THREAD_LEAK_DETECTED,
    BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
    BLOCKING_SOCKET_ON_NONBLOCKING_THREAD,
    BLOCKING_SLEEP_ON_NONBLOCKING_THREAD,
    BLOCKING_POLL_ON_NONBLOCKING_THREAD,
    CONTENDED_FUTEX_ON_NONBLOCKING_THREAD,
    FUTEX_CONTENTION_BUDGET_EXCEEDED,
    INSPECTION_TIMEOUT,
    UNOBSERVABLE_IO_URING_BYPASS,
    UNOBSERVABLE_FILE_BACKED_MMAP,
    FORBID_DISK_WRITE,
    FORBID_PROCESS_EXEC,
    LEAKED_NON_CLOEXEC_FD_AT_EXEC,
    FORBID_UNIX_DOMAIN_SOCKET,
    FORBID_NETWORK_BIND_LISTEN,
    FORBID_NETWORK_ACCEPT,
    FORBID_DATAGRAM_SOCKET,
    FORBID_NATIVE_LIBRARY_LOAD,
    UNCLOSED_PORTAL_HANDLE,
}

/** Classified descriptor kinds derived from kernel `fstat`, socket options, and `/proc/self/fd`. */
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
public class KernelViolation internal constructor(
    public val rule: ViolationRule,
    public val syscallName: String,
    public val syscallNumber: Int,
    private val thread: ViolationThread,
    private val timing: ViolationTiming,
    public val fdMetadata: ObservedFdMetadata?,
    public val detail: String,
    stackTrace: List<StackTraceElement>,
    public val processGlobal: Boolean = false,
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

    public fun formatReport(): String = ViolationDiagnostics.formatViolationReport(this)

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
                    stackTrace == other.stackTrace &&
                    processGlobal == other.processGlobal
            )

    override fun hashCode(): Int = Objects.hash(rule, syscallName, syscallNumber, thread, afterScopeClose, fdMetadata, detail, stackTrace, processGlobal)

    override fun toString(): String = formatReport().trimEnd()
}

/** Assertion failure raised when one or more [KernelViolation] rules trip. */
public class MazewallAssertionError internal constructor(
    public val scopeName: String,
    violations: List<KernelViolation>,
    message: String? = formatMessage(scopeName, violations),
) : ProfilerAssertionError(message) {
    /** Immutable list of all violations recorded before failing the assertion. */
    public val violations: List<KernelViolation> = java.util.List.copyOf(violations)

    public val primaryViolation: KernelViolation?
        get() = violations.firstOrNull()

    private companion object {
        fun formatMessage(
            scopeName: String,
            violations: List<KernelViolation>,
        ): String = ViolationDiagnostics.formatAssertionErrorMessage(scopeName, violations)
    }
}

/** Immutable diagnostic snapshot of one party that committed to a [SyscallBarrier]. */
public class BarrierArrival internal constructor(
    /** 1-based arrival index in commit order (`1..expectedParties`). */
    public val partyIndex: Int,
    public val elapsedMillis: Long,
    public val tid: Int,
    public val threadName: String,
    public val isVirtualThread: Boolean,
    public val syscallName: String,
    public val target: String?,
    public val payloadSnippet: String?,
    public val matchedFrame: String?,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BarrierArrival) return false
        return matchesIdentity(other) && matchesContext(other)
    }

    private fun matchesIdentity(other: BarrierArrival): Boolean =
        partyIndex == other.partyIndex &&
            elapsedMillis == other.elapsedMillis &&
            tid == other.tid &&
            threadName == other.threadName &&
            isVirtualThread == other.isVirtualThread

    private fun matchesContext(other: BarrierArrival): Boolean =
        syscallName == other.syscallName &&
            target == other.target &&
            payloadSnippet == other.payloadSnippet &&
            matchedFrame == other.matchedFrame

    override fun hashCode(): Int =
        Objects.hash(
            partyIndex,
            elapsedMillis,
            tid,
            threadName,
            isVirtualThread,
            syscallName,
            target,
            payloadSnippet,
            matchedFrame,
        )

    override fun toString(): String =
        buildString {
            append("BarrierArrival(#")
            append(partyIndex)
            append(", t=+")
            append(elapsedMillis)
            append("ms, tid=")
            append(tid)
            append(", thread=")
            append(threadName)
            append(if (isVirtualThread) " [virtual]" else " [platform]")
            append(", syscall=")
            append(syscallName)
            target?.let { append(", ").append(it) }
            matchedFrame?.let { append(", frame=").append(it) }
            payloadSnippet?.let { append(", payload=\"").append(it).append('"') }
            append(')')
        }
}

internal data class BarrierTimeoutDiagnostics(
    val arrivals: List<BarrierArrival> = emptyList(),
    val elapsedMillis: Long = 0L,
    val timedOut: Boolean = true,
    val matcherDescription: String? = null,
    val releaseDescription: String? = null,
    val staleDrops: Int = 0,
    val nonMatchingTargetWrites: Int = 0,
    val lastNearMissPreview: String? = null,
    val lastNearMissOrigin: String? = null,
    val isStackAwareMatcher: Boolean = false,
    val observedCandidateSyscalls: Int = 0,
    val ioUringSubmissionsObserved: Int = 0,
    val dotlessStackClassPrefix: String? = null,
)

/** Raised when fewer than [expectedParties] threads reach a `SyscallBarrier` before its timeout expires. */
public class BarrierTimeoutException internal constructor(
    public val arrivedParties: Int,
    public val expectedParties: Int,
    public val observedTlsCiphertext: Boolean,
    diagnostics: BarrierTimeoutDiagnostics,
    message: String =
        ViolationDiagnostics.formatBarrierTimeoutMessage(
            arrived = arrivedParties,
            expected = expectedParties,
            tlsDetected = observedTlsCiphertext,
            diagnostics = diagnostics,
        ),
) : ProfilerAssertionError(message) {
    internal constructor(
        arrivedParties: Int,
        expectedParties: Int,
        observedTlsCiphertext: Boolean,
        message: String =
            ViolationDiagnostics.formatBarrierTimeoutMessage(
                arrived = arrivedParties,
                expected = expectedParties,
                tlsDetected = observedTlsCiphertext,
                diagnostics = BarrierTimeoutDiagnostics(),
            ),
    ) : this(
        arrivedParties = arrivedParties,
        expectedParties = expectedParties,
        observedTlsCiphertext = observedTlsCiphertext,
        diagnostics = BarrierTimeoutDiagnostics(),
        message = message,
    )

    /** Immutable arrival timeline in commit order for parties that reached the barrier. */
    public val arrivals: List<BarrierArrival> = java.util.List.copyOf(diagnostics.arrivals)

    /** Elapsed wall-clock duration in milliseconds from barrier start until timeout or early exit. */
    public val elapsedMillis: Long = diagnostics.elapsedMillis

    /** `true` when the barrier watchdog timed out; `false` when the scoped block returned early before timeout. */
    public val timedOut: Boolean = diagnostics.timedOut
}

/** Java-friendly checked-exception worker callback receiving worker index for [KernelHound.assertContentionBudget]. */
@FunctionalInterface
public fun interface IntThrowingConsumer {
    @Throws(Exception::class)
    public fun accept(workerIndex: Int)
}

/**
 * Immutable observation result returned by [KernelHound.observeIoBoundary] and
 * [KernelHound.observeIoBoundaryValue].
 *
 * When [isSkipped] is `true`, [value] is `null` and [violations] is empty because the platform
 * gate skipped execution under [OnUnsupportedPlatform].
 */
public class IoBoundaryReport<out T> internal constructor(
    public val scopeName: String,
    public val value: T?,
    violations: List<KernelViolation>,
    public val isSkipped: Boolean = false,
) {
    /** Immutable snapshot of violations captured during the scope (and orphan window, if enabled). */
    public val violations: List<KernelViolation> = java.util.List.copyOf(violations)

    /** Returns `true` when zero violations were captured. */
    public val isClean: Boolean get() = violations.isEmpty()

    /** Returns `true` when at least one captured violation matches [rule]. */
    public fun hasRule(rule: ViolationRule): Boolean = violations.any { it.rule == rule }

    /** Returns all captured violations matching [rule] in recording order. */
    public fun violationsFor(rule: ViolationRule): List<KernelViolation> = violations.filter { it.rule == rule }

    /** Throws [MazewallAssertionError] if any violations were captured. */
    public fun assertClean() {
        if (violations.isNotEmpty()) {
            throw MazewallAssertionError(scopeName, violations)
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is IoBoundaryReport<*> &&
                    scopeName == other.scopeName &&
                    value == other.value &&
                    violations == other.violations &&
                    isSkipped == other.isSkipped
            )

    override fun hashCode(): Int = Objects.hash(scopeName, value, violations, isSkipped)

    override fun toString(): String =
        "IoBoundaryReport(scopeName=$scopeName, value=${value?.toString() ?: "null"}, " +
            "violations=$violations, isSkipped=$isSkipped)"
}
