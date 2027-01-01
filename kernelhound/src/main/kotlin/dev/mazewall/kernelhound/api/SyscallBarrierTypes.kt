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

/** Internal marker allowing barrier and fault coordinators to forward only read-like syscalls. */
internal interface ReadOnlySyscallMatcher : DiagnosticSyscallMatcher {
    val targetPort: Int?
}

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
