@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.profiler.internal.testing.ActiveTaskRegistry
import io.mazewall.profiler.internal.testing.ContentionBudgetRunner
import io.mazewall.profiler.internal.testing.IoBoundaryEvaluator
import io.mazewall.profiler.internal.testing.NonBlockingPurityEvaluator
import io.mazewall.profiler.internal.testing.SyscallBarrierCoordinator
import io.mazewall.profiler.internal.testing.TestProfilerRuntime
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Experimental kernel-level testing & concurrency profiler backed by `seccomp_unotify`,
 * JDK 25 FFM, and Layer 1 [ScopedProfiler].
 *
 * All methods respect [OnUnsupportedPlatform] so tests compile and run cleanly on macOS/Windows
 * and older kernels without conditional test annotations.
 */
@MazewallExperimental
@ApiStatus.Experimental
public object TestProfiler {
    /** Probes Linux `SECCOMP_RET_USER_NOTIF` support without throwing. */
    @JvmStatic
    public fun isUserNotifSupported(): Boolean = TestProfilerRuntime.isSupported()

    /** Returns the active scope identifier bound to the current thread, or `0` if none is open. */
    @JvmStatic
    public fun currentScopeId(): Long = ActiveTaskRegistry.currentScopeId()

    /**
     * Binds the current platform thread or Virtual Thread to [scopeId] until the returned handle closes.
     * Call inside async/coroutine worker hops to attribute I/O and stack traces cleanly.
     */
    @JvmStatic
    @JvmOverloads
    public fun enterTask(scopeId: Long = ActiveTaskRegistry.currentScopeId()): AutoCloseable = ActiveTaskRegistry.enterTask(scopeId)

    /** Asserts transaction & I/O boundary invariants (Features 1 & 2) around [block]. */
    @JvmStatic
    public fun assertIoBoundary(
        spec: IoBoundarySpec,
        block: ThrowingRunnable,
    ) {
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) return
        IoBoundaryEvaluator.execute(spec) { block.run() }
    }

    /** Value-returning counterpart to [assertIoBoundary]; returns `null` only if skipped via [OnUnsupportedPlatform]. */
    @JvmStatic
    public fun <T> assertIoBoundaryValue(
        spec: IoBoundarySpec,
        block: ThrowingCallable<T>,
    ): T? =
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) {
            null
        } else {
            IoBoundaryEvaluator.execute(spec) { block.call() }
        }

    /** Asserts non-blocking carrier/event-loop purity (Feature 3) around [block]. */
    @JvmStatic
    public fun assertNonBlockingThreads(
        spec: NonBlockingSpec,
        block: ThrowingRunnable,
    ) {
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) return
        NonBlockingPurityEvaluator.execute(spec) { block.run() }
    }

    /** Value-returning counterpart to [assertNonBlockingThreads]; returns `null` only if skipped via [OnUnsupportedPlatform]. */
    @JvmStatic
    public fun <T> assertNonBlockingThreadsValue(
        spec: NonBlockingSpec,
        block: ThrowingCallable<T>,
    ): T? =
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) {
            null
        } else {
            NonBlockingPurityEvaluator.execute(spec) { block.call() }
        }

    /** Executes [block] under a deterministic `seccomp_unotify` [barrier] (Feature 4); returns `null` only if skipped via [OnUnsupportedPlatform]. */
    @JvmStatic
    public fun <T> withBarrier(
        barrier: SyscallBarrier,
        block: ThrowingCallable<T>,
    ): T? =
        if (!TestProfilerRuntime.checkPlatformGate(barrier.onUnsupportedPlatform)) {
            null
        } else {
            SyscallBarrierCoordinator.execute(barrier) { block.call() }
        }

    /** Void counterpart to [withBarrier]. */
    @JvmStatic
    public fun withBarrierVoid(
        barrier: SyscallBarrier,
        block: ThrowingRunnable,
    ) {
        if (!TestProfilerRuntime.checkPlatformGate(barrier.onUnsupportedPlatform)) return
        SyscallBarrierCoordinator.execute(barrier) { block.run() }
    }

    /** Measures BPF-filtered `futex` wait contention across a warmed worker burst (Feature 5); returns `null` only if skipped. */
    @JvmStatic
    public fun assertContentionBudget(
        spec: ContentionBudgetSpec,
        work: IntThrowingConsumer,
    ): ContentionBudgetResult? =
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) {
            null
        } else {
            ContentionBudgetRunner.execute(spec, work)
        }

    /** Convenience overload for [assertContentionBudget]. */
    @JvmStatic
    @JvmOverloads
    public fun assertContentionBudget(
        workers: Int = 4,
        warmupIterations: Int = 2,
        measuredIterations: Int = 1,
        maxFutexWaits: Long,
        onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
        work: IntThrowingConsumer,
    ): ContentionBudgetResult? =
        assertContentionBudget(
            ContentionBudgetSpec.create(
                workers = workers,
                warmupIterations = warmupIterations,
                measuredIterations = measuredIterations,
                maxFutexWaits = maxFutexWaits,
                onUnsupportedPlatform = onUnsupportedPlatform,
            ),
            work,
        )

    /**
     * Transitions the shared `--test-supervisor` daemon to pass-through mode and stops helper threads.
     * The daemon stays alive via `ParentPidfd` until JVM exit so any installed `TSYNC` filter remains valid.
     *
     * Call at most once per JVM (for example, in `@AfterAll`). Once a session has been installed and shut down,
     * subsequent `TestProfiler` assertion calls in the same JVM fail fast with [IllegalStateException].
     */
    @JvmStatic
    public fun shutdown() {
        TestProfilerRuntime.shutdown()
    }
}
