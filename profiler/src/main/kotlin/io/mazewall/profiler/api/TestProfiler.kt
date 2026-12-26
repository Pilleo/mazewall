@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.function.ThrowingRunnable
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
     *
     * Child threads and worker pools do not inherit scope bindings automatically; call `enterTask(scopeId)`
     * inside async/coroutine worker hops (or wrap test executors via [wrap]) so I/O, orphan tracking,
     * and non-blocking carrier checks attribute work to the scope.
     */
    @JvmStatic
    @JvmOverloads
    public fun enterTask(scopeId: Long = ActiveTaskRegistry.currentScopeId()): AutoCloseable = ActiveTaskRegistry.enterTask(scopeId)

    /**
     * Wraps [executor] so submitted tasks execute inside [enterTask] for [scopeId].
     * Use in test harnesses to propagate transaction/orphan/purity attribution across pools without editing production code.
     */
    @JvmStatic
    @JvmOverloads
    public fun wrap(
        executor: java.util.concurrent.Executor,
        scopeId: Long = ActiveTaskRegistry.currentScopeId(),
    ): java.util.concurrent.Executor =
        java.util.concurrent.Executor { command ->
            executor.execute {
                enterTask(scopeId).use {
                    command.run()
                }
            }
        }

    /**
     * Asserts transaction & I/O boundary invariants (Features 1 & 2) around [block].
     *
     * Child threads / async tasks must call [enterTask] (or run on an executor wrapped via [wrap]) to be attributed
     * to the scope for active boundary checks and post-close orphan detection on newly opened descriptors.
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun assertIoBoundary(
        spec: IoBoundarySpec,
        block: ThrowingRunnable,
    ) {
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) return
        if (spec.maxDbBytesTransferred != null && !TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform)) return
        IoBoundaryEvaluator.execute(spec) { block.run() }
    }

    /** Value-returning counterpart to [assertIoBoundary]; returns `null` only if skipped via [OnUnsupportedPlatform]. */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> assertIoBoundaryValue(
        spec: IoBoundarySpec,
        block: ThrowingCallable<T>,
    ): T? =
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) {
            null
        } else if (spec.maxDbBytesTransferred != null && !TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform)) {
            null
        } else {
            IoBoundaryEvaluator.execute(spec) { block.call() }
        }

    /**
     * Asserts non-blocking carrier/event-loop purity (Feature 3) around [block].
     *
     * By default, only threads registered via [enterTask] or [wrap] are checked. Use
     * [NonBlockingSpec.Builder.includeUnboundMatchingThreads] to also inspect matching unbound OS threads
     * for blocking file, socket, sleep, and poll syscalls.
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun assertNonBlockingThreads(
        spec: NonBlockingSpec,
        block: ThrowingRunnable,
    ) {
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) return
        NonBlockingPurityEvaluator.execute(spec) { block.run() }
    }

    /** Value-returning counterpart to [assertNonBlockingThreads]; returns `null` only if skipped via [OnUnsupportedPlatform]. */
    @JvmStatic
    @Throws(Exception::class)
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
    @Throws(Exception::class)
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
    @Throws(Exception::class)
    public fun withBarrierVoid(
        barrier: SyscallBarrier,
        block: ThrowingRunnable,
    ) {
        if (!TestProfilerRuntime.checkPlatformGate(barrier.onUnsupportedPlatform)) return
        SyscallBarrierCoordinator.execute(barrier) { block.run() }
    }

    /** Measures BPF-filtered `futex` wait contention across a warmed worker burst (Feature 5); returns `null` only if skipped. */
    @JvmStatic
    @Throws(Exception::class)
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
    @Throws(Exception::class)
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
