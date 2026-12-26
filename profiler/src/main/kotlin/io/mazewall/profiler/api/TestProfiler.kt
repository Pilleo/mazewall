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
import java.util.concurrent.Callable
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit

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
     * Wraps [executor] so each submitted task dynamically propagates the caller's active scope
     * (falling back to the scope active when `wrap` was called). Safe to wrap reusable test pools once
     * before entering individual assertions.
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(executor: Executor): Executor {
        val creationScopeId = currentScopeId()
        return Executor { command ->
            val sid = currentScopeId().takeIf { it > 0L } ?: creationScopeId
            executor.execute {
                if (sid > 0L) {
                    ActiveTaskRegistry.runInTask(sid) { command.run() }
                } else {
                    command.run()
                }
            }
        }
    }

    /**
     * Wraps [executor] so every submitted task executes inside [ActiveTaskRegistry] task attribution
     * pinned to [scopeId].
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(
        executor: Executor,
        scopeId: Long,
    ): Executor =
        Executor { command ->
            executor.execute {
                ActiveTaskRegistry.runInTask(scopeId) { command.run() }
            }
        }

    /**
     * Wraps [executor] so `execute`, `submit`, `invokeAll`, and `invokeAny` dynamically propagate the
     * caller's active scope (falling back to the scope active when `wrap` was called) while forwarding
     * all lifecycle methods to [executor].
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(executor: ExecutorService): ExecutorService {
        val creationScopeId = currentScopeId()
        return ScopePropagatingExecutorService(
            delegate = executor,
            pinnedScopeId = null,
            creationScopeId = creationScopeId,
        )
    }

    /**
     * Wraps [executor] so every submitted task executes inside task attribution pinned to [scopeId]
     * while forwarding all lifecycle methods to [executor].
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(
        executor: ExecutorService,
        scopeId: Long,
    ): ExecutorService =
        ScopePropagatingExecutorService(
            delegate = executor,
            pinnedScopeId = scopeId,
            creationScopeId = scopeId,
        )

    /**
     * Wraps [threadFactory] so newly created threads automatically bind into [ActiveTaskRegistry],
     * preferring any JDK 25 `ScopedValue` inherited by `StructuredTaskScope` child virtual threads
     * and otherwise falling back to the scope active at `newThread` call time (or `wrap` call time).
     *
     * Use for thread-per-task factories such as `Thread.ofVirtual().factory()` or `StructuredTaskScope`;
     * use `wrap(ExecutorService)` for pooled executors whose threads are reused across tasks.
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(threadFactory: ThreadFactory): ThreadFactory {
        val creationScopeId = currentScopeId()
        return ThreadFactory { task ->
            val submissionScopeId = currentScopeId().takeIf { it > 0L } ?: creationScopeId
            threadFactory.newThread {
                val sid =
                    if (ActiveTaskRegistry.CURRENT_SCOPE_ID.isBound) {
                        ActiveTaskRegistry.CURRENT_SCOPE_ID.get()
                    } else {
                        submissionScopeId
                    }
                if (sid > 0L) {
                    ActiveTaskRegistry.runInTask(sid) { task.run() }
                } else {
                    task.run()
                }
            }
        }
    }

    /**
     * Wraps [threadFactory] so newly created threads execute inside task attribution pinned to [scopeId].
     *
     * Use for thread-per-task factories such as `Thread.ofVirtual().factory()` or `StructuredTaskScope`;
     * use `wrap(ExecutorService, Long)` for pooled executors whose threads are reused across tasks.
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(
        threadFactory: ThreadFactory,
        scopeId: Long,
    ): ThreadFactory =
        ThreadFactory { task ->
            threadFactory.newThread {
                ActiveTaskRegistry.runInTask(scopeId) { task.run() }
            }
        }

    /**
     * Wraps [task] so it captures the caller's current scope at wrap time (falling back to the scope
     * active at run time if wrapped outside a scope) and binds it on the executing thread.
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(task: Runnable): Runnable {
        val capturedScopeId = currentScopeId()
        return Runnable {
            val sid = capturedScopeId.takeIf { it > 0L } ?: currentScopeId()
            if (sid > 0L) {
                ActiveTaskRegistry.runInTask(sid) { task.run() }
            } else {
                task.run()
            }
        }
    }

    /** Wraps [task] so it runs inside task attribution pinned to [scopeId]. */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun wrap(
        task: Runnable,
        scopeId: Long,
    ): Runnable =
        Runnable {
            ActiveTaskRegistry.runInTask(scopeId) { task.run() }
        }

    /**
     * Wraps [task] so it captures the caller's current scope at wrap time (falling back to the scope
     * active at call time if wrapped outside a scope) and binds it on the executing thread.
     */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun <T> wrap(task: Callable<T>): Callable<T> {
        val capturedScopeId = currentScopeId()
        return Callable {
            val sid = capturedScopeId.takeIf { it > 0L } ?: currentScopeId()
            if (sid > 0L) {
                ActiveTaskRegistry.runInTask(sid) { task.call() }
            } else {
                task.call()
            }
        }
    }

    /** Wraps [task] so it runs inside task attribution pinned to [scopeId]. */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    public fun <T> wrap(
        task: Callable<T>,
        scopeId: Long,
    ): Callable<T> =
        Callable {
            ActiveTaskRegistry.runInTask(scopeId) { task.call() }
        }

    /** Runs [block] inside both `ScopedValue` and [enterTask] attribution for the current scope. */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    @Throws(Exception::class)
    public fun runInTask(block: ThrowingRunnable) {
        ActiveTaskRegistry.runInTask(currentScopeId()) { block.run() }
    }

    /** Runs [block] inside both `ScopedValue` and [enterTask] attribution pinned to [scopeId]. */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    @Throws(Exception::class)
    public fun runInTask(
        scopeId: Long,
        block: ThrowingRunnable,
    ) {
        ActiveTaskRegistry.runInTask(scopeId) { block.run() }
    }

    /** Calls [block] inside both `ScopedValue` and [enterTask] attribution for the current scope. */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    @Throws(Exception::class)
    public fun <T> callInTask(block: ThrowingCallable<T>): T = ActiveTaskRegistry.runInTask(currentScopeId()) { block.call() }

    /** Calls [block] inside both `ScopedValue` and [enterTask] attribution pinned to [scopeId]. */
    @JvmStatic
    @MazewallExperimental
    @ApiStatus.Experimental
    @Throws(Exception::class)
    public fun <T> callInTask(
        scopeId: Long,
        block: ThrowingCallable<T>,
    ): T = ActiveTaskRegistry.runInTask(scopeId) { block.call() }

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

private class ScopePropagatingExecutorService(
    private val delegate: ExecutorService,
    private val pinnedScopeId: Long?,
    private val creationScopeId: Long,
) : ExecutorService {
    private fun resolveScopeId(): Long = pinnedScopeId ?: (ActiveTaskRegistry.currentScopeId().takeIf { it > 0L } ?: creationScopeId)

    private fun wrapRunnable(task: Runnable): Runnable {
        val sid = resolveScopeId()
        return Runnable {
            if (pinnedScopeId != null || sid > 0L) {
                ActiveTaskRegistry.runInTask(sid) { task.run() }
            } else {
                task.run()
            }
        }
    }

    private fun <T> wrapCallable(task: Callable<T>): Callable<T> {
        val sid = resolveScopeId()
        return Callable {
            if (pinnedScopeId != null || sid > 0L) {
                ActiveTaskRegistry.runInTask(sid) { task.call() }
            } else {
                task.call()
            }
        }
    }

    override fun execute(command: Runnable) {
        delegate.execute(wrapRunnable(command))
    }

    override fun <T> submit(task: Callable<T>): Future<T> = delegate.submit(wrapCallable(task))

    override fun <T> submit(
        task: Runnable,
        result: T,
    ): Future<T> = delegate.submit(wrapRunnable(task), result)

    override fun submit(task: Runnable): Future<*> = delegate.submit(wrapRunnable(task))

    override fun <T> invokeAll(tasks: Collection<Callable<T>>): List<Future<T>> = delegate.invokeAll(tasks.map { wrapCallable(it) })

    override fun <T> invokeAll(
        tasks: Collection<Callable<T>>,
        timeout: Long,
        unit: TimeUnit,
    ): List<Future<T>> = delegate.invokeAll(tasks.map { wrapCallable(it) }, timeout, unit)

    override fun <T> invokeAny(tasks: Collection<Callable<T>>): T = delegate.invokeAny(tasks.map { wrapCallable(it) })

    override fun <T> invokeAny(
        tasks: Collection<Callable<T>>,
        timeout: Long,
        unit: TimeUnit,
    ): T = delegate.invokeAny(tasks.map { wrapCallable(it) }, timeout, unit)

    override fun shutdown() {
        delegate.shutdown()
    }

    override fun shutdownNow(): List<Runnable> = delegate.shutdownNow()

    override fun isShutdown(): Boolean = delegate.isShutdown

    override fun isTerminated(): Boolean = delegate.isTerminated

    override fun awaitTermination(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean = delegate.awaitTermination(timeout, unit)

    override fun close() {
        delegate.close()
    }
}
