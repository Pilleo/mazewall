package dev.mazewall.kernelhound.api

import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.ContentionBudgetRunner
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoBoundarySession
import dev.mazewall.kernelhound.internal.testing.NonBlockingPurityEvaluator
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierCoordinator
import dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.platform.function.ThrowingRunnable
import java.util.concurrent.Callable
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.function.Consumer

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Kernel-level testing & concurrency profiler backed by `seccomp_unotify`,
 * JDK 25 FFM, and Layer 1 [ScopedProfiler].
 *
 * All methods respect [OnUnsupportedPlatform] so tests compile and run cleanly on macOS/Windows
 * and older kernels without conditional test annotations.
 */
public object KernelHound {
    /** Probes Linux `SECCOMP_RET_USER_NOTIF`, `SECCOMP_FILTER_FLAG_TSYNC`, and Landlock ABI v1+ support without throwing. */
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
     * (falling back to the scope active when `wrap` was called, while still open). Safe to wrap
     * reusable test pools once before entering individual assertions.
     */
    @JvmStatic
    public fun wrap(executor: Executor): Executor {
        val creationScopeId = currentScopeId()
        return Executor { command ->
            val sid = resolveDynamicScopeId(creationScopeId)
            executor.execute {
                ActiveTaskRegistry.runInTask(sid) { command.run() }
            }
        }
    }

    /**
     * Wraps [executor] so every submitted task executes inside [ActiveTaskRegistry] task attribution
     * pinned to [scopeId]. Throws [IllegalArgumentException] when [scopeId] is not positive.
     */
    @JvmStatic
    public fun wrap(
        executor: Executor,
        scopeId: Long,
    ): Executor {
        requirePositiveScopeId(scopeId)
        return Executor { command ->
            executor.execute {
                ActiveTaskRegistry.runInTask(scopeId) { command.run() }
            }
        }
    }

    /**
     * Wraps [executor] so `execute`, `submit`, `invokeAll`, and `invokeAny` dynamically propagate the
     * caller's active scope (falling back to the scope active when `wrap` was called, while still open)
     * while forwarding all lifecycle methods to [executor].
     */
    @JvmStatic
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
     * while forwarding all lifecycle methods to [executor]. Throws [IllegalArgumentException] when
     * [scopeId] is not positive.
     */
    @JvmStatic
    public fun wrap(
        executor: ExecutorService,
        scopeId: Long,
    ): ExecutorService {
        requirePositiveScopeId(scopeId)
        return ScopePropagatingExecutorService(
            delegate = executor,
            pinnedScopeId = scopeId,
            creationScopeId = scopeId,
        )
    }

    /**
     * Wraps [threadFactory] so newly created threads automatically bind into [ActiveTaskRegistry],
     * preferring any JDK 25 `ScopedValue` inherited by `StructuredTaskScope` child virtual threads
     * and otherwise falling back to the scope active at `newThread` call time (or `wrapThreadFactory`
     * call time, while still open).
     *
     * Use for thread-per-task factories such as `Thread.ofVirtual().factory()` or `StructuredTaskScope`;
     * use `wrap(ExecutorService)` for pooled executors whose threads are reused across tasks.
     *
     * Note: when a non-lexical [beginIoBoundary] is nested inside a lexical [assertIoBoundary],
     * `wrapThreadFactory` still prefers the inherited lexical `ScopedValue` over the thread-local
     * stack; use [wrap], [wrapRunnable], [wrapCallable], or [coroutineContext] for nested non-lexical
     * attribution.
     */
    @JvmStatic
    public fun wrapThreadFactory(threadFactory: ThreadFactory): ThreadFactory {
        val creationScopeId = currentScopeId()
        return ThreadFactory { task ->
            val submissionScopeId = resolveDynamicScopeId(creationScopeId)
            threadFactory.newThread {
                val sid =
                    if (ActiveTaskRegistry.CURRENT_SCOPE_ID.isBound) {
                        ActiveTaskRegistry.CURRENT_SCOPE_ID.get()
                    } else {
                        submissionScopeId
                    }
                ActiveTaskRegistry.runInTask(sid) { task.run() }
            }
        }
    }

    /**
     * Wraps [threadFactory] so newly created threads execute inside task attribution pinned to [scopeId].
     * Throws [IllegalArgumentException] when [scopeId] is not positive.
     *
     * Use for thread-per-task factories such as `Thread.ofVirtual().factory()` or `StructuredTaskScope`;
     * use `wrap(ExecutorService, Long)` for pooled executors whose threads are reused across tasks.
     */
    @JvmStatic
    public fun wrapThreadFactory(
        threadFactory: ThreadFactory,
        scopeId: Long,
    ): ThreadFactory {
        requirePositiveScopeId(scopeId)
        return ThreadFactory { task ->
            threadFactory.newThread {
                ActiveTaskRegistry.runInTask(scopeId) { task.run() }
            }
        }
    }

    /**
     * Wraps [task] so it captures the caller's current scope at wrap time (falling back to the scope
     * active at run time if wrapped outside a scope) and binds it on the executing thread.
     */
    @JvmStatic
    public fun wrapRunnable(task: Runnable): Runnable {
        val capturedScopeId = currentScopeId()
        return Runnable {
            val sid = capturedScopeId.takeIf { it > 0L } ?: currentScopeId()
            ActiveTaskRegistry.runInTask(sid) { task.run() }
        }
    }

    /**
     * Wraps [task] so it runs inside task attribution pinned to [scopeId]. Throws
     * [IllegalArgumentException] when [scopeId] is not positive.
     */
    @JvmStatic
    public fun wrapRunnable(
        task: Runnable,
        scopeId: Long,
    ): Runnable {
        requirePositiveScopeId(scopeId)
        return Runnable {
            ActiveTaskRegistry.runInTask(scopeId) { task.run() }
        }
    }

    /**
     * Wraps [task] so it captures the caller's current scope at wrap time (falling back to the scope
     * active at call time if wrapped outside a scope) and binds it on the executing thread.
     */
    @JvmStatic
    public fun <T> wrapCallable(task: Callable<T>): Callable<T> {
        val capturedScopeId = currentScopeId()
        return Callable {
            val sid = capturedScopeId.takeIf { it > 0L } ?: currentScopeId()
            ActiveTaskRegistry.runInTask(sid) { task.call() }
        }
    }

    /**
     * Wraps [task] so it runs inside task attribution pinned to [scopeId]. Throws
     * [IllegalArgumentException] when [scopeId] is not positive.
     */
    @JvmStatic
    public fun <T> wrapCallable(
        task: Callable<T>,
        scopeId: Long,
    ): Callable<T> {
        requirePositiveScopeId(scopeId)
        return Callable {
            ActiveTaskRegistry.runInTask(scopeId) { task.call() }
        }
    }

    /** Runs [block] inside both `ScopedValue` and [enterTask] attribution for the current scope. */
    @JvmStatic
    @Throws(Exception::class)
    public fun runInTask(block: ThrowingRunnable) {
        ActiveTaskRegistry.runInTask(currentScopeId()) { block.run() }
    }

    /**
     * Runs [block] inside both `ScopedValue` and [enterTask] attribution pinned to [scopeId].
     * Throws [IllegalArgumentException] when [scopeId] is not positive.
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun runInTask(
        scopeId: Long,
        block: ThrowingRunnable,
    ) {
        requirePositiveScopeId(scopeId)
        ActiveTaskRegistry.runInTask(scopeId) { block.run() }
    }

    /** Calls [block] inside both `ScopedValue` and [enterTask] attribution for the current scope. */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> callInTask(block: Callable<T>): T = ActiveTaskRegistry.runInTask(currentScopeId()) { block.call() }

    /**
     * Calls [block] inside both `ScopedValue` and [enterTask] attribution pinned to [scopeId].
     * Throws [IllegalArgumentException] when [scopeId] is not positive.
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> callInTask(
        scopeId: Long,
        block: Callable<T>,
    ): T {
        requirePositiveScopeId(scopeId)
        return ActiveTaskRegistry.runInTask(scopeId) { block.call() }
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
        block: Callable<T>,
    ): T? =
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) {
            null
        } else if (spec.maxDbBytesTransferred != null && !TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform)) {
            null
        } else {
            IoBoundaryEvaluator.execute(spec) { block.call() }
        }

    /**
     * Non-throwing observation counterpart to [assertIoBoundaryValue]: captures boundary violations
     * into an [IoBoundaryReport] instead of throwing [MazewallAssertionError].
     *
     * Exceptions thrown by [block] itself still propagate normally. Returns a skipped report
     * (`isSkipped = true`, `value = null`) only if skipped via [OnUnsupportedPlatform] without
     * `org.opentest4j` on the classpath.
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> observeIoBoundary(
        spec: IoBoundarySpec,
        block: Callable<T>,
    ): IoBoundaryReport<T> =
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) {
            IoBoundaryReport(spec.scopeName, value = null, violations = emptyList(), isSkipped = true)
        } else if (spec.maxDbBytesTransferred != null && !TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform)) {
            IoBoundaryReport(spec.scopeName, value = null, violations = emptyList(), isSkipped = true)
        } else {
            IoBoundaryEvaluator.executeObserved(spec) { block.call() }
        }

    /** Void counterpart to [observeIoBoundary]. */
    @JvmStatic
    @Throws(Exception::class)
    public fun observeIoBoundaryVoid(
        spec: IoBoundarySpec,
        block: ThrowingRunnable,
    ): IoBoundaryReport<Unit> =
        observeIoBoundary(spec) {
            block.run()
        }

    /**
     * Opens a non-lexical I/O boundary verification window suitable for `@BeforeEach` / `@AfterEach`
     * lifecycles. Close on the opener thread in strict LIFO order via [IoBoundaryHandle.end] or
     * [IoBoundaryHandle.abort] (or Java `try-with-resources`).
     *
     * Returns a no-op handle (`scopeId = 0L`, `isSkipped = true`) if skipped via [OnUnsupportedPlatform]
     * without `org.opentest4j` on the classpath.
     *
     * Note: when nested inside a lexical [assertIoBoundary], [wrapThreadFactory] prefers the
     * inherited lexical `ScopedValue` over the thread-local stack; [wrap], [wrapRunnable],
     * [wrapCallable], [currentScopeId], and [coroutineContext] read the thread-local stack first.
     */
    @JvmStatic
    public fun beginIoBoundary(spec: IoBoundarySpec): IoBoundaryHandle {
        if (!TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform)) return IoBoundarySession.skippedHandle()
        if (spec.maxDbBytesTransferred != null && !TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform)) {
            return IoBoundarySession.skippedHandle()
        }
        return IoBoundarySession.begin(spec)
    }

    /** Convenience overload configuring [IoBoundarySpec.Builder] before opening a non-lexical [IoBoundaryHandle]. */
    @JvmStatic
    public fun beginIoBoundary(configure: Consumer<IoBoundarySpec.Builder>): IoBoundaryHandle {
        val builder = IoBoundarySpec.builder()
        configure.accept(builder)
        return beginIoBoundary(builder.build())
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
        block: Callable<T>,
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
        block: Callable<T>,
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

    /**
     * Executes [block] under a manual-release `seccomp_unotify` [barrier] so callers can await
     * committed arrivals via [BarrierControl.awaitParties], perform mid-syscall cancellation or
     * cleanup while target threads remain frozen in the kernel, and then call
     * [BarrierControl.release]. Returns `null` only if skipped via [OnUnsupportedPlatform].
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> withBarrierControl(
        barrier: SyscallBarrier,
        block: BarrierControlCallable<T>,
    ): T? =
        if (!TestProfilerRuntime.checkPlatformGate(barrier.onUnsupportedPlatform)) {
            null
        } else {
            SyscallBarrierCoordinator.executeWithControl(barrier, manualRelease = true) { control ->
                block.call(control)
            }
        }

    /** Void counterpart to [withBarrierControl]. */
    @JvmStatic
    @Throws(Exception::class)
    public fun withBarrierControlVoid(
        barrier: SyscallBarrier,
        block: BarrierControlAction,
    ) {
        if (!TestProfilerRuntime.checkPlatformGate(barrier.onUnsupportedPlatform)) return
        SyscallBarrierCoordinator.executeWithControl(barrier, manualRelease = true) { control ->
            block.run(control)
        }
    }

    /**
     * Executes [block] under selective negative-`errno` `seccomp_unotify` syscall fault injection (Feature 6);
     * returns `null` only if skipped via [OnUnsupportedPlatform].
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> withFault(
        fault: SyscallFault,
        block: Callable<T>,
    ): FaultInjectionResult<T>? =
        if (!TestProfilerRuntime.checkPlatformGate(fault.onUnsupportedPlatform)) {
            null
        } else {
            SyscallFaultCoordinator.execute(fault) { block.call() }
        }

    /**
     * Void counterpart to [withFault]; returns the committed [FaultInjectionArrival] list,
     * or `null` only if skipped via [OnUnsupportedPlatform].
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun withFaultVoid(
        fault: SyscallFault,
        block: ThrowingRunnable,
    ): List<FaultInjectionArrival>? =
        if (!TestProfilerRuntime.checkPlatformGate(fault.onUnsupportedPlatform)) {
            null
        } else {
            SyscallFaultCoordinator.execute(fault) { block.run() }.injected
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
     * Resets the active supervisor session back to idle pass-through mode so subsequent test classes
     * in the same JVM fork can reuse the already-installed `TSYNC` filter and daemon.
     *
     * No-op when no supervisor session has been started yet. Throws [IllegalStateException] if called
     * while a `KernelHound` scope is active or after terminal [shutdown].
     */
    @JvmStatic
    public fun resetToIdle() {
        TestProfilerRuntime.resetToIdle()
    }

    /**
     * Transitions the shared `TestSupervisorDaemonMain --fd3` daemon to pass-through mode and stops helper threads.
     * The daemon stays alive via `ParentPidfd` until JVM exit so any installed `TSYNC` filter remains valid.
     *
     * On classpath runners (Gradle, Maven, `IsolatedProcessTester`), `TestProfilerTestPlanCleanupListener` is
     * auto-registered via `META-INF/services` to invoke shutdown at JUnit test-plan finish; named-module
     * `--module-path` runners fall back to the JVM shutdown hook or explicit `shutdown()`. May also be called
     * explicitly at most once per JVM; once a session has been installed and shut down, subsequent `KernelHound`
     * calls in the same JVM fail fast with [IllegalStateException].
     */
    @JvmStatic
    public fun shutdown() {
        TestProfilerRuntime.shutdown()
    }
}

private fun requirePositiveScopeId(scopeId: Long) {
    require(scopeId > 0L) {
        "scopeId must be positive (got $scopeId); use the single-argument overload for dynamic scope propagation"
    }
}

private fun resolveDynamicScopeId(creationScopeId: Long): Long {
    val current = ActiveTaskRegistry.currentScopeId()
    if (current > 0L) return current
    return if (creationScopeId > 0L && ActiveTaskRegistry.isScopeActive(creationScopeId)) creationScopeId else 0L
}

private class ScopePropagatingExecutorService(
    private val delegate: ExecutorService,
    private val pinnedScopeId: Long?,
    private val creationScopeId: Long,
) : ExecutorService by delegate {
    private fun resolveScopeId(): Long = pinnedScopeId ?: resolveDynamicScopeId(creationScopeId)

    private fun adaptRunnable(task: Runnable): Runnable {
        val sid = resolveScopeId()
        return Runnable { ActiveTaskRegistry.runInTask(sid) { task.run() } }
    }

    private fun <T> adaptCallable(
        task: Callable<T>,
        scopeId: Long = resolveScopeId(),
    ): Callable<T> = Callable { ActiveTaskRegistry.runInTask(scopeId) { task.call() } }

    private fun <T> adaptAll(tasks: Collection<Callable<T>>): List<Callable<T>> {
        val sid = resolveScopeId()
        return tasks.map { task -> adaptCallable(task, sid) }
    }

    override fun execute(command: Runnable) {
        delegate.execute(adaptRunnable(command))
    }

    override fun submit(task: Runnable): Future<*> = delegate.submit(adaptRunnable(task))

    override fun <T> submit(
        task: Runnable,
        result: T,
    ): Future<T> = delegate.submit(adaptRunnable(task), result)

    override fun <T> submit(task: Callable<T>): Future<T> = delegate.submit(adaptCallable(task))

    override fun <T> invokeAll(tasks: Collection<Callable<T>>): List<Future<T>> = delegate.invokeAll(adaptAll(tasks))

    override fun <T> invokeAll(
        tasks: Collection<Callable<T>>,
        timeout: Long,
        unit: TimeUnit,
    ): List<Future<T>> = delegate.invokeAll(adaptAll(tasks), timeout, unit)

    override fun <T> invokeAny(tasks: Collection<Callable<T>>): T = delegate.invokeAny(adaptAll(tasks))

    override fun <T> invokeAny(
        tasks: Collection<Callable<T>>,
        timeout: Long,
        unit: TimeUnit,
    ): T = delegate.invokeAny(adaptAll(tasks), timeout, unit)

    override fun close() {
        delegate.close()
    }
}
