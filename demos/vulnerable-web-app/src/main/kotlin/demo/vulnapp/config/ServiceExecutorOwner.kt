package demo.vulnapp.config

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.DrainReport
import dev.mazewall.enforcer.api.execution.InProcessDomain
import dev.mazewall.enforcer.api.execution.IncompleteDrainException
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import jakarta.annotation.PreDestroy
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

internal sealed interface ExecutorDrain {
    data object Complete : ExecutorDrain

    sealed interface Incomplete : ExecutorDrain {
        val reason: String

        data class Timeout(
            val waited: Duration,
        ) : Incomplete {
            override val reason: String = "timeout after ${waited.toMillis()}ms"
        }

        data object Interrupted : Incomplete {
            override val reason: String = "interrupted"
        }

        data class InProgress(
            val reasonDetail: String,
        ) : Incomplete {
            override val reason: String = reasonDetail
        }

        data class Runtime(
            val report: DrainReport.Incomplete,
        ) : Incomplete {
            override val reason: String = "owned runtime has unfinished execution or cleanup: $report"
        }

        data class ProfilerCleanup(
            val failure: Throwable,
        ) : Incomplete {
            override val reason: String = "profiler cleanup failed: ${failure.message ?: failure.javaClass.name}"
        }

        data class CollectorCoverage(
            val message: String,
        ) : Incomplete {
            override val reason: String = "profiler coverage incomplete: $message"
        }

        data class Multiple(
            val failures: List<Incomplete>,
        ) : Incomplete {
            init {
                require(failures.size >= 2) { "multiple failures requires at least two causes" }
            }

            override val reason: String = failures.joinToString(separator = "; ", transform = Incomplete::reason)
        }
    }

    companion object {
        fun failures(report: Incomplete): List<Throwable> {
            val collected = ArrayList<Throwable>()
            when (report) {
                is Incomplete.Runtime -> report.report.cleanupFailure?.let(collected::add)
                is Incomplete.ProfilerCleanup -> collected.add(report.failure)
                is Incomplete.Multiple -> for (part in report.failures) collected.addAll(failures(part))
                is Incomplete.Timeout, Incomplete.Interrupted, is Incomplete.CollectorCoverage, is Incomplete.InProgress -> Unit
            }
            return collected
        }

        fun combine(
            first: ExecutorDrain,
            second: Incomplete,
        ): Incomplete =
            when (first) {
                Complete -> second
                is Incomplete.Multiple -> Incomplete.Multiple(first.failures + second)
                is Incomplete -> Incomplete.Multiple(listOf(first, second))
            }
    }
}

internal class ServiceDrainException(
    val report: ExecutorDrain.Incomplete,
    omit: Throwable? = null,
) : IllegalStateException(report.reason, ExecutorDrain.failures(report).firstOrNull { it !== omit }) {
    init {
        for (failure in ExecutorDrain.failures(report)) if (failure !== cause && failure !== omit) addSuppressed(failure)
    }
}

internal fun mergeCleanupFailure(
    first: Throwable?,
    next: Throwable,
): Throwable {
    if (first == null || first === next) return next
    val primary = if (next is Error && first !is Error) next else first
    val secondary = if (primary === first) next else first
    if (secondary !in primary.suppressed) primary.addSuppressed(secondary)
    return primary
}

internal inline fun <T> forEachRetainingCleanupFailures(
    items: List<T>,
    crossinline action: (T) -> Unit,
) {
    var failure: Throwable? = null
    items.forEach { item ->
        val caught = dev.mazewall.platform.fd.FailureBoundary
            .captureThrowable { action(item) }
        if (caught != null) failure = mergeCleanupFailure(failure, caught)
    }
    failure?.let { throw it }
}

/** One absolute entry deadline also budgets contention and collector retirement. */
internal class DrainBudget(
    timeout: Duration,
) {
    private val entered = System.nanoTime()
    private val deadline = entered + timeout.toNanos()

    fun remaining(): Duration = Duration.ofNanos((deadline - System.nanoTime()).coerceAtLeast(0L))

    fun elapsed(): Duration = Duration.ofNanos((System.nanoTime() - entered).coerceAtLeast(0L))

    fun acquire(lock: ReentrantLock): Boolean {
        if (lock.tryLock()) return true
        return try {
            lock.tryLock(remaining().toNanos(), TimeUnit.NANOSECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }
}

/** Required calls expose the real owned handle; interruption never implies physical end. */
internal class OwnedServiceOperation(
    private val runtime: ManagedRuntime,
    private val domain: InProcessDomain,
    private val admitting: AtomicBoolean,
) {
    fun <T> submit(action: Callable<T>): InvocationHandle<T> {
        if (!admitting.get()) throw RejectedExecutionException("service owner is draining")
        return runtime.submit(domain, action)
    }

    fun <T> call(block: () -> T): T {
        val invocation = submit(Callable(block))
        return try {
            invocation.result().toCompletableFuture().get()
        } catch (failure: ExecutionException) {
            throw failure.cause ?: failure
        } catch (failure: InterruptedException) {
            val _ = invocation.requestCancellation()
            Thread.currentThread().interrupt()
            throw failure
        }
    }
}

/** Profiling is diagnostic execution, not a required-protection runtime. */
internal class ProfiledServiceExecutor(
    private val raw: ExecutorService,
) {
    private val accepting = AtomicBoolean(true)

    @Volatile private var delegate: ExecutorService = raw

    @Volatile private var collector: (() -> Unit)? = null
    private var closing: CollectorClose? = null

    // SUPPRESSION-RATIONALE: [worker-boundary] Owned cleanup thread retains original ordinary/fatal failure before physical retirement.
    @Suppress("TooGenericExceptionCaught")
    private class CollectorClose(
        val action: () -> Unit,
    ) {
        val ended = CountDownLatch(1)

        @Volatile var failure: Throwable? = null

        @Volatile var interrupted = false
        val thread: Thread = Thread.ofPlatform().name("web-profiler-collector-close").inheritInheritableThreadLocals(false).unstarted {
            try {
                action()
            } catch (caught: Error) {
                failure = caught
                throw caught
            } catch (caught: Exception) {
                failure = caught
            } finally {
                interrupted = Thread.currentThread().isInterrupted
                ended.countDown()
            }
        }
    }

    internal fun attach(
        wrapper: ExecutorService,
        closeCollector: () -> Unit,
    ) {
        delegate = wrapper
        collector = closeCollector
    }

    fun <T> call(block: () -> T): T {
        ensureAccepting()
        val accepted = delegate.submit(Callable(block))
        return try {
            accepted.get()
        } catch (failure: ExecutionException) {
            throw failure.cause ?: failure
        } catch (failure: InterruptedException) {
            accepted.cancel(true)
            Thread.currentThread().interrupt()
            throw failure
        }
    }

    private fun ensureAccepting() {
        if (!accepting.get()) throw RejectedExecutionException("service executor is draining")
    }

    fun execute(block: () -> Unit) {
        if (!accepting.get()) throw RejectedExecutionException("service executor is draining")
        delegate.execute(block)
    }

    internal fun stopAdmission() {
        accepting.set(false)
        raw.shutdown()
    }

    internal fun rejectAdmission() {
        accepting.set(false)
    }

    internal fun awaitDrain(budget: DrainBudget): ExecutorDrain {
        val stopped = try {
            raw.awaitTermination(budget.remaining().toNanos(), TimeUnit.NANOSECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!stopped) {
            forceStop()
            return if (Thread.currentThread().isInterrupted) ExecutorDrain.Incomplete.Interrupted else ExecutorDrain.Incomplete.Timeout(budget.elapsed())
        }
        val action = collector
        return if (action == null) ExecutorDrain.Complete else awaitCollectorClose(action, budget)
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] A failed cleanup-thread start stays an owned, retryable original failure.
    @Suppress("TooGenericExceptionCaught")
    private fun awaitCollectorClose(
        action: () -> Unit,
        budget: DrainBudget,
    ): ExecutorDrain {
        val attempt = closing ?: CollectorClose(action).also {
            closing = it
            try {
                it.thread.start()
            } catch (failure: Error) {
                it.failure = failure
                it.ended.countDown()
                throw failure
            } catch (failure: Exception) {
                it.failure = failure
                it.ended.countDown()
            }
        }
        try {
            val remaining = budget.remaining().toNanos()
            if (remaining > 0) TimeUnit.NANOSECONDS.timedJoin(attempt.thread, remaining)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        if (attempt.ended.count != 0L || attempt.thread.isAlive) return ExecutorDrain.Incomplete.InProgress("collector close still physically running")
        if (attempt.interrupted) Thread.currentThread().interrupt()
        val failure = attempt.failure
        if (failure != null) {
            closing = null // Retry the exact collector only after its failed close thread has ended.
            return ExecutorDrain.Incomplete.ProfilerCleanup(failure)
        }
        collector = null
        closing = null
        return ExecutorDrain.Complete
    }

    internal fun forceStop() {
        accepting.set(false)
        for (pending in raw.shutdownNow()) if (pending is java.util.concurrent.Future<*>) pending.cancel(false)
    }
}

internal class ServiceExecutorOwner(
    internal val drainTimeout: Duration,
    private val openRuntime: () -> ManagedRuntime = {
        ManagedRuntime.open(
            ProcessPolicyBuilder
                .denyList()
                .blockProcessCreation()
                .build(),
            Duration.ofSeconds(SERVICE_PREPARATION_SECONDS),
            drainTimeout,
        )
    },
) {
    private sealed interface RuntimeLifecycle {
        data object Idle : RuntimeLifecycle

        data object Opening : RuntimeLifecycle

        data class Ready(
            val runtime: ManagedRuntime,
        ) : RuntimeLifecycle
    }

    private sealed interface OwnerLifecycle {
        val runtimeOrNull: ManagedRuntime?
        val acquisitions: Int
        val revision: Long
        val lastIncomplete: ExecutorDrain.Incomplete?

        data class Open(
            val runtime: RuntimeLifecycle = RuntimeLifecycle.Idle,
            override val acquisitions: Int = 0,
            override val revision: Long = 0L,
        ) : OwnerLifecycle {
            override val runtimeOrNull: ManagedRuntime?
                get() = (runtime as? RuntimeLifecycle.Ready)?.runtime
            override val lastIncomplete: ExecutorDrain.Incomplete?
                get() = null
        }

        data class Closing(
            override val runtimeOrNull: ManagedRuntime?,
            override val acquisitions: Int,
            override val revision: Long,
            override val lastIncomplete: ExecutorDrain.Incomplete? = null,
        ) : OwnerLifecycle

        data object Drained : OwnerLifecycle {
            override val runtimeOrNull: ManagedRuntime? = null
            override val acquisitions: Int = 0
            override val revision: Long = 0L
            override val lastIncomplete: ExecutorDrain.Incomplete? = null
        }
    }

    private val stateLock = Any()
    private val cleanupLock = ReentrantLock()
    private val executors = ArrayList<ProfiledServiceExecutor>()
    private val admitting = AtomicBoolean(true)

    @Volatile private var lifecycle: OwnerLifecycle = OwnerLifecycle.Open()

    fun ownProfiling(
        raw: ExecutorService,
        initialize: (ProfiledServiceExecutor) -> Unit = {},
    ): ProfiledServiceExecutor {
        val acquired = synchronized(stateLock) {
            val current = lifecycle
            check(current is OwnerLifecycle.Open) { "service executor owner is closed" }
            retained.add(this)
            lifecycle = current.copy(acquisitions = current.acquisitions + 1, revision = current.revision + 1)
            ProfiledServiceExecutor(raw).also { executors += it }
        }
        try {
            initialize(acquired)
            synchronized(stateLock) {
                if (lifecycle !is OwnerLifecycle.Open) throw RejectedExecutionException("profiling owner closed during acquisition")
            }
            return acquired
        } finally {
            synchronized(stateLock) {
                lifecycle =
                    when (val current = lifecycle) {
                        is OwnerLifecycle.Open -> current.copy(acquisitions = current.acquisitions - 1, revision = current.revision + 1)
                        is OwnerLifecycle.Closing -> current.copy(acquisitions = current.acquisitions - 1, revision = current.revision + 1)
                        OwnerLifecycle.Drained -> current
                    }
            }
        }
    }

    fun prepare(policy: Policy<*, Uncompiled>): OwnedServiceOperation {
        val existing = beginPreparation()
        try {
            val owned = existing ?: openRuntime().also(::publishPreparedRuntime)
            requireOpenForPreparation("runtime acquired after close; retained for retirement")
            val domain = owned.prepare(policy, DomainLimits(SERVICE_WORKERS, SERVICE_ADMISSIONS))
            requireOpenForPreparation("domain prepared after close; retained for retirement")
            return OwnedServiceOperation(owned, domain, admitting)
        } finally {
            finishPreparation()
        }
    }

    private fun beginPreparation(): ManagedRuntime? =
        synchronized(stateLock) {
            val current = lifecycle
            if (current !is OwnerLifecycle.Open || current.runtime is RuntimeLifecycle.Opening) {
                throw RejectedExecutionException("service owner closed or bootstrap already in progress")
            }
            retained.add(this)
            val nextRuntime = if (current.runtime is RuntimeLifecycle.Idle) RuntimeLifecycle.Opening else current.runtime
            lifecycle = current.copy(runtime = nextRuntime, acquisitions = current.acquisitions + 1, revision = current.revision + 1)
            current.runtimeOrNull
        }

    private fun publishPreparedRuntime(acquired: ManagedRuntime) {
        synchronized(stateLock) {
            lifecycle =
                when (val current = lifecycle) {
                    is OwnerLifecycle.Open -> current.copy(runtime = RuntimeLifecycle.Ready(acquired), revision = current.revision + 1)
                    is OwnerLifecycle.Closing -> current.copy(runtimeOrNull = acquired, revision = current.revision + 1)
                    OwnerLifecycle.Drained -> current
                }
        }
    }

    private fun requireOpenForPreparation(message: String) {
        synchronized(stateLock) {
            if (lifecycle !is OwnerLifecycle.Open) throw RejectedExecutionException(message)
        }
    }

    private fun finishPreparation() {
        synchronized(stateLock) {
            lifecycle =
                when (val current = lifecycle) {
                    is OwnerLifecycle.Open -> {
                        val settledRuntime = if (current.runtime is RuntimeLifecycle.Opening) RuntimeLifecycle.Idle else current.runtime
                        current.copy(runtime = settledRuntime, acquisitions = current.acquisitions - 1, revision = current.revision + 1)
                    }
                    is OwnerLifecycle.Closing -> current.copy(acquisitions = current.acquisitions - 1, revision = current.revision + 1)
                    OwnerLifecycle.Drained -> current
                }
        }
    }

    fun stopAdmissionAndDrain(): ExecutorDrain = stopAdmissionAndDrain(DrainBudget(drainTimeout))

    internal fun stopAdmissionAndDrain(budget: DrainBudget): ExecutorDrain {
        if (markClosingAndRejectAdmission()) return ExecutorDrain.Complete
        if (!budget.acquire(cleanupLock)) {
            val previous = lifecycle.lastIncomplete
            val pending = ExecutorDrain.Incomplete.InProgress("cleanup already running or caller interrupted")
            return if (previous == null) pending else ExecutorDrain.combine(previous, pending)
        }
        try {
            val snapshot = synchronized(stateLock) { Triple(lifecycle.runtimeOrNull, executors.toList(), lifecycle.revision) }
            val outcome = executeDrainSteps(snapshot.first, snapshot.second, snapshot.third, budget)
            rethrowFatalDrainError(outcome)
            return outcome
        } finally {
            cleanupLock.unlock()
        }
    }

    private fun markClosingAndRejectAdmission(): Boolean =
        synchronized(stateLock) {
            val current = lifecycle
            if (current is OwnerLifecycle.Drained) return true
            retained.add(this) // Root before shutdown/native/collector effects, including exceptional exits.
            if (current is OwnerLifecycle.Open) {
                lifecycle = OwnerLifecycle.Closing(current.runtimeOrNull, current.acquisitions, current.revision)
            }
            admitting.set(false)
            executors.forEach(ProfiledServiceExecutor::rejectAdmission)
            false
        }

    private fun executeDrainSteps(
        ownedRuntime: ManagedRuntime?,
        snapshotExecutors: List<ProfiledServiceExecutor>,
        snapshotRevision: Long,
        budget: DrainBudget,
    ): ExecutorDrain {
        var outcome: ExecutorDrain = ExecutorDrain.Complete

        fun attempt(action: () -> ExecutorDrain) {
            val drained = attemptDrainStep(action)
            if (drained is ExecutorDrain.Incomplete) outcome = ExecutorDrain.combine(outcome, drained)
        }
        snapshotExecutors.forEach { executor ->
            attempt {
                executor.stopAdmission()
                ExecutorDrain.Complete
            }
        }
        ownedRuntime?.let { owned ->
            attempt { drainOwnedRuntime(owned, budget) }
        }
        snapshotExecutors.forEach { executor -> attempt { executor.awaitDrain(budget) } }
        if (Thread.currentThread().isInterrupted && outcome == ExecutorDrain.Complete) outcome = ExecutorDrain.Incomplete.Interrupted
        return finalizeDrainLifecycle(outcome, snapshotRevision)
    }

    private fun attemptDrainStep(action: () -> ExecutorDrain): ExecutorDrain {
        var result: ExecutorDrain = ExecutorDrain.Complete
        val failure = dev.mazewall.platform.fd.FailureBoundary
            .captureThrowable { result = action() }
        return if (failure != null) ExecutorDrain.Incomplete.ProfilerCleanup(failure) else result
    }

    private fun drainOwnedRuntime(
        owned: ManagedRuntime,
        budget: DrainBudget,
    ): ExecutorDrain =
        when (val report = owned.drain(budget.remaining())) {
            DrainReport.Complete -> ExecutorDrain.Complete
            is DrainReport.Incomplete -> ExecutorDrain.Incomplete.Runtime(report)
        }

    private fun finalizeDrainLifecycle(
        initialOutcome: ExecutorDrain,
        snapshotRevision: Long,
    ): ExecutorDrain =
        synchronized(stateLock) {
            val current = lifecycle
            val outcome =
                if (current.acquisitions != 0 || current.revision != snapshotRevision) {
                    ExecutorDrain.combine(initialOutcome, ExecutorDrain.Incomplete.InProgress("acquisition/publication still requires retirement"))
                } else {
                    initialOutcome
                }
            lifecycle =
                when (outcome) {
                    ExecutorDrain.Complete -> {
                        retained.remove(this)
                        OwnerLifecycle.Drained
                    }
                    is ExecutorDrain.Incomplete ->
                        OwnerLifecycle.Closing(current.runtimeOrNull, current.acquisitions, current.revision, outcome)
                }
            outcome
        }

    private fun rethrowFatalDrainError(outcome: ExecutorDrain) {
        if (outcome !is ExecutorDrain.Incomplete) return
        val failures = ExecutorDrain.failures(outcome)
        val fatal = failures.firstOrNull { it is Error } ?: return
        for (failure in failures) {
            if (failure !== fatal && failure !in fatal.suppressed) fatal.addSuppressed(failure)
        }
        fatal.addSuppressed(ServiceDrainException(outcome, fatal))
        throw fatal
    }

    @PreDestroy
    fun close() {
        when (val report = stopAdmissionAndDrain()) {
            ExecutorDrain.Complete -> Unit
            is ExecutorDrain.Incomplete.Runtime -> throw IncompleteDrainException(report.report)
            is ExecutorDrain.Incomplete -> throw ServiceDrainException(report)
        }
    }

    companion object {
        private const val SERVICE_WORKERS = 4
        private const val SERVICE_ADMISSIONS = 64
        private const val SERVICE_PREPARATION_SECONDS = 30L

        // Spring discards destroyed singletons even when their destruction callback fails.
        private val retained = ConcurrentHashMap.newKeySet<ServiceExecutorOwner>()

        fun drainRetained(): List<ExecutorDrain.Incomplete> {
            val owners = ArrayList(retained)
            val budget = DrainBudget(owners.minOfOrNull { it.drainTimeout } ?: Duration.ZERO)
            val reports = ArrayList<ExecutorDrain.Incomplete>()
            forEachRetainingCleanupFailures(owners) { owner ->
                (owner.stopAdmissionAndDrain(budget) as? ExecutorDrain.Incomplete)?.let(reports::add)
            }
            return reports
        }
    }
}

@Configuration
internal class ServiceExecutionConfig {
    @Bean
    fun serviceExecutorOwner(): ServiceExecutorOwner {
        val seconds = System.getProperty("mazewall.executor-drain-seconds", "10").toLongOrNull()
        require(seconds != null && seconds in 1..MAX_DRAIN_SECONDS) { "mazewall.executor-drain-seconds must be in 1..$MAX_DRAIN_SECONDS" }
        return ServiceExecutorOwner(Duration.ofSeconds(seconds))
    }

    private companion object {
        const val MAX_DRAIN_SECONDS = 300L
    }
}
