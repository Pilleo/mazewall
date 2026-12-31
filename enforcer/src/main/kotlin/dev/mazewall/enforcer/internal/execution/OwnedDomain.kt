package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics
import dev.mazewall.enforcer.api.execution.ExecutionGeneration
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.enforcer.api.execution.PreparedOperationResources
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import dev.mazewall.enforcer.internal.supervisor.SupervisorContext
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.landlock.PreparedLandlock
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

private const val HELPER_TIMEOUT_NANOS = 5_000_000_000L

/** Fixed physical generation; only its trusted bootstrap thread can construct workers. */
internal class OwnedDomain(
    val generation: Long,
    val limits: DomainLimits,
    private val policy: PolicyDefinition<*>,
    private val environment: InstallationEnvironment,
    internal val preparedLandlock: PreparedLandlock?,
    private val preparedOperation: PreparedOperationResources?,
    name: String,
    internal val scoping: FrozenStackScoping,
    private val confined: ConfinedHelperConfiguration? = null,
    liveCarrier: ScopingPreparation.ClaimProgress? = null,
) {
    // DomainHelperRelease lives in DomainHelperState.kt

    internal val registrationKey: Long = generation
    private val lock = Any()
    private var releaseMode: DomainReleaseMode =
        when (scoping) {
            is FrozenStackScoping.Live -> DomainReleaseMode.Live(LiveRelease())
            is FrozenStackScoping.Legacy -> DomainReleaseMode.Standard
        }
    private var phase: GenerationPhase = GenerationPhase.Preparing
    private val bootstrap = Thread.currentThread()
    private val liveHelperContext = (scoping as? FrozenStackScoping.Live)?.bootstrap?.helperContext
    private val helperPreparationEnded = CountDownLatch(if (confined != null || liveHelperContext != null) 1 else 0)
    internal val preparedOperationForTest: PreparedOperationResources?
        get() = preparedOperation
    internal val environmentForTest: InstallationEnvironment
        get() = environment
    internal val helperPreparationEndedForTest: CountDownLatch
        get() = helperPreparationEnded
    internal val liveHelperContextForTest: dev.mazewall.enforcer.internal.supervisor.SupervisorContext?
        get() = liveHelperContext
    internal val admittedCountForTest: Long get() = invocationMetrics.admittedCount

    internal val liveReleaseForTest: LiveRelease?
        get() = synchronized(lock) { (releaseMode as? DomainReleaseMode.Live)?.release }

    internal var helperState: DomainHelperState =
        if (confined == null && liveCarrier == null) {
            DomainHelperState.Released()
        } else {
            DomainHelperState.Retained(
                captureOrNull = liveCarrier?.helperCapture,
                planOrNull = liveCarrier?.helperPlan,
            )
        }

    internal val helperPlan: PreparedHelperReadPlan?
        get() = synchronized(lock) { helperState.planOrNull }
    internal val helperCapture: HelperSupportCapture?
        get() = synchronized(lock) { helperState.captureOrNull }
    internal val helperSession: ConfinedHelperSession?
        get() = synchronized(lock) { helperState.sessionOrNull }

    private val liveReleaseOrNull: LiveRelease?
        get() = (releaseMode as? DomainReleaseMode.Live)?.release
    private val startup = CountDownLatch(limits.workers)

    @Volatile
    internal var threads: List<Thread> = emptyList()
    internal val liveWorkers = LiveWorkers(this, lock, limits.workers, environment.native)
    private val pending = ConcurrentHashMap.newKeySet<OwnedInvocation<*>>()
    private val liveCancellationPermit = LiveCancellationPermit()
    internal val admission = Semaphore(limits.maxAdmissions)
    internal val invocationMetrics = DomainInvocationMetrics()
    val cleanupFailure = AtomicReference<Throwable?>()
    private val threadBuilder = Thread.ofPlatform().name(name, 0L).inheritInheritableThreadLocals(false)

    private class WorkerRunnable(
        private val domain: OwnedDomain,
        private val runnable: Runnable,
        private val slot: LiveWorkerSlot,
    ) : Runnable {
        override fun run() {
            domain.runWorker(runnable, slot)
        }
    }

    private val executor = ThreadPoolExecutor(
        limits.workers,
        limits.workers,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(limits.maxAdmissions),
        ThreadFactory { runnable ->
            check(Thread.currentThread() === bootstrap) { "Worker replacement must originate from the trusted manager" }
            synchronized(lock) {
                val slot = liveWorkers.slot(threads.size)
                threadBuilder.unstarted(WorkerRunnable(this, runnable, slot)).also {
                    slot.thread = it
                    threads = threads + it
                }
            }
        },
        ThreadPoolExecutor.AbortPolicy(),
    )
    internal val liveWorkerAdmission = LiveWorkerAdmission(
        domain = this,
        originalContext = liveHelperContext,
        capacity = limits.workers,
        lock = lock,
        liveWorkers = liveWorkers,
        scoping = scoping,
        generation = generation,
        cleanupFailure = cleanupFailure,
        isPreparing = { phase == GenerationPhase.Preparing },
        helperSnapshot = { LiveHelperBindingSnapshot(retirement?.live() == true, helperPlan, helperSession) },
    )
    internal val liveTaskAdmission = LiveTaskAdmission(
        domain = this,
        lock = lock,
        liveWorkers = liveWorkers,
        pending = pending,
        scoping = scoping,
        native = environment.native,
        isReady = { phase == GenerationPhase.Ready },
        helperPlanProvider = { helperPlan },
    )
    internal val liveHelperRetirement = LiveHelperRetirement()
    internal val retirement: PreparedRetirement? = if (preparedLandlock != null || preparedOperation != null || confined != null) {
        PreparedRetirement(name + "resource-retirement", {
            awaitPhysicalWorkers(helperPreparationEnded, executor, threads)
            liveWorkerAdmission.awaitReceivers()
        }, ::releasePreparedResources, { recordCleanupFailure(cleanupFailure, it) })
    } else {
        null
    }

    internal fun prepare(
        deadline: Deadline,
        afterDomainCommit: () -> Unit = noAfterDomainCommit,
    ) = OwnedDomainLifecycleOps.prepare(
        OwnedDomainLifecycleOps.PrepareParams(
            deadline,
            afterDomainCommit,
            retirement,
            executor,
            helperPreparationEnded,
            ::prepareHelper,
            liveHelperContext,
            ::requireHelperReady,
            environment,
            scoping,
            ::validateResources,
            limits,
            startup,
            ::fail,
            lock,
            liveWorkers,
            { phase },
            { phase = it },
            ::awaitRetirement,
        ),
    )

    fun runWorker(
        runnable: Runnable,
        slot: LiveWorkerSlot,
    ) = OwnedDomainLifecycleOps.runWorker(
        OwnedDomainLifecycleOps.WorkerRunParams(
            this,
            runnable,
            slot,
            policy,
            scoping,
            environment,
            preparedLandlock,
            confined,
            liveHelperContext,
            liveWorkers,
            liveWorkerAdmission,
            startup,
            cleanupFailure,
            ::requireHelperReady,
            ::fail,
        ),
    )

    private data class DeferredSubmitFailure(
        val task: OwnedInvocation<*>,
        val cause: Throwable,
        val liveOnly: Boolean,
    )

    fun <T> submit(action: Callable<T>): InvocationHandle<T> {
        val task: OwnedInvocation<T>
        val deferredFailure: DeferredSubmitFailure?
        synchronized(lock) {
            if (phase != GenerationPhase.Ready) {
                recordRejection()
                throw RejectedExecutionException("Domain generation is not admitting", phase.failure)
            }
            val liveTask = if (scoping is FrozenStackScoping.Live) OwnedInvocation(this, action, liveCancellationPermit) else null
            if (!admission.tryAcquire()) {
                recordRejection()
                throw RejectedExecutionException("Domain admission limit reached")
            }
            task = liveTask ?: OwnedInvocation(this, action, liveCancellationPermit)
            pending.add(task)
            invocationMetrics.recordAdmission()
            deferredFailure = executeTaskLocked(task)
        }
        deferredFailure?.let { failure ->
            if (!failure.liveOnly) failure.task.generationFailed(failure.cause)
            fail(failure.cause)
        }
        return task
    }

    private fun executeTaskLocked(task: OwnedInvocation<*>): DeferredSubmitFailure? {
        var submitted = false
        val cause =
            try {
                executor.execute(task)
                submitted = true
                null
            } catch (rejected: RejectedExecutionException) {
                submitted = true
                recordRejection()
                rejected
            } catch (replacementRefused: IllegalStateException) {
                submitted = true
                replacementRefused
            } catch (replacementRefused: dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException) {
                submitted = true
                replacementRefused
            } finally {
                if (!submitted) {
                    pending.remove(task)
                    admission.release()
                }
            }
        return cause?.let { failure ->
            if (scoping is FrozenStackScoping.Live) {
                phase = GenerationLifecycle.evaluate(phase, GenerationEvent.Failed(failure))
                DeferredSubmitFailure(task, failure, liveOnly = true)
            } else {
                DeferredSubmitFailure(task, failure, liveOnly = false)
            }
        }
    }

    fun fail(problem: Throwable) {
        var hasActiveLiveTask = false
        val first = synchronized(lock) {
            // A task claim uses this same gate; after failure closes it no queued task can Begin.
            hasActiveLiveTask = scoping is FrozenStackScoping.Live && liveWorkers.hasActiveTask()
            liveWorkers.revokeAllTasks()
            phase = GenerationLifecycle.evaluate(phase, GenerationEvent.Failed(problem))
            checkNotNull(phase.failure)
        }
        if (!hasActiveLiveTask) {
            ArrayList(pending).forEach { it.generationFailed(first) }
            if (pending.none { it.isRunning() }) {
                executor.shutdownNow()
                retirement?.request()
            }
            return
        }
        val cleanup = ResourceRetirement()
        cleanup.attempt(::invalidateLiveAdmission)
        cleanup.attempt { executor.shutdownNow() }
        cleanup.attempt { retirement?.request() }
        cleanup.attempt { ArrayList(pending).forEach { task -> cleanup.attempt { task.generationFailed(first) } } }
        val failure = cleanup.failure
        try {
            if (failure != null) recordCleanupFailure(cleanupFailure, failure)
        } finally {
            val _ = cleanup.finishFailure()
        }
        if (failure is Error) throw failure
    }

    fun beginDrain() {
        var hasActiveLiveTask = false
        synchronized(lock) {
            hasActiveLiveTask = scoping is FrozenStackScoping.Live && liveWorkers.hasActiveTask()
            liveWorkers.revokeAllTasks()
            phase = GenerationLifecycle.evaluate(phase, GenerationEvent.Drain)
        }
        try {
            if (hasActiveLiveTask) invalidateLiveAdmission()
        } finally {
            executor.shutdown()
            retirement?.request()
        }
    }

    fun awaitRetirement(deadline: Deadline) {
        executor.awaitTermination(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
        threads.forEach { deadline.join(it) }
        retirement?.await(deadline)
        retireIfStopped()
    }

    fun retireIfStopped() {
        if (physicalWorkersStopped(executor, threads)) {
            retirement?.request()
            if (retired()) synchronized(lock) { phase = GenerationLifecycle.evaluate(phase, GenerationEvent.Retired) }
        }
    }

    private fun releasePreparedResources() {
        if (scoping is FrozenStackScoping.Live) {
            releaseLiveResources()
            return
        }
        if (confined != null) {
            releaseConfinedResources(ConfinedDeadline.mint(environment.native) { HELPER_TIMEOUT_NANOS })
            return
        }
        val cleanup = ResourceRetirement()
        // Claim the public owner's validation monitor before releasing its shared resource set.
        // A pending external validation must retain the complete descriptor/ruleset hierarchy.
        cleanup.attempt { preparedOperation?.retire() }
        cleanup.attempt { preparedLandlock?.retire() }
        cleanup.finish()
    }

    /** Domain-bound original support slots remain reachable through uncertain cleanup. */
    internal fun permitsHelperCapture(
        capture: HelperSupportCapture,
        native: NativeEngine,
        cleanup: Boolean,
    ): Boolean =
        synchronized(lock) {
            val current = helperState
            if (current.captureOrNull !== capture || preparedOperation?.native !== native) return@synchronized false
            if (!cleanup) {
                return@synchronized confined != null && phase == GenerationPhase.Preparing && bootstrap === Thread.currentThread()
            }
            if (confined == null && scoping !is FrozenStackScoping.Live) return@synchronized false
            current is DomainHelperState.Releasing &&
                current.actor === Thread.currentThread() &&
                helperPreparationEnded.count == 0L &&
                physicalWorkersStopped(executor, threads)
        }

    private fun prepareHelper(deadline: Deadline) =
        OwnedDomainHelperOps.prepareHelper(
            OwnedDomainHelperOps.PrepareHelperParams(
                deadline,
                this,
                lock,
                generation,
                environment,
                scoping,
                confined,
                liveHelperContext,
                preparedOperation,
                bootstrap,
                { phase },
                { helperState },
                { helperState = it },
                { helperPlan },
                { helperSession },
            ),
        )

    internal fun requireHelperReady(deadline: ConfinedDeadline) {
        if (confined == null && liveHelperContext == null) return
        val owners = synchronized(lock) { requireNotNull(helperPlan) to requireNotNull(helperSession) }
        owners.second.requireReady(owners.first.manifest.binding, deadline)
    }

    internal fun cancelLiveInvocation(
        invocation: OwnedInvocation<*>,
        permit: LiveCancellationPermit,
    ): OwnedInvocation.LiveCancellation {
        val isPending =
            synchronized(lock) {
                check(permit === liveCancellationPermit && invocation.belongsTo(this)) { "Live cancellation does not own this domain" }
                pending.contains(invocation)
            }
        if (!isPending) return OwnedInvocation.LiveCancellation.Ended
        val transition = invocation.markLiveCancellation(permit)
        if (transition != OwnedInvocation.LiveCancellation.Ended) {
            synchronized(lock) {
                if (phase == GenerationPhase.Ready) {
                    liveWorkers.revokeAllTasks()
                    phase = GenerationPhase.Draining
                }
            }
        }
        return transition
    }

    fun initialConfinedRetirementEnded(): Boolean =
        (confined != null || scoping is FrozenStackScoping.Live) &&
            physicalWorkersStopped(executor, threads) &&
            liveWorkerAdmission.receiversExited() &&
            retirement?.finished() == true

    internal val isLiveScoping: Boolean get() = scoping is FrozenStackScoping.Live

    internal fun blockedEntryFailure(): Throwable? =
        synchronized(lock) {
            phase.failure?.takeIf { phase != GenerationPhase.Ready && phase != GenerationPhase.Draining }
        }

    fun retryConfinedRetirement(deadline: ConfinedDeadline) {
        check(initialConfinedRetirementEnded()) { "Initial helper retirement still owns cleanup" }
        if (scoping is FrozenStackScoping.Live) releaseLiveResources(allowPendingRetry = true) else releaseConfinedResources(deadline)
        retireIfStopped()
    }

    internal inner class LiveHelperRetirement {
        fun abortBeforePrepare() {
            check(Thread.currentThread() === bootstrap) { "Only the originating bootstrap can retire an unstarted domain" }
            executor.shutdownNow()
            helperPreparationEnded.countDown()
            retirement?.releaseUnstarted()
        }

        fun close() =
            closeHelperPins(lock, environment.native, HELPER_TIMEOUT_NANOS, { helperState }, { helperState = it }) {
                check(helperPreparationEnded.count == 0L && physicalWorkersStopped(executor, threads))
            }

        fun retireSessionAndPins(deadline: ConfinedDeadline) =
            executeRetireSessionAndPins(deadline, lock, { helperState }) {
                helperState = helperState.markClosed(ConfinedReleasePart.HELPER_PINS)
            }
    }

    private fun releaseLiveResources(allowPendingRetry: Boolean = false) =
        OwnedDomainHelperOps.releaseLiveResources(
            allowPendingRetry,
            lock,
            scoping,
            liveWorkers,
            liveWorkerAdmission,
            liveHelperRetirement::close,
            preparedLandlock,
            preparedOperation,
            { liveReleaseOrNull },
            { releaseMode = it },
        )

    private fun releaseConfinedResources(deadline: ConfinedDeadline) =
        OwnedDomainHelperOps.releaseConfinedResources(
            OwnedDomainHelperOps.ConfinedReleaseParams(
                deadline,
                lock,
                helperPreparationEnded,
                executor,
                threads,
                cleanupFailure,
                liveHelperRetirement::retireSessionAndPins,
                preparedOperation,
                preparedLandlock,
                { helperState },
                { helperState = it },
            ),
        )

    internal fun closeLiveAdmission() {
        if (scoping !is FrozenStackScoping.Live) return
        synchronized(lock) {
            liveWorkers.revokeAllTasks()
            if (phase == GenerationPhase.Ready) phase = GenerationPhase.Draining
        }
        invalidateLiveAdmission()
    }

    internal fun revokeLiveEndpoint(endpoint: LiveObservationEndpoint) =
        OwnedDomainHelperOps.revokeLiveEndpoint(
            endpoint = endpoint,
            lock = lock,
            scoping = scoping,
            liveWorkers = liveWorkers,
            getPhase = { phase },
            setPhase = { phase = it },
            onLost = ::fail,
        )

    private fun invalidateLiveAdmission() =
        OwnedDomainHelperOps.invalidateLiveAdmission(
            lock = lock,
            scoping = scoping,
            getLiveRelease = { liveReleaseOrNull },
            setReleaseMode = { releaseMode = it },
        )

    fun validateResources() {
        preparedLandlock?.validate()
        preparedOperation?.validate()
        if (confined != null) requireHelperReady(ConfinedDeadline.mint(environment.native) { HELPER_TIMEOUT_NANOS })
    }

    internal val needsResourceValidation: Boolean get() = preparedLandlock != null

    fun retired(): Boolean =
        physicalWorkersStopped(executor, threads) &&
            liveWorkerAdmission.receiversExited() &&
            (retirement?.finished() != false) &&
            synchronized(lock) {
                liveReleaseComplete(liveReleaseOrNull) && helperState.isReleased
            }

    fun drainSnapshot(): DomainDrainSnapshot =
        OwnedDomainHelperOps.buildDrainSnapshot(
            lock = lock,
            executor = executor,
            threads = threads,
            liveWorkerAdmission = liveWorkerAdmission,
            retirement = retirement,
            cleanupFailure = cleanupFailure,
            pendingSize = pending.size,
            liveWorkersCount = liveWorkers(),
            getLiveRelease = { liveReleaseOrNull },
            getHelperState = { helperState },
        )

    fun permitsInlineContinuation(): Boolean =
        synchronized(lock) {
            phase.failure == null && (phase == GenerationPhase.Ready || phase == GenerationPhase.Draining)
        }

    fun failedRetirementPending(): Boolean {
        val failed = synchronized(lock) { phase.failure != null }
        return failed && !retired()
    }

    fun liveWorkers(): Int = threads.count { it.isAlive } + if (retirement?.live() == true) 1 else 0

    fun recordRejection() {
        invocationMetrics.recordRejection()
    }

    fun diagnostics(runtimeAccepting: Boolean): ExecutionDiagnostics {
        val isRetired = retired()
        return synchronized(lock) {
            val cleanupFailed = cleanupFailure.get() != null
            val sampled = when (phase) {
                GenerationPhase.Preparing -> ExecutionDiagnosticState.PREPARING
                GenerationPhase.Ready -> if (runtimeAccepting) ExecutionDiagnosticState.READY else ExecutionDiagnosticState.DRAINING
                GenerationPhase.Draining -> ExecutionDiagnosticState.DRAINING
                is GenerationPhase.Failed -> ExecutionDiagnosticState.FAILED
                is GenerationPhase.Closed -> ExecutionDiagnosticState.CLOSED
            }
            ExecutionDiagnostics(
                if (phase.failure != null || cleanupFailed) ExecutionDiagnosticState.FAILED else sampled,
                ExecutionGeneration.InProcess(generation),
                invocationMetrics.snapshot(),
                liveWorkers(),
                pending.size,
                phase is GenerationPhase.Closed && isRetired && !cleanupFailed && pending.isEmpty(),
            )
        }
    }

    fun finished(
        task: OwnedInvocation<*>,
        removeQueued: Boolean = false,
    ) {
        if (removeQueued) executor.remove(task)
        val shouldShutdown = synchronized(lock) {
            check(pending.remove(task)) { "Invocation admission already released" }
            admission.release()
            pending.isEmpty() && phase.failure != null
        }
        if (shouldShutdown) {
            executor.shutdown()
            retirement?.request()
        }
    }
}
