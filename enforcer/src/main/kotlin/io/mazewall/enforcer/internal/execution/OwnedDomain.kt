package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.InstallationReceipt
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics
import io.mazewall.enforcer.api.execution.ExecutionGeneration
import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Deadline
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong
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
            is FrozenStackScoping.Legacy ->
                if (preparedOperation?.isDirectResult() == true) {
                    DomainReleaseMode.Direct()
                } else {
                    DomainReleaseMode.Standard
                }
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
    internal val liveHelperContextForTest: io.mazewall.enforcer.internal.supervisor.SupervisorContext?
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

    private val directPhase: DirectRetirementPhase
        get() = (releaseMode as? DomainReleaseMode.Direct)?.phase ?: DirectRetirementPhase.Idle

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

    internal val allowsDirectValidation: Boolean
        get() = synchronized(lock) { !directPhase.isRetiring && (phase == GenerationPhase.Preparing || phase == GenerationPhase.Ready) }

    internal val hasDirectRulesetReceipt: Boolean
        get() = synchronized(lock) { directPhase === DirectRetirementPhase.RulesetClosed }

    internal val isDirectWorkerActor: Boolean
        get() = synchronized(lock) { phase == GenerationPhase.Preparing && RuntimeWorkerContext.current === this && threads.any { it === Thread.currentThread() } }

    internal val isDirectRetirementActor: Boolean
        get() = synchronized(lock) { directPhase.isRetiring && retirement?.isCurrentReleaseActor() == true && physicalWorkersStopped(executor, threads) }

    internal fun prepare(
        deadline: Deadline,
        afterDomainCommit: () -> Unit = noAfterDomainCommit,
    ) {
        retirement?.let { owner ->
            ResourceRetirement.runWithRollback({ owner.start() }, {
                executor.shutdownNow()
                helperPreparationEnded.countDown()
                owner.releaseUnstarted()
            })
        }
        try {
            afterDomainCommit()
            prepareHelper(deadline)
            if (liveHelperContext != null) requireHelperReady(ConfinedDeadline.mint(environment.native, deadline::remainingNanos))
        } finally {
            helperPreparationEnded.countDown()
        }
        if (liveHelperContext == null) requireSupportedScopingStart(scoping)
        validateResources()
        val started = executor.prestartAllCoreThreads()
        // Early failure can stop the executor before the remaining workers are created.
        repeat((limits.workers - started).coerceAtLeast(0)) { startup.countDown() }
        if (!startup.await(deadline.remainingNanos(), TimeUnit.NANOSECONDS)) fail(TimeoutException("Required worker preparation did not finish"))
        val problem = synchronized(lock) {
            val event = if (scoping is FrozenStackScoping.Live && !liveWorkers.allObservationInstalled()) {
                GenerationEvent.Failed(IllegalStateException("Live observation endpoint was not installed"))
            } else {
                GenerationEvent.Prepared
            }
            phase = GenerationLifecycle.evaluate(phase, event)
            phase.failure ?: if (phase != GenerationPhase.Ready) RejectedExecutionException("Domain preparation ended during drain") else null
        }
        if (problem != null) {
            fail(problem)
            awaitRetirement(deadline)
            throw problem
        }
        validateResources()
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Record worker startup/body/receipt failures, retire executor, rethrow only Errors.
    fun runWorker(
        runnable: Runnable,
        slot: LiveWorkerSlot,
    ) {
        var receipt: InstallationReceipt? = null
        var terminal: Throwable? = null
        RuntimeWorkerContext.enter(this, scoping)
        try {
            try {
                if (confined != null || liveHelperContext != null) requireHelperReady(ConfinedDeadline.mint(environment.native) { HELPER_TIMEOUT_NANOS })
                val validation = when (scoping) {
                    is FrozenStackScoping.Live -> {
                        RuntimeWorkerContext.bindLiveWorker(liveWorkers.register(slot, scoping))
                        liveWorkerAdmission.reserveLiveValidation(slot)
                    }
                    is FrozenStackScoping.Legacy -> null
                }
                if (liveHelperContext == null) requireSupportedScopingStart(scoping)
                receipt = ContainedExecutors.installOnCurrentThread(policy, scoping, environment, preparedLandlock, validation)
                val _ = receipt.requireInstalled()
            } catch (installationFailure: Throwable) {
                if (slot.registrationReserved && slot.worker == null && slot.registrationFailure == null) slot.registrationFailure = installationFailure
                terminal = installationFailure
                fail(installationFailure)
            } finally {
                startup.countDown()
            }
            // Even failed startup enters the now-stopped executor's empty lifecycle loop,
            // so the JDK worker is retired rather than stranded before runWorker bookkeeping.
            try {
                runnable.run()
            } catch (workerFailure: Throwable) {
                terminal = terminal ?: workerFailure
                fail(workerFailure)
            }
        } finally {
            try {
                receipt?.close()
            } catch (closeFailure: Throwable) {
                recordCleanupFailure(cleanupFailure, closeFailure)
                terminal = CleanupFailures.merge(terminal, closeFailure)
                fail(closeFailure)
            } finally {
                RuntimeWorkerContext.exit()
            }
        }
        if (terminal is Error) throw terminal
    }

    fun <T> submit(action: Callable<T>): InvocationHandle<T> {
        val task: OwnedInvocation<T>
        var liveRejection: Throwable? = null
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
            var submitted = false
            try {
                executor.execute(task)
                submitted = true
            } catch (rejected: RejectedExecutionException) {
                submitted = true
                recordRejection()
                liveRejection = recordSubmitFailure(task, rejected)
            } catch (replacementRefused: IllegalStateException) {
                submitted = true
                liveRejection = recordSubmitFailure(task, replacementRefused)
            } catch (replacementRefused: ContainmentChildLaunch.Refused) {
                submitted = true
                liveRejection = recordSubmitFailure(task, replacementRefused)
            } finally {
                if (!submitted) {
                    // An unexpected Error/RuntimeException escaped before the executor accepted the task.
                    pending.remove(task)
                    admission.release()
                }
            }
        }
        liveRejection?.let(::fail)
        return task
    }

    private fun recordSubmitFailure(
        task: OwnedInvocation<*>,
        cause: Throwable,
    ): Throwable? =
        if (scoping is FrozenStackScoping.Live) {
            phase = GenerationLifecycle.evaluate(phase, GenerationEvent.Failed(cause))
            cause
        } else {
            task.generationFailed(cause)
            fail(cause)
            null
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
        if (preparedOperation?.isDirectResult() == true) {
            synchronized(lock) {
                check(!directPhase.isRetiring && retirement?.isCurrentReleaseActor() == true && physicalWorkersStopped(executor, threads))
                releaseMode = DomainReleaseMode.Direct(DirectRetirementPhase.ClosingRuleset)
            }
            var released = false
            try {
                preparedOperation.awaitDirectValidators(DirectClaimAction.RETIRE_DOMAIN)
                checkNotNull(preparedLandlock).closeDirect(DirectClaimAction.RETIRE_DOMAIN)
                synchronized(lock) { releaseMode = DomainReleaseMode.Direct(DirectRetirementPhase.RulesetClosed) }
                preparedOperation.retireDirect(DirectClaimAction.RETIRE_DOMAIN)
                released = true
            } finally {
                synchronized(lock) {
                    releaseMode = DomainReleaseMode.Direct(if (released) DirectRetirementPhase.Released else DirectRetirementPhase.Idle)
                }
            }
            return
        }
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

    private fun prepareHelper(deadline: Deadline) {
        val context: SupervisorContext
        val observations: HelperSecurityObservation
        val plan: PreparedHelperReadPlan
        val liveContext = liveHelperContext
        if (liveContext != null) {
            val live = scoping as FrozenStackScoping.Live
            context = liveContext
            observations = checkNotNull(live.bootstrap.helperAdmission).observations
            plan = checkNotNull(helperPlan)
        } else {
            val configuration = confined ?: return
            val operation = requireNotNull(preparedOperation)
            val resources = operation.resources
            val bootstrap = requireNotNull(configuration.context.confinedBootstrap).parent
            val parent = configuration.observations.observeAncestry(
                bootstrap.identity.pid,
                environment.native.process.gettid(),
                HelperSecurityObservation.Lineage.Tier1,
            )
            parent.requireLineage(bootstrap, HelperSecurityObservation.Lineage.Tier1)
            val binding = HelperBinding(
                parent.identity.pid,
                parent.identity.startTimeTicks,
                generation,
                resources.generation,
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(configuration.policy.toJson().toByteArray())),
            )
            val capture = HelperSupportCapture(this, operation.native)
            synchronized(lock) {
                check(phase == GenerationPhase.Preparing && Thread.currentThread() === this.bootstrap)
                val current = checkNotNull(helperState as? DomainHelperState.Retained)
                check(confined === configuration && preparedOperation === operation && current.captureOrNull == null)
                helperState = current.copy(captureOrNull = capture)
            }
            plan = PreparedHelperReadPlan.captureOwned(
                configuration.policy,
                resources,
                binding,
                configuration.support,
                configuration.lifetime,
                operation.native,
                parent.ancestry,
                capture,
            )
            synchronized(lock) {
                val current = checkNotNull(helperState as? DomainHelperState.Retained)
                helperState = current.copy(planOrNull = plan)
                check(phase == GenerationPhase.Preparing) { "Confined preparation was stopped before setup" }
            }
            context = configuration.context
            observations = configuration.observations
        }
        val result = SupervisorInstaller.prepareConfinedHelper(
            plan,
            context,
            environment.native,
            ConfinedDeadline.mint(environment.native, deadline::remainingNanos),
            retain = { session ->
                synchronized(lock) {
                    val current = checkNotNull(helperState as? DomainHelperState.Retained)
                    check(current.sessionOrNull == null)
                    helperState = current.copy(sessionOrNull = session)
                    check(phase == GenerationPhase.Preparing) { "Confined preparation was stopped before connection acquisition" }
                }
            },
            cancelled = { synchronized(lock) { phase != GenerationPhase.Preparing && phase != GenerationPhase.Ready } },
            observations = observations,
        )
        when (result) {
            is ConfinedHelperPreparation.Ready -> check(result.binding == plan.manifest.binding && result.session === helperSession)
            is ConfinedHelperPreparation.Rejected -> throw result.cause
        }
    }

    internal fun requireHelperReady(deadline: ConfinedDeadline) {
        if (confined == null && liveHelperContext == null) return
        val owners = synchronized(lock) { requireNotNull(helperPlan) to requireNotNull(helperSession) }
        owners.second.requireReady(owners.first.manifest.binding, deadline)
    }

    internal fun cancelLiveInvocation(
        invocation: OwnedInvocation<*>,
        permit: LiveCancellationPermit,
    ): OwnedInvocation.LiveCancellation =
        synchronized(lock) {
            check(permit === liveCancellationPermit && invocation.belongsTo(this)) { "Live cancellation does not own this domain" }
            if (!pending.contains(invocation)) return@synchronized OwnedInvocation.LiveCancellation.Ended
            val transition = invocation.markLiveCancellation(permit)
            if (transition != OwnedInvocation.LiveCancellation.Ended && phase == GenerationPhase.Ready) {
                liveWorkers.revokeAllTasks()
                phase = GenerationPhase.Draining
            }
            transition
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

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Commit Unknown/Retained under lock without interrupting retry actor on historical IE.
    private fun releaseLiveResources(allowPendingRetry: Boolean = false) {
        check(liveWorkerAdmission.receiversExited()) { "Live receiver still owns its resources" }
        val live = scoping as FrozenStackScoping.Live
        val initial = synchronized(lock) {
            val current = checkNotNull(liveReleaseOrNull)
            if (!current.mayRelease(allowPendingRetry)) return
            current.copy(pass = ScopingPreparation.ReleasePass.Releasing).also { releaseMode = DomainReleaseMode.Live(it) }
        }
        val holder = LiveReleaseProgress(initial)
        try {
            executeLiveReleaseSteps(holder, live, liveWorkers, liveHelperRetirement::close, preparedLandlock, preparedOperation)
        } catch (failure: Throwable) {
            holder.state = holder.state.copy(failure = CleanupFailures.merge(holder.state.failure, failure))
            throw failure
        } finally {
            synchronized(lock) { releaseMode = DomainReleaseMode.Live(holder.state.copy(pass = ScopingPreparation.ReleasePass.Retained)) }
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record confined-retirement failure before resetting state without interrupting retry actor on IE.
    private fun releaseConfinedResources(deadline: ConfinedDeadline) {
        val claimed = synchronized(lock) {
            when (val current = helperState) {
                is DomainHelperState.Released, is DomainHelperState.Releasing -> false
                is DomainHelperState.Retained -> {
                    check(helperPreparationEnded.count == 0L && physicalWorkersStopped(executor, threads))
                    helperState = DomainHelperState.Releasing(Thread.currentThread(), current.captureOrNull, current.planOrNull, current.sessionOrNull, current.closedParts)
                    true
                }
            }
        }
        if (!claimed) return
        var released = false
        try {
            liveHelperRetirement.retireSessionAndPins(deadline)
            if (!synchronized(lock) { helperState.hasClosed(ConfinedReleasePart.OPERATION) }) {
                preparedOperation?.retire()
                synchronized(lock) { helperState = helperState.markClosed(ConfinedReleasePart.OPERATION) }
            }
            if (!synchronized(lock) { helperState.hasClosed(ConfinedReleasePart.LANDLOCK) }) {
                preparedLandlock?.retire()
                synchronized(lock) { helperState = helperState.markClosed(ConfinedReleasePart.LANDLOCK) }
            }
            released = true
        } catch (failure: Throwable) {
            recordCleanupFailure(cleanupFailure, failure)
            throw failure
        } finally {
            synchronized(lock) { helperState = helperState.finishReleasing(released) }
        }
    }

    internal fun closeLiveAdmission() {
        if (scoping !is FrozenStackScoping.Live) return
        synchronized(lock) {
            liveWorkers.revokeAllTasks()
            if (phase == GenerationPhase.Ready) phase = GenerationPhase.Draining
        }
        invalidateLiveAdmission()
    }

    internal fun revokeLiveEndpoint(endpoint: LiveObservationEndpoint) {
        if (scoping !is FrozenStackScoping.Live) return
        val lost = synchronized(lock) {
            val slot = endpoint.slot
            if (!liveWorkers.owns(slot) || !slot.endpointIsInstalled(endpoint)) {
                false
            } else {
                slot.endpoint = LiveEndpointState.Lost(endpoint)
                slot.revokePublication()
                val transitioned = phase == GenerationPhase.Ready
                if (transitioned) phase = GenerationPhase.Draining
                transitioned
            }
        }
        if (lost) fail(IllegalStateException("Live observation endpoint was lost"))
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record invalidate failure (invalidate=Unknown) and restore interrupt before publishing Retained.
    private fun invalidateLiveAdmission() {
        val live = scoping as? FrozenStackScoping.Live ?: return
        var progress = synchronized(lock) {
            val current = checkNotNull(liveReleaseOrNull)
            val eligible = current.pass != ScopingPreparation.ReleasePass.Releasing &&
                current.invalidate == ScopingPreparation.ReleaseStep.NotAttempted &&
                !current.earlyInvalidateAttempted &&
                current.nativeOutcome == null &&
                current.failure == null
            if (!eligible) return
            current
                .copy(
                    pass = ScopingPreparation.ReleasePass.Releasing,
                    invalidate = ScopingPreparation.ReleaseStep.Unknown,
                    earlyInvalidateAttempted = true,
                ).also { releaseMode = DomainReleaseMode.Live(it) }
        }
        try {
            val owner = live.bootstrap.staging
            progress = observeLiveInvalidation(progress, owner.capability.invalidate(owner))
        } catch (failure: Throwable) {
            progress = progress.copy(failure = CleanupFailures.merge(progress.failure, failure))
            restoreInterrupt(failure)
            throw failure
        } finally {
            synchronized(lock) { releaseMode = DomainReleaseMode.Live(progress.copy(pass = ScopingPreparation.ReleasePass.Retained)) }
        }
    }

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
            domainResourcesRetired(lock, preparedOperation?.isDirectResult() == true) { directResult ->
                (!directResult || directPhase === DirectRetirementPhase.Released) &&
                    liveReleaseComplete(liveReleaseOrNull) &&
                    helperState.isReleased
            }

    fun drainSnapshot(): DomainDrainSnapshot {
        // All asynchronous failure producers must physically end before a successful
        // observation. Later completion cannot upgrade this captured pending state.
        val workersStopped = physicalWorkersStopped(executor, threads)
        val outcome = retirement?.outcome()
        val retired =
            workersStopped &&
                liveWorkerAdmission.receiversExited() &&
                (retirement == null || outcome?.releaseAttempted == true) &&
                domainResourcesRetired(lock, preparedOperation?.isDirectResult() == true) { directResult ->
                    (!directResult || directPhase === DirectRetirementPhase.Released) &&
                        liveReleaseComplete(liveReleaseOrNull) &&
                        helperState.isReleased
                }
        val live = liveWorkers()
        val retained = cleanupFailure.get()
        val liveFailure = synchronized(lock) { liveReleaseOrNull?.failure }
        val history = liveFailure?.let { CleanupFailures.merge(retained, it) } ?: retained
        val failure = outcome?.failure?.let { CleanupFailures.merge(history, it) } ?: history
        return DomainDrainSnapshot(retired, live, pending.size, failure)
    }

    fun permitsInlineContinuation(): Boolean =
        synchronized(lock) {
            phase.failure == null && (phase == GenerationPhase.Ready || phase == GenerationPhase.Draining)
        }

    fun failedRetirementPending(): Boolean = synchronized(lock) { phase.failure != null && !retired() }

    fun liveWorkers(): Int = threads.count { it.isAlive } + if (retirement?.live() == true) 1 else 0

    fun recordRejection() {
        invocationMetrics.recordRejection()
    }

    fun diagnostics(runtimeAccepting: Boolean): ExecutionDiagnostics =
        synchronized(lock) {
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
                phase is GenerationPhase.Closed && retired() && !cleanupFailed && pending.isEmpty(),
            )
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
