package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.execution.PreparedOperationResources
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import dev.mazewall.enforcer.internal.supervisor.SupervisorContext
import dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.landlock.PreparedLandlock
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.lifecycle.Deadline
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.atomic.AtomicReference

internal object OwnedDomainHelperOps {
    internal data class PrepareHelperParams(
        val deadline: Deadline,
        val domain: OwnedDomain,
        val lock: Any,
        val generation: Long,
        val environment: InstallationEnvironment,
        val scoping: FrozenStackScoping,
        val confined: ConfinedHelperConfiguration?,
        val liveHelperContext: SupervisorContext?,
        val preparedOperation: PreparedOperationResources?,
        val bootstrapThread: Thread,
        val getPhase: () -> GenerationPhase,
        val getHelperState: () -> DomainHelperState,
        val setHelperState: (DomainHelperState) -> Unit,
        val getHelperPlan: () -> PreparedHelperReadPlan?,
        val getHelperSession: () -> ConfinedHelperSession?,
    )

    internal data class ConfinedReleaseParams(
        val deadline: ConfinedDeadline,
        val lock: Any,
        val helperPreparationEnded: CountDownLatch,
        val executor: ThreadPoolExecutor,
        val threads: List<Thread>,
        val cleanupFailure: AtomicReference<Throwable?>,
        val retireSessionAndPins: (ConfinedDeadline) -> Unit,
        val preparedOperation: PreparedOperationResources?,
        val preparedLandlock: PreparedLandlock?,
        val getHelperState: () -> DomainHelperState,
        val setHelperState: (DomainHelperState) -> Unit,
    )

    fun prepareHelper(params: PrepareHelperParams) {
        val deadline = params.deadline
        val domain = params.domain
        val lock = params.lock
        val generation = params.generation
        val environment = params.environment
        val scoping = params.scoping
        val confined = params.confined
        val liveHelperContext = params.liveHelperContext
        val preparedOperation = params.preparedOperation
        val bootstrapThread = params.bootstrapThread
        val getPhase = params.getPhase
        val getHelperState = params.getHelperState
        val setHelperState = params.setHelperState
        val getHelperPlan = params.getHelperPlan
        val getHelperSession = params.getHelperSession
        val context: SupervisorContext
        val observations: HelperSecurityObservation
        val plan: PreparedHelperReadPlan
        if (liveHelperContext != null) {
            val live = scoping as FrozenStackScoping.Live
            context = liveHelperContext
            observations = checkNotNull(live.bootstrap.helperAdmission).observations
            plan = checkNotNull(getHelperPlan())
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
            val capture = HelperSupportCapture(domain, operation.native)
            synchronized(lock) {
                check(getPhase() == GenerationPhase.Preparing && Thread.currentThread() === bootstrapThread)
                val current = checkNotNull(getHelperState() as? DomainHelperState.Retained)
                check(current.captureOrNull == null)
                setHelperState(current.copy(captureOrNull = capture))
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
                val current = checkNotNull(getHelperState() as? DomainHelperState.Retained)
                setHelperState(current.copy(planOrNull = plan))
                check(getPhase() == GenerationPhase.Preparing) { "Confined preparation was stopped before setup" }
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
                    val current = checkNotNull(getHelperState() as? DomainHelperState.Retained)
                    check(current.sessionOrNull == null)
                    setHelperState(current.copy(sessionOrNull = session))
                    check(getPhase() == GenerationPhase.Preparing) { "Confined preparation was stopped before connection acquisition" }
                }
            },
            cancelled = { synchronized(lock) { getPhase() != GenerationPhase.Preparing && getPhase() != GenerationPhase.Ready } },
            observations = observations,
        )
        when (result) {
            is ConfinedHelperPreparation.Ready -> check(result.binding == plan.manifest.binding && result.session === getHelperSession())
            is ConfinedHelperPreparation.Rejected -> throw result.cause
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Commit Unknown/Retained under lock without interrupting retry actor on historical IE.
    fun releaseLiveResources(
        allowPendingRetry: Boolean,
        lock: Any,
        scoping: FrozenStackScoping,
        liveWorkers: LiveWorkers,
        liveWorkerAdmission: LiveWorkerAdmission,
        closeHelperPins: () -> Unit,
        preparedLandlock: PreparedLandlock?,
        preparedOperation: PreparedOperationResources?,
        getLiveRelease: () -> LiveRelease?,
        setReleaseMode: (DomainReleaseMode) -> Unit,
    ) {
        check(liveWorkerAdmission.receiversExited()) { "Live receiver still owns its resources" }
        val live = scoping as FrozenStackScoping.Live
        val initial = synchronized(lock) {
            val current = checkNotNull(getLiveRelease())
            if (!current.mayRelease(allowPendingRetry)) return
            current.copy(pass = ScopingPreparation.ReleasePass.Releasing).also { setReleaseMode(DomainReleaseMode.Live(it)) }
        }
        val holder = LiveReleaseProgress(initial)
        try {
            executeLiveReleaseSteps(holder, live, liveWorkers, closeHelperPins, preparedLandlock, preparedOperation)
        } catch (failure: Throwable) {
            holder.state = holder.state.copy(failure = CleanupFailures.merge(holder.state.failure, failure))
            throw failure
        } finally {
            synchronized(lock) { setReleaseMode(DomainReleaseMode.Live(holder.state.copy(pass = ScopingPreparation.ReleasePass.Retained))) }
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record confined-retirement failure before resetting state without interrupting retry actor on IE.
    fun releaseConfinedResources(params: ConfinedReleaseParams) {
        val deadline = params.deadline
        val lock = params.lock
        val helperPreparationEnded = params.helperPreparationEnded
        val executor = params.executor
        val threads = params.threads
        val cleanupFailure = params.cleanupFailure
        val retireSessionAndPins = params.retireSessionAndPins
        val preparedOperation = params.preparedOperation
        val preparedLandlock = params.preparedLandlock
        val getHelperState = params.getHelperState
        val setHelperState = params.setHelperState
        val claimed = synchronized(lock) {
            when (val current = getHelperState()) {
                is DomainHelperState.Released, is DomainHelperState.Releasing -> false
                is DomainHelperState.Retained -> {
                    check(helperPreparationEnded.count == 0L && physicalWorkersStopped(executor, threads))
                    setHelperState(
                        DomainHelperState.Releasing(Thread.currentThread(), current.captureOrNull, current.planOrNull, current.sessionOrNull, current.closedParts),
                    )
                    true
                }
            }
        }
        if (!claimed) return
        var released = false
        try {
            retireSessionAndPins(deadline)
            if (!synchronized(lock) { getHelperState().hasClosed(ConfinedReleasePart.OPERATION) }) {
                preparedOperation?.retire()
                synchronized(lock) { setHelperState(getHelperState().markClosed(ConfinedReleasePart.OPERATION)) }
            }
            if (!synchronized(lock) { getHelperState().hasClosed(ConfinedReleasePart.LANDLOCK) }) {
                preparedLandlock?.retire()
                synchronized(lock) { setHelperState(getHelperState().markClosed(ConfinedReleasePart.LANDLOCK)) }
            }
            released = true
        } catch (failure: Throwable) {
            recordCleanupFailure(cleanupFailure, failure)
            throw failure
        } finally {
            synchronized(lock) { setHelperState(getHelperState().finishReleasing(released)) }
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record invalidate failure (invalidate=Unknown) and restore interrupt before publishing Retained.
    fun invalidateLiveAdmission(
        lock: Any,
        scoping: FrozenStackScoping,
        getLiveRelease: () -> LiveRelease?,
        setReleaseMode: (DomainReleaseMode) -> Unit,
    ) {
        val live = scoping as? FrozenStackScoping.Live ?: return
        var progress = synchronized(lock) {
            val current = checkNotNull(getLiveRelease())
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
                ).also { setReleaseMode(DomainReleaseMode.Live(it)) }
        }
        try {
            val owner = live.bootstrap.staging
            progress = observeLiveInvalidation(progress, owner.capability.invalidate(owner))
        } catch (failure: Throwable) {
            progress = progress.copy(failure = CleanupFailures.merge(progress.failure, failure))
            restoreInterrupt(failure)
            throw failure
        } finally {
            synchronized(lock) { setReleaseMode(DomainReleaseMode.Live(progress.copy(pass = ScopingPreparation.ReleasePass.Retained))) }
        }
    }

    fun revokeLiveEndpoint(
        endpoint: LiveObservationEndpoint,
        lock: Any,
        scoping: FrozenStackScoping,
        liveWorkers: LiveWorkers,
        getPhase: () -> GenerationPhase,
        setPhase: (GenerationPhase) -> Unit,
        onLost: (Throwable) -> Unit,
    ) {
        if (scoping !is FrozenStackScoping.Live) return
        val lost = synchronized(lock) {
            val slot = endpoint.slot
            if (!liveWorkers.owns(slot) || !slot.endpointIsInstalled(endpoint)) {
                false
            } else {
                slot.endpoint = LiveEndpointState.Lost(endpoint)
                slot.revokePublication()
                val transitioned = getPhase() == GenerationPhase.Ready
                if (transitioned) setPhase(GenerationPhase.Draining)
                transitioned
            }
        }
        if (lost) onLost(IllegalStateException("Live observation endpoint was lost"))
    }

    fun buildDrainSnapshot(
        lock: Any,
        executor: ThreadPoolExecutor,
        threads: List<Thread>,
        liveWorkerAdmission: LiveWorkerAdmission,
        retirement: PreparedRetirement?,
        cleanupFailure: AtomicReference<Throwable?>,
        pendingSize: Int,
        liveWorkersCount: Int,
        getLiveRelease: () -> LiveRelease?,
        getHelperState: () -> DomainHelperState,
    ): DomainDrainSnapshot {
        val workersStopped = physicalWorkersStopped(executor, threads)
        val outcome = retirement?.outcome()
        val retired =
            workersStopped &&
                liveWorkerAdmission.receiversExited() &&
                (retirement == null || outcome?.releaseAttempted == true) &&
                synchronized(lock) {
                    liveReleaseComplete(getLiveRelease()) && getHelperState().isReleased
                }
        val retained = cleanupFailure.get()
        val liveFailure = synchronized(lock) { getLiveRelease()?.failure }
        val history = liveFailure?.let { CleanupFailures.merge(retained, it) } ?: retained
        val failure = outcome?.failure?.let { CleanupFailures.merge(history, it) } ?: history
        return DomainDrainSnapshot(retired, liveWorkersCount, pendingSize, failure)
    }
}
