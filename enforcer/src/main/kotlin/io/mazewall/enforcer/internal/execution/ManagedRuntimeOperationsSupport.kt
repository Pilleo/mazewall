package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.enforcer.api.hasWorkerFilesystemIntent
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.lifecycle.Deadline
import java.time.Duration
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

internal sealed interface BootstrapReservation {
    val ownerOrNull: CanonicalAcquisition? get() = null
    val taskOrNull: FutureTask<Unit>? get() = null
    val isBaselineReserved: Boolean get() = false
    val isDispatchReserved: Boolean get() = false

    data object Idle : BootstrapReservation

    data object LegacyBaselineReserved : BootstrapReservation {
        override val isBaselineReserved: Boolean = true
    }

    data object LegacyDispatched : BootstrapReservation {
        override val isBaselineReserved: Boolean = true
        override val isDispatchReserved: Boolean = true
    }

    data class CanonicalClaimed(
        override val ownerOrNull: CanonicalAcquisition,
    ) : BootstrapReservation

    data class CanonicalSubmitted(
        override val ownerOrNull: CanonicalAcquisition,
        override val taskOrNull: FutureTask<Unit>,
    ) : BootstrapReservation {
        override val isBaselineReserved: Boolean = true
    }

    data class CanonicalDispatched(
        override val ownerOrNull: CanonicalAcquisition,
        override val taskOrNull: FutureTask<Unit>,
    ) : BootstrapReservation {
        override val isBaselineReserved: Boolean = true
        override val isDispatchReserved: Boolean = true
    }
}

internal class RuntimeOperationsState {
    var bootstrap: BootstrapReservation = BootstrapReservation.Idle
        private set
    var scopingRelease: Future<*>? = null

    val canonicalOwner: CanonicalAcquisition? get() = bootstrap.ownerOrNull
    val canonicalTask: FutureTask<Unit>? get() = bootstrap.taskOrNull
    val initialBaselineReserved: Boolean get() = bootstrap.isBaselineReserved
    val baselineDispatchReserved: Boolean get() = bootstrap.isDispatchReserved

    fun claimCanonical(owner: CanonicalAcquisition) {
        check(bootstrap === BootstrapReservation.Idle) { "Initial baseline already reserved" }
        bootstrap = BootstrapReservation.CanonicalClaimed(owner)
    }

    fun submitCanonical(
        owner: CanonicalAcquisition,
        task: FutureTask<Unit>,
    ) {
        val current = bootstrap
        check(current is BootstrapReservation.CanonicalClaimed && current.ownerOrNull === owner)
        bootstrap = BootstrapReservation.CanonicalSubmitted(owner, task)
    }

    fun reserveLegacyBaseline() {
        check(!bootstrap.isBaselineReserved) { "Initial baseline already reserved" }
        bootstrap = BootstrapReservation.LegacyBaselineReserved
    }

    fun tryReserveDispatch(owner: CanonicalAcquisition?): Boolean {
        val current = bootstrap
        return when (current) {
            is BootstrapReservation.CanonicalSubmitted ->
                if (current.ownerOrNull === owner) {
                    bootstrap = BootstrapReservation.CanonicalDispatched(current.ownerOrNull, current.taskOrNull)
                    true
                } else {
                    false
                }
            BootstrapReservation.LegacyBaselineReserved ->
                if (owner == null) {
                    bootstrap = BootstrapReservation.LegacyDispatched
                    true
                } else {
                    false
                }
            BootstrapReservation.Idle,
            BootstrapReservation.LegacyDispatched,
            is BootstrapReservation.CanonicalClaimed,
            is BootstrapReservation.CanonicalDispatched,
            -> false
        }
    }
}

internal class CanonicalRuntimeOps(
    private val runtimeOwner: ManagedRuntime,
    private val shared: ManagedRuntime.RuntimeState,
    private val permit: RuntimeOperationsPermit,
    private val opsInstance: ManagedRuntime.RuntimeOperations,
    private val opsState: RuntimeOperationsState,
    private val manager: ThreadPoolExecutor,
    private val managerThread: AtomicReference<Thread?>,
    private val authenticate: (RuntimeOperationsPermit) -> Unit,
    private val submitOp: (RuntimeOperationsPermit, CanonicalAcquisition) -> Unit,
) {
    fun claimCanonicalOwner(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
    ) {
        authenticate(candidatePermit)
        check(owner.matchesRuntime(runtimeOwner))
        synchronized(shared.lock) {
            check(shared.phase == ManagedRuntimePhase.Bootstrapping)
            opsState.claimCanonical(owner)
        }
    }

    fun isCanonicalManager(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
    ): Boolean =
        candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, opsInstance, candidatePermit) &&
            opsState.canonicalOwner === owner && Thread.currentThread() === managerThread.get()

    fun reserveCanonicalDispatch(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
    ): Boolean =
        candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, opsInstance, candidatePermit) &&
            reserveBaselineDispatchOp(shared, opsState, managerThread, owner)

    fun canonicalSubmit(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
    ) = submitOp(candidatePermit, owner)

    fun matchesDiscardedCanonical(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
        task: Runnable,
    ): Boolean =
        synchronized(shared.lock) {
            authenticate(candidatePermit)
            opsState.canonicalOwner === owner && opsState.canonicalTask === task && shared.phase == ManagedRuntimePhase.Draining
        }

    fun canonicalCancel(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
    ) {
        authenticate(candidatePermit)
        synchronized(shared.lock) {
            check(opsState.canonicalOwner === owner)
            opsState.canonicalTask
        }?.cancel(true)
    }

    fun canonicalManagerTerminated(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
    ): Boolean {
        authenticate(candidatePermit)
        check(opsState.canonicalOwner === owner)
        return manager.isTerminated && managerThread.get()?.isAlive != true
    }

    fun canonicalTransferredHelperRetired(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
        context: SupervisorContext,
    ): Boolean = checkTransferredHelperRetired(shared, canonicalManagerTerminated(candidatePermit, owner), context)

    fun canonicalActivate(
        candidatePermit: RuntimeOperationsPermit,
        owner: CanonicalAcquisition,
    ): Boolean {
        authenticate(candidatePermit)
        return synchronized(shared.lock) {
            check(opsState.canonicalOwner === owner)
            if (shared.phase == ManagedRuntimePhase.Bootstrapping) true.also { shared.phase = ManagedRuntimePhase.Open } else false
        }
    }
}

internal fun reserveBaselineDispatchOp(
    shared: ManagedRuntime.RuntimeState,
    opsState: RuntimeOperationsState,
    managerThread: AtomicReference<Thread?>,
    owner: CanonicalAcquisition?,
): Boolean =
    synchronized(shared.lock) {
        Thread.currentThread() === managerThread.get() &&
            shared.phase == ManagedRuntimePhase.Bootstrapping &&
            opsState.tryReserveDispatch(owner)
    }

internal fun checkTransferredHelperRetired(
    shared: ManagedRuntime.RuntimeState,
    managerTerminated: Boolean,
    context: SupervisorContext,
): Boolean {
    if (!managerTerminated) return false
    return synchronized(shared.lock) {
        val settled = shared.scoping.preparation?.state as? ScopingPreparation.State.TransferredSettled
        val domain = settled?.domain
        val live = domain?.scoping as? FrozenStackScoping.Live
        val drainingOrClosed = shared.phase == ManagedRuntimePhase.Draining || shared.phase == ManagedRuntimePhase.Closed
        drainingOrClosed &&
            shared.preparations == 0 &&
            !shared.scoping.checkedUnknown &&
            domain != null &&
            shared.domains[domain.registrationKey] === domain &&
            live != null &&
            live.bootstrap.helperContext === context &&
            shared.domains.values.all { it.retired() }
    }
}

internal fun installInitialBaselineFlow(
    shared: ManagedRuntime.RuntimeState,
    opsState: RuntimeOperationsState,
    runtime: RuntimeProfile,
    preparationTimeout: Duration,
    closeTimeout: Duration,
    baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
    submitInstall: () -> Future<*>,
) {
    requirePlatformThread()
    requirePositiveTimeout(preparationTimeout)
    requirePositiveTimeout(closeTimeout)
    requireUnrestrictedBootstrapState()
    require(!baseline.definition.hasWorkerFilesystemIntent()) { "The host baseline must have process-safe scope" }
    require(baseline.allowMmapExec == runtime.allowsExecutableMappings) { "Process mapping floor does not match the declared runtime" }
    synchronized(shared.lock) {
        check(shared.phase == ManagedRuntimePhase.Bootstrapping) { "Initial baseline already reserved" }
        opsState.reserveLegacyBaseline()
    }
    val _ = awaitPreparation(submitInstall(), preparationTimeout)
    synchronized(shared.lock) {
        check(shared.phase == ManagedRuntimePhase.Bootstrapping) { "Runtime was retired during bootstrap" }
        shared.phase = ManagedRuntimePhase.Open
    }
}

internal fun installBaselineOnManager(
    environment: InstallationEnvironment,
    baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
) {
    val _ = environment.platform.capabilities
    ContainedExecutors.installOnProcess(baseline.definition.frozenCopy(), environment).use { it.requireInstalled() }
}

internal fun awaitConfinedSweepFlow(
    shared: ManagedRuntime.RuntimeState,
    legacyControl: RuntimeLegacyControl,
    expectedControl: RuntimeLegacyControl,
    manager: ThreadPoolExecutor,
    managerThread: AtomicReference<Thread?>,
    deadline: Deadline,
    startSweep: () -> Future<*>?,
) {
    synchronized(shared.lock) {
        check(expectedControl === legacyControl && (shared.phase == ManagedRuntimePhase.Draining || shared.phase == ManagedRuntimePhase.Closed))
        if (shared.phase == ManagedRuntimePhase.Closed) return
    }
    val sweep = startSweep()
    try {
        sweep?.get(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
        if (manager.isShutdown) {
            manager.awaitTermination(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
            managerThread.get()?.let(deadline::join)
        }
    } catch (_: TimeoutException) {
        // Caller budget expires without cancelling the retained sweep.
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    } catch (_: ExecutionException) {
        // The manager recorded the failure before completing the future.
    } catch (_: CancellationException) {
        // The bounded manager rejected this sweep.
    }
}

internal fun requestScopingReleaseFlow(
    shared: ManagedRuntime.RuntimeState,
    opsState: RuntimeOperationsState,
    manager: ThreadPoolExecutor,
    preparation: ScopingPreparation,
    releaseTask: () -> Unit,
): Future<*>? {
    val candidate = FutureTask(releaseTask)
    val reserved = synchronized(shared.lock) {
        check(shared.scoping.preparation === preparation)
        val state = preparation.state as? ScopingPreparation.State.Retiring
        val settledOrStopped = state == null ||
            (
                !state.progress.inFlight &&
                    (
                        state.progress.step in setOf(
                            ScopingPreparation.ReleaseStage.RESOURCES_UNKNOWN,
                            ScopingPreparation.ReleaseStage.NATIVE_UNKNOWN,
                            ScopingPreparation.ReleaseStage.NATIVE_REFUSED,
                        ) ||
                            manager.isShutdown ||
                            manager.isTerminated
                    )
            )
        if (shared.phase == ManagedRuntimePhase.Closed || settledOrStopped) return null
        if (state.progress.inFlight) return opsState.scopingRelease
        val effects = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ReleaseRequested)
        check(ScopingPreparation.Effect.SubmitRelease in effects)
        opsState.scopingRelease = candidate
        candidate
    }
    submitScopingReleaseTask(shared, manager, preparation, reserved)
    return reserved
}

private fun submitScopingReleaseTask(
    shared: ManagedRuntime.RuntimeState,
    manager: ThreadPoolExecutor,
    preparation: ScopingPreparation,
    reserved: FutureTask<*>,
) {
    try {
        manager.execute(reserved)
    } catch (_: RejectedExecutionException) {
        val effects = synchronized(shared.lock) {
            val state = preparation.state as ScopingPreparation.State.Retiring
            transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ReleaseCompleted(state))
        }
        check(ScopingPreparation.Effect.Notify in effects)
        // FutureTask cancellation wakes every waiter; no release work was accepted.
        reserved.cancel(false)
    }
}

internal fun executeLegacyGenerationOperation(
    shared: ManagedRuntime.RuntimeState,
    legacyControl: RuntimeLegacyControl,
    candidate: LegacyAcquisition,
    candidateKey: LegacyOwnershipKey,
    action: LegacyGenerationAction,
): Long {
    check(legacyControl.isOnManager(candidate, candidateKey))
    requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
    return when (action) {
        LegacyGenerationAction.Reserve -> Math.addExact(shared.nextGeneration, 1L).also { shared.nextGeneration = it }
        is LegacyGenerationAction.Commit -> {
            check(candidate.isPendingDomain(action.domain, action.ref))
            check(candidate.canCommit()) { "Preparation waiter abandoned before domain commit" }
            check(shared.domains.values.all { !it.failedRetirementPending() && it.cleanupFailure.get() == null }) { "Prior failed generation still has live execution or cleanup" }
            check(action.domain.generation <= shared.nextGeneration)
            releaseCleanupSuccessful(shared.domains)
            shared.domains[action.domain.generation] = action.domain
            action.ref.set(action.domain)
            legacyControl.transfer(candidate, candidateKey)
            candidate.commitDirectDomain(action.domain)
            action.domain.generation
        }
    }
}

internal fun closeScopingPreparationFlow(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    closeTimeout: Duration,
    requestRelease: () -> Future<*>?,
) {
    val deadline = Deadline.afterDuration(closeTimeout)
    val claimInFlight = synchronized(shared.lock) {
        check(shared.scoping.preparation === preparation)
        when (val state = preparation.state) {
            is ScopingPreparation.State.Constructing -> error("Prepared stack scoping cleanup is incomplete")
            is ScopingPreparation.State.Ready -> {
                transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.CloseRequested)
                false
            }
            is ScopingPreparation.State.Claiming -> {
                val effects = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.CloseRequested)
                check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.ObserveClaim)
                true
            }
            is ScopingPreparation.State.Retiring -> false
            is ScopingPreparation.State.DomainOwned -> {
                val effects = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.CloseRequested)
                check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.ObserveDomain)
                return
            }
            is ScopingPreparation.State.TransferredSettled -> return
            is ScopingPreparation.State.PreparedSettled -> {
                state.failure?.let { throw it }
                return
            }
        }
    }
    val first = if (claimInFlight) preparation.claimFinished else requestRelease()
    var waitFailure = awaitScopingClose(first, deadline)
    if (claimInFlight && waitFailure == null && synchronized(shared.lock) { preparation.state is ScopingPreparation.State.Retiring }) {
        waitFailure = awaitScopingClose(requestRelease(), deadline)
    }
    completeScopingClose(synchronized(shared.lock) { preparation.state }, waitFailure)
}

internal fun drainLegacyRuntime(
    shared: ManagedRuntime.RuntimeState,
    manager: ThreadPoolExecutor,
    managerThread: AtomicReference<Thread?>,
    legacyControl: RuntimeLegacyControl,
    deadline: Deadline,
    onDiscardedTasks: (List<Runnable>) -> Unit,
): DrainReport {
    val resources = synchronized(shared.lock) { shared.domains.values.toList() }
    resources.forEach { it.beginDrain() }
    if (!legacyControl.awaitCurrent(deadline)) {
        val snapshots = resources.map { it.drainSnapshot() }
        val acquisition = legacyControl.acquisitionSnapshot()
        return DrainLifecycle.evaluate(false, managerThread.get()?.isAlive == true, listOfNotNull(acquisition) + snapshots)
    }
    onDiscardedTasks(manager.shutdownNow())
    try {
        resources.forEach { it.awaitRetirement(deadline) }
        manager.awaitTermination(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
        managerThread.get()?.let { deadline.join(it) }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
    val managerLive = managerThread.get()?.isAlive == true
    val outcome = DrainLifecycle.evaluate(manager.isTerminated && !managerLive, managerLive, resources.map { it.drainSnapshot() })
    val acquisitionFailure = legacyControl.failureObservation()
    if (acquisitionFailure != null) {
        val incomplete = outcome as? DrainReport.Incomplete
        return DrainReport.Incomplete(
            incomplete?.unfinishedInvocations ?: 0,
            incomplete?.liveWorkers ?: 0,
            CleanupFailures.merge(incomplete?.cleanupFailure, acquisitionFailure),
        )
    }
    return outcome
}

internal fun collectLiveRetryEligible(shared: ManagedRuntime.RuntimeState): Set<OwnedDomain> =
    synchronized(shared.lock) { shared.domains.values.toList() }
        .filter { it.isLiveScoping && it.initialConfinedRetirementEnded() }
        .toSet()

internal fun canLaunchHelperSweep(
    manager: ThreadPoolExecutor,
    deadline: Deadline,
    previous: Future<*>?,
): Boolean = !manager.isShutdown && !manager.isTerminated && deadline.remainingNanos() > 0 && (previous == null || previous.isDone)

internal fun submitHelperSweepTask(
    manager: ThreadPoolExecutor,
    lock: Any,
    task: FutureTask<Unit>,
    clearSweepIfMatching: () -> Unit,
) {
    try {
        manager.execute(task)
    } catch (_: RejectedExecutionException) {
        synchronized(lock) { clearSweepIfMatching() }
        task.cancel(false)
    }
}

internal fun executeConfinedSweep(
    shared: ManagedRuntime.RuntimeState,
    manager: ExecutorService,
    deadline: Deadline,
    retry: Boolean,
    liveRetryEligible: Set<OwnedDomain>,
    retryConfined: (OwnedDomain) -> Unit,
) {
    val resources = synchronized(shared.lock) { shared.domains.values.toList() }
    for (resource in resources) {
        if (resource.retired()) continue
        val canRetry = canRetryConfined(resource, retry, liveRetryEligible)
        resource.beginDrain()
        resource.awaitRetirement(deadline)
        if (canRetry && !resource.retired() && deadline.remainingNanos() > 0) retryConfined(resource)
    }
    val settled = resources.filter { it.retired() }.map { ScopingPreparation.Event.DomainSettled(it, it.drainSnapshot().cleanupFailure) }
    synchronized(shared.lock) {
        val preparation = shared.scoping.preparation
        val current = preparation?.state as? ScopingPreparation.State.DomainOwned
        val event = settled.firstOrNull { it.domain === current?.domain }
        if (preparation != null && event != null) transitionScoping(shared.scoping.preparation, preparation, event)
        if (shared.preparations == 0 && !shared.scoping.checkedUnknown && mayStopConfinedManager(shared.domains.values, shared.scoping.preparation, manager)) {
            manager.shutdown()
        }
    }
}

internal fun checkScopingDrainEffects(
    state: ScopingPreparation.State,
    effects: List<ScopingPreparation.Effect>,
) {
    when (state) {
        is ScopingPreparation.State.Claiming -> check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.ObserveClaim)
        is ScopingPreparation.State.DomainOwned -> check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.ObserveDomain)
        is ScopingPreparation.State.Constructing,
        is ScopingPreparation.State.Ready,
        is ScopingPreparation.State.Retiring,
        is ScopingPreparation.State.PreparedSettled,
        is ScopingPreparation.State.TransferredSettled,
        -> check(effects.isEmpty())
    }
}

internal fun scopingDrainPending(
    preparation: ScopingPreparation,
    state: ScopingPreparation.State,
): Future<*>? =
    when (state) {
        is ScopingPreparation.State.Constructing -> preparation.constructionFinished
        is ScopingPreparation.State.Claiming -> preparation.claimFinished
        is ScopingPreparation.State.Ready,
        is ScopingPreparation.State.Retiring,
        is ScopingPreparation.State.PreparedSettled,
        is ScopingPreparation.State.DomainOwned,
        is ScopingPreparation.State.TransferredSettled,
        -> null
    }

internal fun retainHelperDrainFailure(
    lock: Any,
    retained: AtomicReference<Throwable?>,
    failure: Throwable,
) {
    synchronized(lock) { retained.set(CleanupFailures.merge(retained.get(), failure)) }
}

internal fun canRetryConfined(
    resource: OwnedDomain,
    retry: Boolean,
    liveRetryEligible: Set<OwnedDomain>,
): Boolean = if (resource.isLiveScoping) resource in liveRetryEligible && resource.initialConfinedRetirementEnded() else retry && resource.initialConfinedRetirementEnded()

internal fun mayStopConfinedManager(
    domains: Collection<OwnedDomain>,
    scoping: ScopingPreparation?,
    manager: ExecutorService,
): Boolean =
    domains.all { it.retired() } &&
        (scoping == null || scoping.state is ScopingPreparation.State.PreparedSettled || scoping.state is ScopingPreparation.State.TransferredSettled) &&
        !manager.isShutdown

internal fun enqueueCanonicalTaskOp(
    shared: ManagedRuntime.RuntimeState,
    opsState: RuntimeOperationsState,
    owner: CanonicalAcquisition,
    task: FutureTask<Unit>,
    manager: ThreadPoolExecutor,
    onReturn: Runnable,
) {
    synchronized(shared.lock) {
        check(shared.phase == ManagedRuntimePhase.Bootstrapping)
        opsState.submitCanonical(owner, task)
    }
    manager.execute(task)
    manager.execute(onReturn)
}

internal fun requireAdmissionOp(shared: ManagedRuntime.RuntimeState) = synchronized(shared.lock) { requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open) }

internal fun mayAwaitHelperSweepOp(
    shared: ManagedRuntime.RuntimeState,
    ownerControl: RuntimeLegacyControl,
    control: RuntimeLegacyControl,
): Boolean =
    synchronized(shared.lock) {
        check(control === ownerControl && (shared.phase == ManagedRuntimePhase.Draining || shared.phase == ManagedRuntimePhase.Closed))
        shared.phase == ManagedRuntimePhase.Draining
    }

internal fun mayReleaseScopingOp(
    shared: ManagedRuntime.RuntimeState,
    managerThread: AtomicReference<Thread?>,
    preparation: ScopingPreparation,
): Boolean =
    synchronized(shared.lock) {
        Thread.currentThread() === managerThread.get() && shared.scoping.preparation === preparation &&
            (shared.phase == ManagedRuntimePhase.Open || shared.phase == ManagedRuntimePhase.Draining)
    }

internal fun shouldAwaitScopingDrainRelease(
    shared: ManagedRuntime.RuntimeState,
    ownerControl: RuntimeLegacyControl,
    control: RuntimeLegacyControl,
    preparation: ScopingPreparation,
): Boolean =
    synchronized(shared.lock) {
        check(control === ownerControl && shared.scoping.preparation === preparation && (shared.phase == ManagedRuntimePhase.Draining || shared.phase == ManagedRuntimePhase.Closed))
        shared.phase != ManagedRuntimePhase.Closed
    }

internal fun drainLegacyWithCanonicalOp(
    shared: ManagedRuntime.RuntimeState,
    opsState: RuntimeOperationsState,
    manager: ThreadPoolExecutor,
    managerThread: AtomicReference<Thread?>,
    legacyControl: RuntimeLegacyControl,
    runtimeOwner: ManagedRuntime,
    deadline: Deadline,
    matchesDiscarded: (CanonicalAcquisition, Runnable) -> Boolean,
): DrainReport =
    drainLegacyRuntime(shared, manager, managerThread, legacyControl, deadline) { discarded ->
        val canonical = opsState.canonicalOwner ?: return@drainLegacyRuntime
        discarded.forEach { task -> if (matchesDiscarded(canonical, task)) canonical.discarded(runtimeOwner, task) }
    }
