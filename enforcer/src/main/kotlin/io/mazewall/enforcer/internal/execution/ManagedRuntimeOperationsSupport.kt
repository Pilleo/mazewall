@file:Suppress("MatchingDeclarationName") // SUPPRESSION-RATIONALE: [style] Cohesive runtime operations support helpers.

package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.ExecutionTransitionException
import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.enforcer.api.hasWorkerFilesystemIntent
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.state.ContainmentStateRegistry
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

internal class RuntimeOperationsState {
    var baselineReserved: Boolean = false
        private set
    var baselineDispatched: Boolean = false
        private set
    var scopingRelease: Future<*>? = null

    fun reserveBaseline() {
        check(!baselineReserved) { "Initial baseline already reserved" }
        baselineReserved = true
    }

    fun tryReserveDispatch(): Boolean {
        if (!baselineReserved || baselineDispatched) return false
        baselineDispatched = true
        return true
    }
}

internal fun reserveBaselineDispatchOp(
    shared: ManagedRuntime.RuntimeState,
    opsState: RuntimeOperationsState,
    managerThread: AtomicReference<Thread?>,
): Boolean =
    synchronized(shared.lock) {
        Thread.currentThread() === managerThread.get() &&
            shared.phase == ManagedRuntimePhase.Bootstrapping &&
            opsState.tryReserveDispatch()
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
    io.mazewall.seccomp.WxRuntimeGuard
        .requireSupported(baseline.allowMmapExec, "ManagedRuntime.open")
    require(!baseline.definition.hasWorkerFilesystemIntent()) { "The host baseline must have process-safe scope" }
    require(baseline.allowMmapExec == runtime.allowsExecutableMappings) { "Process mapping floor does not match the declared runtime" }
    synchronized(shared.lock) {
        check(shared.phase == ManagedRuntimePhase.Bootstrapping) { "Initial baseline already reserved" }
        opsState.reserveBaseline()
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
    manager: ThreadPoolExecutor,
    managerThread: AtomicReference<Thread?>,
    deadline: Deadline,
    startSweep: () -> Future<*>?,
) {
    synchronized(shared.lock) {
        check(shared.phase == ManagedRuntimePhase.Draining || shared.phase == ManagedRuntimePhase.Closed)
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

internal fun drainRuntime(
    shared: ManagedRuntime.RuntimeState,
    manager: ThreadPoolExecutor,
    managerThread: AtomicReference<Thread?>,
    deadline: Deadline,
): DrainReport {
    val resources = synchronized(shared.lock) { shared.domains.values.toList() }
    resources.forEach { it.beginDrain() }
    manager.shutdownNow()
    try {
        resources.forEach { it.awaitRetirement(deadline) }
        manager.awaitTermination(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
        managerThread.get()?.let { deadline.join(it) }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
    val managerLive = managerThread.get()?.isAlive == true
    val fatalSnapshot = shared.helperDrainFailure.get()?.let { DomainDrainSnapshot(false, 0, 0, it) }
    val snapshots = listOfNotNull(fatalSnapshot) + resources.map { it.drainSnapshot() }
    return DrainLifecycle.evaluate(manager.isTerminated && !managerLive, managerLive, snapshots)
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

internal fun requireAdmissionOp(shared: ManagedRuntime.RuntimeState) = synchronized(shared.lock) { requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open) }

internal fun mayAwaitHelperSweepOp(shared: ManagedRuntime.RuntimeState): Boolean =
    synchronized(shared.lock) {
        check(shared.phase == ManagedRuntimePhase.Draining || shared.phase == ManagedRuntimePhase.Closed)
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
    preparation: ScopingPreparation,
): Boolean =
    synchronized(shared.lock) {
        check(shared.scoping.preparation === preparation && (shared.phase == ManagedRuntimePhase.Draining || shared.phase == ManagedRuntimePhase.Closed))
        shared.phase != ManagedRuntimePhase.Closed
    }

internal val noWaitFailureObserver: () -> Unit = {}

internal fun rejectTransition(): Nothing {
    val failure = ExecutionTransitionException("Requested domain transition is not approved for this active scope")
    RuntimeWorkerContext.invocation?.recordObservedFailure(failure)
    throw failure
}

internal fun <T> awaitInvocation(handle: InvocationHandle<T>): T =
    try {
        handle.result().toCompletableFuture().get()
    } catch (failed: ExecutionException) {
        throw failed.cause ?: failed
    } catch (interrupted: InterruptedException) {
        val _ = handle.requestCancellation()
        Thread.currentThread().interrupt()
        throw interrupted
    }

internal fun <T> awaitPreparation(
    future: Future<T>,
    timeout: Duration,
): T =
    try {
        future.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
    } catch (failure: ExecutionException) {
        throw failure.cause ?: failure
    } catch (timeout: TimeoutException) {
        future.cancel(true)
        throw timeout
    } catch (interrupted: InterruptedException) {
        future.cancel(true)
        Thread.currentThread().interrupt()
        throw interrupted
    }

internal fun requirePositiveTimeout(value: Duration) {
    require(!value.isNegative && !value.isZero && value.toNanos() > 0L) { "Timeout must be positive and finite" }
}

internal fun requireUnrestrictedBootstrapState() {
    check(RuntimeWorkerContext.current == null) { "Cannot bootstrap from an owned worker" }
    val local = ContainmentStateRegistry.threadState
    check(local.filterDepth == 0 && local.landlockPolicy == null && local.installationFailure == null) { "Cannot bootstrap from a narrower or failed thread scope" }
}
