package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ReviewedOperationArtifact
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.DrainReport
import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics
import dev.mazewall.enforcer.api.execution.InProcessDomain
import dev.mazewall.enforcer.api.execution.InvocationContextBridge
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import dev.mazewall.enforcer.api.execution.PreparedOperationResources
import dev.mazewall.enforcer.api.frozenCopy
import dev.mazewall.enforcer.api.hasWorkerFilesystemIntent
import dev.mazewall.enforcer.diagnostics.requirePlatformThread
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.lifecycle.Deadline
import java.time.Duration
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

internal class DrainBoundary(
    private val owner: ManagedRuntime,
    private val shared: ManagedRuntime.RuntimeState,
    private val physicalManager: AtomicReference<Thread?>,
    private val opsPermit: RuntimeOperationsPermit,
    private val awaitConfinedSweepOp: (RuntimeOperationsPermit, Deadline) -> Unit,
    private val managerTerminatedOp: (RuntimeOperationsPermit) -> Boolean,
    private val awaitScopingDrainReleaseOp: (RuntimeOperationsPermit, ScopingPreparation, Deadline) -> Unit,
    private val activePreparation: AtomicReference<Future<*>?> = AtomicReference(),
) {
    init {
        check(owner.matchesOriginalState(shared, null, opsPermit))
    }

    private fun awaitActivePreparation(deadline: Deadline): Boolean {
        val pending = activePreparation.get() ?: return true
        return try {
            pending.get(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
            true
        } catch (_: TimeoutException) {
            false
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        } catch (failed: ExecutionException) {
            firstFatalError(failed.cause)?.let { fatal ->
                shared.helperDrainFailure.updateAndGet { existing -> CleanupFailures.merge(existing, fatal) }
            }
            true
        } catch (_: CancellationException) {
            true
        }
    }

    private fun scopingSnapshot(): DomainDrainSnapshot? =
        synchronized(shared.lock) {
            shared.scoping.preparation?.let { preparation ->
                if (shared.scoping.checkedUnknown) return@let DomainDrainSnapshot(false, 0, 1, shared.scoping.checkedRawFailure)
                snapshotFromScopingState(preparation.state)
            }
        }

    fun drainConfined(deadline: Deadline): DrainReport {
        if (awaitScopingDrain(deadline) && awaitActivePreparation(deadline)) awaitConfinedSweepOp(opsPermit, deadline)
        val resources = synchronized(shared.lock) { shared.domains.values.toList() }
        val managerLive = physicalManager.get()?.isAlive == true
        val snapshots = resources.map { it.drainSnapshot() }
        val failure = mergeDrainSnapshots(shared, snapshots)
        val observations = listOfNotNull(failure?.let { DomainDrainSnapshot(false, 0, 0, it) }, scopingSnapshot()) + snapshots
        val outcome = DrainLifecycle.evaluate(managerTerminatedOp(opsPermit) && !managerLive, managerLive, observations)
        return if (outcome != DrainReport.Complete) outcome else synchronized(shared.lock) { closedDrainReport(shared) }
    }

    private fun awaitScopingDrain(deadline: Deadline): Boolean {
        val preparation = synchronized(shared.lock) { shared.scoping.preparation } ?: return true
        var lastObserved: ScopingPreparation.State? = null
        val before = synchronized(shared.lock) {
            val observed = observeScopingDrainLocked(shared, preparation)
            lastObserved = preparation.state
            observed
        }
        try {
            scopingDrainPending(preparation, before)?.get(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
            synchronized(shared.lock) {
                if (preparation.state !== lastObserved) {
                    val _ = observeScopingDrainLocked(shared, preparation)
                }
                lastObserved = preparation.state
            }
            awaitScopingDrainReleaseOp(opsPermit, preparation, deadline)
        } catch (_: TimeoutException) {
            // Caller budget expires without cancelling construction or release.
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: ExecutionException) {
            // The release records the original failure before completion.
        } catch (_: CancellationException) {
            // Rejected submission is an incomplete observation.
        }
        return synchronized(shared.lock) {
            if (preparation.state !== lastObserved) {
                val _ = observeScopingDrainLocked(shared, preparation)
            }
            !shared.scoping.checkedUnknown && preparation.state !is ScopingPreparation.State.Constructing && preparation.state !is ScopingPreparation.State.Claiming
        }
    }
}

private fun snapshotFromScopingState(state: ScopingPreparation.State): DomainDrainSnapshot =
    when (state) {
        is ScopingPreparation.State.Constructing, is ScopingPreparation.State.Ready -> DomainDrainSnapshot(false, 0, 1, null)
        is ScopingPreparation.State.Claiming -> DomainDrainSnapshot(false, 0, 1, (state.request as? ScopingPreparation.PrepareRequest.Failed)?.cause)
        is ScopingPreparation.State.DomainOwned -> DomainDrainSnapshot(true, 0, 0, state.history)
        is ScopingPreparation.State.TransferredSettled -> DomainDrainSnapshot(true, 0, 0, state.history)
        is ScopingPreparation.State.Retiring -> DomainDrainSnapshot(false, 0, 1, state.progress.failure)
        is ScopingPreparation.State.PreparedSettled -> DomainDrainSnapshot(true, 0, 0, state.failure)
    }

private fun mergeDrainSnapshots(
    shared: ManagedRuntime.RuntimeState,
    snapshots: List<DomainDrainSnapshot>,
): Throwable? =
    synchronized(shared.lock) {
        var merged: Throwable? = null
        (snapshots.mapNotNull { it.cleanupFailure } + listOfNotNull(shared.helperDrainFailure.get())).forEach {
            merged = CleanupFailures.merge(merged, it)
        }
        merged
    }

private fun observeScopingDrainLocked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
): ScopingPreparation.State {
    val before = preparation.state
    val effects = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.DrainRequested)
    checkScopingDrainEffects(before, effects)
    return before
}

internal fun closedDrainReport(shared: ManagedRuntime.RuntimeState): DrainReport {
    if (shared.scoping.checkedUnknown) return DrainReport.Incomplete(0, 0, shared.scoping.checkedRawFailure)
    val history = transferredScopingHistory(shared.scoping.preparation?.state)
    return if (history == null) DrainReport.Complete else DrainReport.Incomplete(0, 0, history)
}

internal fun firstFatalError(root: Throwable?): Error? {
    if (root == null) return null
    val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    val queue = ArrayDeque<Throwable>()
    queue.add(root)
    while (queue.isNotEmpty()) {
        val current = queue.removeFirst()
        if (!seen.add(current)) continue
        if (current is Error) return current
        current.cause?.let(queue::add)
        queue.addAll(current.suppressed)
    }
    return null
}

internal fun extractWorkerArtifactPolicy(
    artifact: ReviewedOperationArtifact,
    expectedAllowExecutableMappings: Boolean,
): CanonicalPolicyArtifact.Worker {
    val worker = artifact.document.policy as? CanonicalPolicyArtifact.Worker
        ?: throw IllegalArgumentException("In-process domains require worker policy artifacts")
    require(worker.allowExecutableMappings == expectedAllowExecutableMappings) { "Reviewed operation executableMappings does not match owner" }
    return worker
}

internal fun <T> prepareDomainSubmissionValidation(
    owner: ManagedRuntime,
    shared: ManagedRuntime.RuntimeState,
    manager: ThreadPoolExecutor,
    domain: InProcessDomain,
    action: Callable<T>,
): Pair<InvocationHandle<T>?, Future<Unit>?> {
    val submitNow: Boolean
    val future: Future<Unit>?
    synchronized(shared.lock) {
        val registered = shared.domains[domain.generation]
        require(domain.owner === owner && (registered == null || registered === domain.resource)) { "Domain belongs to a different runtime" }
        requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open, domain.resource)
        if (RuntimeWorkerContext.current != null) {
            domain.resource.recordRejection()
            throw RejectedExecutionException("Nested dispatch requires an approved execution transition")
        }
        if (!domain.resource.needsResourceValidation) {
            shared.submitPhaser.register()
            submitNow = true
            future = null
        } else {
            submitNow = false
            future = manager.submit(Callable { domain.resource.validateResources() })
        }
    }
    if (!submitNow) return null to future
    return try {
        domain.resource.submit(action) to null
    } finally {
        shared.submitPhaser.arriveAndDeregister()
    }
}

internal fun <T> submitWithRuntimeAdmission(
    shared: ManagedRuntime.RuntimeState,
    domain: OwnedDomain,
    action: Callable<T>,
): InvocationHandle<T> {
    synchronized(shared.lock) {
        requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open, domain)
        shared.submitPhaser.register()
    }
    return try {
        domain.submit(action)
    } finally {
        shared.submitPhaser.arriveAndDeregister()
    }
}

internal fun readDomainDiagnostics(
    owner: ManagedRuntime,
    shared: ManagedRuntime.RuntimeState,
    domain: InProcessDomain,
): ExecutionDiagnostics {
    val isOpen =
        synchronized(shared.lock) {
            val registered = shared.domains[domain.generation]
            // Cleanup-successful retirement drops the map entry. The held domain still reports its snapshot.
            require(domain.owner === owner && (registered === domain.resource || registered == null)) { "Domain belongs to a different runtime" }
            shared.phase == ManagedRuntimePhase.Open
        }
    return domain.resource.diagnostics(isOpen)
}

internal fun resolveCallContainedTransition(
    owner: ManagedRuntime,
    shared: ManagedRuntime.RuntimeState,
    domain: InProcessDomain,
): ExecutionTransition {
    synchronized(shared.lock) {
        val registered = shared.domains[domain.generation]
        require(domain.owner === owner && (registered == null || registered === domain.resource)) { "Domain belongs to a different runtime" }
        if (registered == null) requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open, domain.resource)
    }
    val current = RuntimeWorkerContext.current
    val local = ContainmentStateRegistry.threadState
    return ExecutionTransitionGuard.evaluate(
        current != null,
        current === domain.resource,
        RuntimeWorkerContext.invocation != null,
        local.filterDepth > 0 || local.landlockPolicy != null,
    )
}

internal fun finalizeCompleteDrain(shared: ManagedRuntime.RuntimeState): DrainReport =
    synchronized(shared.lock) {
        closedDrainReport(shared).also {
            if (it == DrainReport.Complete) {
                releaseCleanupSuccessful(shared.domains)
                shared.phase = ManagedRuntimePhase.Closed
            }
        }
    }

internal class HelperSweepController(
    private val shared: ManagedRuntime.RuntimeState,
    private val manager: ThreadPoolExecutor,
) {
    var mode = false
    private var sweep: Future<*>? = null

    fun awaitSweep(
        deadline: Deadline,
        mayAwait: () -> Boolean,
        newTask: (Boolean, Set<OwnedDomain>) -> FutureTask<Unit>,
    ): Future<*>? {
        if (!mayAwait()) return null
        val liveRetryEligible = collectLiveRetryEligible(shared)
        var launch: FutureTask<Unit>? = null
        var prior: Future<*>? = null
        var current: Future<*>? = null
        var active = false
        synchronized(shared.lock) {
            active = mayAwait()
            if (active) {
                if (canLaunchHelperSweep(manager, deadline, sweep)) {
                    val previous = sweep
                    val task = newTask(previous != null, liveRetryEligible)
                    prior = previous
                    sweep = task
                    launch = task
                }
                current = sweep
            }
        }
        if (active) launch?.let { task -> submitHelperSweepTask(manager, shared.lock, task) { if (sweep === task) sweep = prior } }
        return if (active) current else null
    }
}

internal fun executeDrain(
    shared: ManagedRuntime.RuntimeState,
    deadline: Deadline,
    helperMode: () -> Boolean,
    drainConfined: (Deadline) -> DrainReport,
    drainLegacy: (Deadline) -> DrainReport,
): DrainReport {
    check(RuntimeWorkerContext.current == null) { "An owned worker cannot drain itself" }
    var alreadyClosed = false
    var firstDrain = false
    var useHelper = false
    synchronized(shared.lock) {
        if (shared.phase == ManagedRuntimePhase.Closed) {
            alreadyClosed = true
        } else {
            firstDrain = shared.phase != ManagedRuntimePhase.Draining
            shared.phase = ManagedRuntimePhase.Draining
            useHelper = helperMode()
        }
    }
    if (alreadyClosed) return closedDrainReport(shared)
    if (firstDrain) shared.submitPhaser.arriveAndAwaitAdvance() else shared.submitPhaser.awaitAdvance(0)
    val outcome = if (useHelper) drainConfined(deadline) else drainLegacy(deadline)
    return if (outcome != DrainReport.Complete) outcome else finalizeCompleteDrain(shared)
}

internal fun validateOpenBaseline(
    allowExecutableMappings: Boolean,
    baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
    preparationTimeout: Duration,
    closeTimeout: Duration,
) {
    requirePlatformThread()
    requirePositiveTimeout(preparationTimeout)
    requirePositiveTimeout(closeTimeout)
    requireUnrestrictedBootstrapState()
    dev.mazewall.seccomp.WxRuntimeGuard
        .requireSupported(allowExecutableMappings, "ManagedRuntime.open")
    require(!baseline.definition.hasWorkerFilesystemIntent()) { "The host baseline must have process-safe scope" }
    require(baseline.allowMmapExec == allowExecutableMappings) { "Process mapping floor does not match the declared runtime" }
}

internal fun publishScopingPreparationFlow(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    ready: ScopingPreparation.State.Ready,
): Boolean =
    synchronized(shared.lock) {
        if (shared.phase != ManagedRuntimePhase.Open) return@synchronized false
        transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.Publish(ready))
        shared.preparations--
        true
    }

internal fun abandonScopingPreparationFlow(
    shared: ManagedRuntime.RuntimeState,
    checkedOperations: CheckedOperations?,
    preparation: ScopingPreparation,
    cause: Throwable?,
) {
    checkedOperations?.let {
        it.abandon(preparation, cause) { }
        return
    }
    val effects = synchronized(shared.lock) {
        transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ConstructionFailed(cause)).also { shared.preparations-- }
    }
    check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.Notify)
    preparation.constructionFinished.complete(Unit)
}

internal fun <T> captureInvocationFlow(
    owner: ManagedRuntime,
    domain: InProcessDomain,
    contexts: InvocationContextBridge,
    action: Callable<T>,
): Callable<T> {
    require(domain.owner === owner) { "Domain belongs to a different runtime" }
    val snapshot = contexts.capture()
    return Callable {
        check(RuntimeWorkerContext.current === domain.resource) { "Captured context requires its exact owned domain" }
        checkNotNull(RuntimeWorkerContext.invocation) { "Context requires an active owned invocation" }.withContext(snapshot, action)
    }
}

internal fun prepareArtifactDomain(
    owner: ManagedRuntime,
    allowExecutableMappings: Boolean,
    artifact: ReviewedOperationArtifact,
    limits: DomainLimits,
    resources: PreparedOperationResources,
    prepareDefinitionFn: (PolicyDefinition<*>, DomainLimits, ReviewedOperationArtifact, PreparedOperationResources) -> InProcessDomain,
): InProcessDomain {
    val worker = extractWorkerArtifactPolicy(artifact, allowExecutableMappings)
    val prepared = prepareDefinitionFn(worker.policy.definition.frozenCopy(), limits, artifact, resources)
    return InProcessDomain(owner, prepared.resource, artifact.binding)
}
