package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.InProcessDomain
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.api.execution.PreparedStackScoping
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.InstallationOwner
import io.mazewall.platform.engine.LiveCompletion
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.lifecycle.Deadline
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

internal sealed interface ManagedRuntimePhase {
    data object Bootstrapping : ManagedRuntimePhase {
        override fun toString(): String = "BOOTSTRAPPING"
    }

    data object Open : ManagedRuntimePhase {
        override fun toString(): String = "OPEN"
    }

    data object Draining : ManagedRuntimePhase {
        override fun toString(): String = "DRAINING"
    }

    data object Closed : ManagedRuntimePhase {
        override fun toString(): String = "CLOSED"
    }
}

internal class ScopingTestEffects(
    val afterTypedStore: () -> Unit,
    val waitFailureObserver: () -> Unit,
    val afterDomainCommit: () -> Unit,
    val beforeWait: () -> Unit,
    val beforePolicySnapshot: () -> Unit = noWaitFailureObserver,
)

internal val defaultScopingEffects = ScopingTestEffects(noWaitFailureObserver, noWaitFailureObserver, noWaitFailureObserver, noWaitFailureObserver)

internal sealed interface LegacyGenerationAction {
    data object Reserve : LegacyGenerationAction

    class Commit(
        val domain: OwnedDomain,
        val ref: AtomicReference<OwnedDomain?>,
    ) : LegacyGenerationAction
}

internal class BoundLiveWorkerAdmission(
    private val state: ManagedRuntime.RuntimeState,
) : ManagedRuntime.LiveWorkerAdmission {
    override fun reserve(
        preparation: ScopingPreparation,
        bootstrap: OwnedStackScopingBootstrap,
        domain: OwnedDomain,
        slot: LiveWorkerSlot,
    ) {
        synchronized(state.lock) {
            requireLiveWorkerAdmission(preparation, bootstrap, domain)
            // Live startup cannot reach READY before the unconditional B6 refusal. Audit lock ordering if that guard moves.
            domain.liveWorkerAdmission.reserve(slot)
        }
    }

    private fun requireLiveWorkerAdmission(
        preparation: ScopingPreparation,
        bootstrap: OwnedStackScopingBootstrap,
        domain: OwnedDomain,
    ) {
        check(state.phase == ManagedRuntimePhase.Open && state.scoping.preparation === preparation) { "Live worker registration was not admitted" }
        val current = preparation.state
        check(current is ScopingPreparation.State.DomainOwned && current.domain === domain) { "Live worker registration was not admitted" }
        check(state.domains[domain.registrationKey] === domain) { "Live worker registration was not admitted" }
        val live = domain.scoping
        check(live is FrozenStackScoping.Live && live.bootstrap === bootstrap) {
            "Live worker registration was not admitted"
        }
    }
}

internal fun requireRuntimeOpen(
    open: Boolean,
    rejectedDomain: OwnedDomain? = null,
) {
    if (!open) {
        rejectedDomain?.recordRejection()
        throw RejectedExecutionException("Runtime is not admitting")
    }
}

internal fun rethrowScopingFailure(failure: Throwable?) {
    if (failure != null) throw failure
}

internal fun checkClaimMayProceed(
    preparation: ScopingPreparation,
    carrier: ScopingPreparation.ClaimProgress,
    runtimeOpen: Boolean,
) {
    val state = preparation.state as? ScopingPreparation.State.Claiming
    check(state != null && state.acquisition === carrier) { "Scoping claim is no longer active" }
    val failed = state.request as? ScopingPreparation.PrepareRequest.Failed
    if (failed != null) throw failed.cause
    requireRuntimeOpen(runtimeOpen)
}

internal fun transferredScopingHistory(state: ScopingPreparation.State?): Throwable? =
    when (state) {
        is ScopingPreparation.State.DomainOwned -> state.history
        is ScopingPreparation.State.TransferredSettled -> state.history
        is ScopingPreparation.State.Constructing,
        is ScopingPreparation.State.Ready,
        is ScopingPreparation.State.Claiming,
        is ScopingPreparation.State.Retiring,
        is ScopingPreparation.State.PreparedSettled,
        null,
        -> null
    }

internal fun awaitScopingClose(
    task: Future<*>?,
    deadline: Deadline,
): Throwable? =
    try {
        task?.get(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
        null
    } catch (interrupted: InterruptedException) {
        Thread.currentThread().interrupt()
        interrupted
    } catch (timeout: TimeoutException) {
        timeout
    } catch (failed: ExecutionException) {
        failed.cause ?: failed
    } catch (_: CancellationException) {
        null
    }

internal fun completeScopingClose(
    state: ScopingPreparation.State,
    waitFailure: Throwable?,
) {
    if (state is ScopingPreparation.State.PreparedSettled && waitFailure == null) {
        rethrowScopingFailure(state.failure)
        return
    }
    val retained = when (state) {
        is ScopingPreparation.State.DomainOwned, is ScopingPreparation.State.TransferredSettled -> return
        is ScopingPreparation.State.PreparedSettled -> state.failure
        is ScopingPreparation.State.Retiring -> state.progress.failure
        is ScopingPreparation.State.Claiming -> (state.request as? ScopingPreparation.PrepareRequest.Failed)?.cause
        is ScopingPreparation.State.Constructing, is ScopingPreparation.State.Ready -> null
    }
    val combined = if (waitFailure == null) retained else CleanupFailures.merge(retained, waitFailure)
    if (waitFailure is Error && combined is Error) throw combined
    throw IllegalStateException("Prepared stack scoping cleanup is incomplete", combined)
}

internal fun admitScopingPreparationFlow(
    shared: ManagedRuntime.RuntimeState,
    environment: InstallationEnvironment,
    manager: ThreadPoolExecutor,
    helperSweep: HelperSweepController,
    hasCheckedOperations: Boolean,
): ScopingPreparation {
    requireUnrestrictedBootstrapState()
    val preparation = ScopingPreparation(environment)
    synchronized(shared.lock) {
        requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
        val busy = manager.isShutdown ||
            manager.isTerminated ||
            helperSweep.mode ||
            shared.preparations != 0 ||
            shared.domains.isNotEmpty() ||
            shared.scoping.preparation != null
        if (busy) throw RejectedExecutionException("Scoping requires one exclusive preparation")
        shared.scoping.preparation = preparation
        if (hasCheckedOperations) {
            shared.scoping.beginChecked(CheckedBootstrapOrigin(preparation, Thread.currentThread()))
        }
        helperSweep.mode = true
        shared.preparations++
    }
    return preparation
}

internal fun validateConfinedReadConfiguration(
    runtime: io.mazewall.enforcer.api.RuntimeProfile,
    artifact: io.mazewall.enforcer.api.ReviewedOperationArtifact,
    resources: PreparedOperationResources,
    context: SupervisorContext,
    support: List<ReviewedHelperSupport>,
    lifetime: HelperSupportLifetime,
    observations: HelperSecurityObservation,
): io.mazewall.enforcer.internal.execution.ConfinedHelperConfiguration {
    check(!resources.isDirectResult()) { "Direct result confined preparation is not available" }
    val worker = artifact.document.policy as? CanonicalPolicyArtifact.Worker
        ?: throw IllegalArgumentException("Confined domains require a worker artifact")
    require(worker.runtime == runtime && lifetime == HelperSupportLifetime.NoWriters)
    requireNotNull(context.confinedBootstrap)
    requireNotNull(context.confinedHelper)
    return io.mazewall.enforcer.internal.execution
        .ConfinedHelperConfiguration(worker, context, java.util.List.copyOf(support), lifetime, observations)
}

internal fun submitPreparedScopingClaim(
    owner: ManagedRuntime,
    shared: ManagedRuntime.RuntimeState,
    manager: ThreadPoolExecutor,
    policy: Policy<*, Uncompiled>,
    limits: DomainLimits,
    scoping: PreparedStackScoping,
    refuseMissing: () -> Nothing,
    beforePolicySnapshot: () -> Unit = noWaitFailureObserver,
    claimTask: (ScopingPreparation, ScopingPreparation.ClaimProgress, PolicyDefinition<*>) -> InProcessDomain,
): Pair<ScopingPreparation, FutureTask<InProcessDomain>> {
    requireUnrestrictedBootstrapState()
    val preparation: ScopingPreparation
    val generation: Long
    val ready = synchronized(shared.lock) {
        requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
        val current = shared.scoping.preparation
        val observed = current?.state as? ScopingPreparation.State.Ready
        require(observed != null && observed.result.value === scoping) { "Prepared scoping does not belong to this runtime" }
        require(limits == observed.frozen.bootstrap.limits) { "Prepared scoping limits do not match" }
        preparation = current
        generation = Math.addExact(shared.nextGeneration, 1L)
        observed
    }
    beforePolicySnapshot()
    val definition = policy.definition.frozenCopy()
    require(definition == ready.frozen.bootstrap.artifact.document.policy.definition) { "Prepared scoping policy does not match" }
    check(
        !ready.frozen.bootstrap.resources
        .isDirectResult(),
    ) { "Direct result Live scoping is not available" }
    require(ready.frozen.bootstrap.matchesClaim(owner, definition, limits, preparation.environment.native)) { "Prepared scoping provenance does not match" }
    if (ready.frozen.bootstrap.helperAdmission == null) {
        synchronized(shared.lock) {
            requireScopingReadyLocked(shared, preparation, ready, generation, manager)
            refuseMissing()
        }
    }
    val shell = PreparedLandlock.allocateRetained(ready.frozen.bootstrap.resources.resources, preparation.environment)
    val carrier = ScopingPreparation.ClaimProgress(ready, shell, ready.frozen)
    val event = ScopingPreparation.Event.ClaimRequested(owner, definition, limits, preparation.environment.native, true, generation, shell, ready.frozen, carrier)
    val task = FutureTask { claimTask(preparation, carrier, definition) }
    synchronized(shared.lock) {
        requireScopingReadyLocked(shared, preparation, ready, generation, manager)
        shared.nextGeneration = generation
        carrier.bindGeneration(generation)
        val decisionEffects = transitionScoping(shared.scoping.preparation, preparation, event)
        check(decisionEffects.size == 1 && decisionEffects[0] === ScopingPreparation.Effect.SubmitClaim)
        shared.preparations++
    }
    try {
        manager.execute(task)
    } catch (rejected: RejectedExecutionException) {
        synchronized(shared.lock) {
            val decisionEffects = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ClaimFailed(rejected))
            check(decisionEffects.size == 1 && decisionEffects[0] === ScopingPreparation.Effect.Notify)
            shared.preparations--
        }
        preparation.claimFinished.complete(Unit)
        throw rejected
    }
    return preparation to task
}

private fun requireScopingReadyLocked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    ready: ScopingPreparation.State.Ready,
    generation: Long,
    manager: ThreadPoolExecutor,
) {
    requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
    check(shared.scoping.preparation === preparation && preparation.state === ready) { "Prepared scoping is no longer ready" }
    check(shared.nextGeneration + 1L == generation) { "Prepared scoping generation changed" }
    check(!manager.isShutdown && !manager.isTerminated) { "Scoping manager is not available" }
}

internal fun captureLiveHelperForClaim(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    carrier: ScopingPreparation.ClaimProgress,
    bootstrap: OwnedStackScopingBootstrap,
    worker: CanonicalPolicyArtifact.Worker,
) {
    val helperAdmission = checkNotNull(bootstrap.helperAdmission) { "Reviewed helper support is unavailable" }
    val nativeProcess = bootstrap.sealed.process
    val baseline = helperAdmission.baseline
    check(nativeProcess.pid == baseline.identity.pid && nativeProcess.startTicks.value == baseline.identity.startTimeTicks.toULong()) {
        "Live helper process differs from checked bootstrap"
    }
    val parent = helperAdmission.observations.observeAncestry(
        nativeProcess.pid,
        preparation.environment.native.process
            .gettid(),
        HelperSecurityObservation.Lineage.Tier1,
    )
    check(parent.identity == baseline.identity) { "Live helper process incarnation changed" }
    parent.requireLineage(baseline, HelperSecurityObservation.Lineage.Tier1)
    synchronized(shared.lock) { checkClaimMayProceed(preparation, carrier, shared.phase == ManagedRuntimePhase.Open) }
    val helperCapture = HelperSupportCapture(carrier, bootstrap.resources.native)
    carrier.helperCapture = helperCapture
    val helperBinding = HelperBinding(
        nativeProcess.pid,
        baseline.identity.startTimeTicks,
        carrier.generation,
        bootstrap.resources.resources.generation,
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bootstrap.canonicalJson.toByteArray(Charsets.UTF_8))),
    )
    carrier.helperPlan = PreparedHelperReadPlan.captureOwned(
        worker,
        bootstrap.resources.resources,
        helperBinding,
        helperAdmission.support.recipe.entries,
        HelperSupportLifetime.NoWriters,
        bootstrap.resources.native,
        parent.ancestry,
        helperCapture,
    )
}

internal fun prepareAndCommitScopingDomain(
    shared: ManagedRuntime.RuntimeState,
    ownerId: Long,
    preparation: ScopingPreparation,
    carrier: ScopingPreparation.ClaimProgress,
    definition: PolicyDefinition<*>,
    limits: DomainLimits,
    effects: ScopingTestEffects,
    onCommitted: (OwnedDomain) -> Unit,
): OwnedDomain {
    val bootstrap = carrier.scoping.bootstrap
    val worker = bootstrap.artifact.document.policy as CanonicalPolicyArtifact.Worker
    captureLiveHelperForClaim(shared, preparation, carrier, bootstrap, worker)
    val helperCapture = checkNotNull(carrier.helperCapture)
    val _ = bootstrap.planScoping(definition)
    synchronized(shared.lock) { checkClaimMayProceed(preparation, carrier, shared.phase == ManagedRuntimePhase.Open) }
    val landlock = PreparedLandlock.prepareRetainedWithPostStore(
        definition,
        preparation.environment,
        carrier.landlock,
        effects.afterTypedStore,
        excludedPaths = setOf(checkNotNull(carrier.helperPlan).applicationRootPath),
    )
    synchronized(shared.lock) { transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.LandlockPrepared(carrier.landlock)) }
    synchronized(shared.lock) { checkClaimMayProceed(preparation, carrier, shared.phase == ManagedRuntimePhase.Open) }
    val domain = OwnedDomain(
        carrier.generation,
        limits,
        definition,
        preparation.environment,
        landlock,
        bootstrap.resources,
        "mazewall-domain-$ownerId-${carrier.generation}-",
        carrier.scoping,
        liveCarrier = carrier,
    )
    helperCapture.prepareTransfer(carrier, domain)
    val commit = ScopingPreparation.Event.DomainCommit(domain, true)
    synchronized(shared.lock) {
        requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
        val current = preparation.state as? ScopingPreparation.State.Claiming
        check(current != null && current.acquisition === carrier && current.request is ScopingPreparation.PrepareRequest.Awaiting) { "Scoping claim cannot commit" }
        check(shared.domains.values.all { !it.failedRetirementPending() && it.cleanupFailure.get() == null }) { "Prior failed generation still has live execution or cleanup" }
        releaseCleanupSuccessful(shared.domains)
        shared.domains[carrier.generation] = domain
        try {
            val decisionEffects = transitionScoping(shared.scoping.preparation, preparation, commit)
            check(decisionEffects.size == 1 && decisionEffects[0] === ScopingPreparation.Effect.Notify)
        } finally {
            val actual = preparation.state as? ScopingPreparation.State.DomainOwned
            if (actual != null && actual.domain === domain) {
                onCommitted(domain)
                shared.preparations--
            } else {
                shared.domains.remove(carrier.generation)
            }
        }
    }
    return domain
}

internal fun beginScopingWaitFailureLocked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    failure: Throwable,
    observed: Throwable,
): Pair<ScopingPreparation.ObservationOrigin, List<ScopingPreparation.Effect>> =
    synchronized(shared.lock) {
        val captured = ScopingPreparation.observationOrigin(preparation.state)
        val emitted = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.PrepareWaitFailed(ScopingPreparation.WaitObservation.Initial(failure)))
        if (observed !== failure) {
            transitionScoping(
                shared.scoping.preparation,
                preparation,
                ScopingPreparation.Event.PrepareWaitFailed(ScopingPreparation.WaitObservation.HistoryObservation(failure, observed, captured)),
            )
        }
        captured to emitted
    }

internal fun finishScopingWaitFailureLocked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    failure: Throwable,
    result: Throwable,
    origin: ScopingPreparation.ObservationOrigin,
) {
    if (result === failure) return
    synchronized(shared.lock) {
        transitionScoping(
            shared.scoping.preparation,
            preparation,
            ScopingPreparation.Event.PrepareWaitFailed(ScopingPreparation.WaitObservation.HistoryObservation(failure, result, origin)),
        )
    }
}

internal fun claimRetainedForScopingRelease(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    mayRelease: () -> Boolean,
): ScopingPreparation.State.Retiring =
    synchronized(shared.lock) {
        check(mayRelease())
        val state = preparation.state as ScopingPreparation.State.Retiring
        check(state.progress.inFlight)
        state.helperCapture?.authorizeCarrierCleanup(preparation)
        state
    }

internal fun prepareScopingClaimResources(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    carrier: ScopingPreparation.ClaimProgress,
) {
    val artifact = carrier.scoping.bootstrap.artifact
    synchronized(shared.lock) { checkClaimMayProceed(preparation, carrier, shared.phase == ManagedRuntimePhase.Open) }
    carrier.scoping.bootstrap.resources.claim(
        artifact.binding,
        artifact.document.policy as CanonicalPolicyArtifact.Worker,
        preparation.environment.native,
        preparation.environment.platform.capabilities.matrix.landlockAbiVersion,
    )
}

internal fun resolveFailedScopingClaimOrigin(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    domain: OwnedDomain?,
    failure: Throwable,
    onDomainOwned: () -> Throwable,
    onUncommitted: () -> Unit,
): Throwable {
    if (domain != null) {
        synchronized(shared.lock) {
            val state = preparation.state
            val validProvenance = (state is ScopingPreparation.State.DomainOwned && state.domain === domain) ||
                (state is ScopingPreparation.State.TransferredSettled && state.domain === domain)
            check(validProvenance) { "Scoping domain provenance changed" }
        }
        return onDomainOwned()
    }
    synchronized(shared.lock) {
        val effects = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ClaimFailed(failure))
        check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.Notify)
        shared.preparations--
    }
    onUncommitted()
    return failure
}

internal fun observeScopingInvalidation(
    retiring: ScopingPreparation.State.Retiring,
    outcome: LiveCompletion,
): ScopingPreparation.State.Retiring =
    when (outcome) {
        LiveCompletion.Complete -> retiring.copy(progress = retiring.progress.copy(step = ScopingPreparation.ReleaseStage.RETIRE, nativeOutcome = null))
        is LiveCompletion.Pending -> retiring.copy(progress = retiring.progress.copy(nativeOutcome = outcome))
        is LiveCompletion.Refused -> retiring.copy(
            progress = retiring.progress.copy(
                step = ScopingPreparation.ReleaseStage.NATIVE_REFUSED,
                nativeOutcome = outcome,
                failure = CleanupFailures.merge(retiring.progress.failure, IllegalStateException("Native invalidation refused: ${outcome.failure}", outcome.failure.cause)),
            ),
        )
    }

internal fun observeScopingRetirement(
    retiring: ScopingPreparation.State.Retiring,
    outcome: LiveCompletion,
): ScopingPreparation.State.Retiring =
    when (outcome) {
        LiveCompletion.Complete -> retiring.copy(progress = retiring.progress.copy(step = ScopingPreparation.ReleaseStage.RESOURCES, nativeOutcome = null))
        is LiveCompletion.Pending -> retiring.copy(progress = retiring.progress.copy(nativeOutcome = outcome))
        is LiveCompletion.Refused -> retiring.copy(
            progress = retiring.progress.copy(
                step = ScopingPreparation.ReleaseStage.NATIVE_REFUSED,
                nativeOutcome = outcome,
                failure = CleanupFailures.merge(retiring.progress.failure, IllegalStateException("Native retirement refused: ${outcome.failure}", outcome.failure.cause)),
            ),
        )
    }

internal fun runNativeScopingReleaseSteps(initial: ScopingPreparation.State.Retiring): ScopingPreparation.State.Retiring {
    val owner = initial.owner
    var retiring = initial
    if (retiring.progress.step == ScopingPreparation.ReleaseStage.INVALIDATE) {
        retiring = observeScopingInvalidation(retiring, owner.capability.invalidate(owner))
    }
    if (retiring.progress.step == ScopingPreparation.ReleaseStage.RETIRE) {
        retiring = observeScopingRetirement(retiring, owner.capability.retireInstallation(owner))
    }
    return retiring
}

internal fun closeRetainedScopingResources(retiring: ScopingPreparation.State.Retiring) {
    when (retiring.disposition) {
        ScopingPreparation.ResourceDisposition.Borrowed -> Unit
        ScopingPreparation.ResourceDisposition.AvailableOwned -> retiring.resources?.close()
        ScopingPreparation.ResourceDisposition.ClaimedOwned -> retiring.resources?.retire()
    }
}

internal fun markScopingLandlockUnknown(
    retiring: ScopingPreparation.State.Retiring,
    failure: Throwable,
): ScopingPreparation.State.Retiring =
    retiring.copy(
        progress = retiring.progress.copy(
            step = ScopingPreparation.ReleaseStage.RESOURCES_UNKNOWN,
            landlockStep = ScopingPreparation.ReleaseStep.Unknown,
            failure = CleanupFailures.merge(retiring.progress.failure, failure),
        ),
    )

internal fun markScopingResourceUnknown(
    retiring: ScopingPreparation.State.Retiring,
    failure: Throwable,
): ScopingPreparation.State.Retiring =
    retiring.copy(
        progress = retiring.progress.copy(
            step = ScopingPreparation.ReleaseStage.RESOURCES_UNKNOWN,
            resourceStep = ScopingPreparation.ReleaseStep.Unknown,
            failure = CleanupFailures.merge(retiring.progress.failure, failure),
        ),
    )

internal fun markScopingNativeUnknown(
    retiring: ScopingPreparation.State.Retiring,
    failure: Throwable,
): ScopingPreparation.State.Retiring =
    if (retiring.progress.step == ScopingPreparation.ReleaseStage.RESOURCES_UNKNOWN) {
        retiring
    } else {
        retiring.copy(
            progress = retiring.progress.copy(
                step = ScopingPreparation.ReleaseStage.NATIVE_UNKNOWN,
                failure = CleanupFailures.merge(retiring.progress.failure, failure),
            ),
        )
    }

internal fun canReleaseScopingLandlock(retiring: ScopingPreparation.State.Retiring): Boolean =
    retiring.progress.step == ScopingPreparation.ReleaseStage.RESOURCES && retiring.progress.landlockStep == ScopingPreparation.ReleaseStep.NotAttempted

@IgnorableReturnValue
internal fun transitionScoping(
    active: ScopingPreparation?,
    preparation: ScopingPreparation,
    event: ScopingPreparation.Event,
): List<ScopingPreparation.Effect> {
    check(active === preparation)
    val decision = ScopingPreparation.evaluate(preparation.state, event)
    decision.effects
        .filterIsInstance<ScopingPreparation.Effect.Reject>()
        .firstOrNull()
        ?.let { throw it.cause }
    preparation.state = decision.state
    return decision.effects
}

internal fun attachCheckedScopingOwnerStep(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    owner: InstallationOwner,
) {
    val scoping = shared.scoping
    check(scoping.checkedAttachPhase is CheckedAttachPhase.RawRetained)
    check(scoping.preparation === preparation && scoping.checkedClaimed && scoping.checkedOrigin?.producer === Thread.currentThread())
    check(!scoping.checkedUnknown && scoping.checkedRawOwner === owner)
    transitionScoping(scoping.preparation, preparation, ScopingPreparation.Event.Reserved(owner))
    scoping.attachCheckedReducer()
}

internal fun recordResourcesClaimedLocked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
) {
    synchronized(shared.lock) {
        transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ResourcesClaimed)
    }
}
