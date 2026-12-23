package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.execution.DirectPendingException
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FailureBoundary
import io.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

internal fun matchesManagedPath(
    runtime: ManagedRuntime,
    key: LegacyOwnershipKey,
    record: LegacyAcquisition,
    capture: PreparedResourceSet.ManagedCapture,
    slot: PreparedPath.ManagedSlot?,
    native: NativeEngine,
    cleanup: Boolean,
): Boolean =
    record.matchesCapture(runtime, key, capture, native, cleanup) &&
        (slot == null || capture.permitsSlot(slot, cleanup))

internal class LegacyAcquisition(
    internal val runtime: ManagedRuntime,
    internal val control: LegacyControlOps,
    internal val key: LegacyOwnershipKey,
    internal val gate: Any,
    private val manager: ThreadPoolExecutor,
    internal val environment: InstallationEnvironment,
    internal val effects: LegacyAcquisitionEffects,
    internal val request: LegacyAcquisitionRequest,
) {
    private sealed interface CleanupStage {
        object Ruleset : CleanupStage

        object Resources : CleanupStage
    }

    private sealed interface AcquisitionOwnership {
        class LocalCapture : AcquisitionOwnership {
            var capture: PreparedResourceSet.ManagedCapture? = null
            var resources: PreparedResourceSet? = null
        }

        class LegacyOperation(
            val operation: PreparedOperationResources,
        ) : AcquisitionOwnership {
            var claimed: Boolean = false
        }

        class DirectOperation(
            val operation: PreparedOperationResources,
        ) : AcquisitionOwnership {
            var permit: DirectClaimPermit? = null
            var claimed: Boolean = false
            var domain: OwnedDomain? = null
        }
    }

    private val waiterThread = Thread.currentThread()
    private var sweepState: LegacySweepState = LegacySweepState.Idle()
    private var lifecycle = LegacyLifecycleState()
    private var rulesetState = LegacyRulesetState()
    private var failures = LegacyFailureState()
    private val ownership: AcquisitionOwnership =
        when (val operation = request.operation) {
            null -> AcquisitionOwnership.LocalCapture()
            else ->
                if (operation.isDirectResult()) {
                    AcquisitionOwnership.DirectOperation(operation)
                } else {
                    AcquisitionOwnership.LegacyOperation(operation)
                }
        }

    internal val landlock: PreparedLandlock? get() = rulesetState.landlock
    internal val hasRuleset: Boolean get() = rulesetState.hasRuleset
    internal val claimed: Boolean
        get() = when (val state = ownership) {
            is AcquisitionOwnership.LocalCapture -> false
            is AcquisitionOwnership.LegacyOperation -> state.claimed
            is AcquisitionOwnership.DirectOperation -> state.claimed
        }
    internal val localResources: PreparedResourceSet? get() = (ownership as? AcquisitionOwnership.LocalCapture)?.resources
    internal val managedCapture: PreparedResourceSet.ManagedCapture? get() = (ownership as? AcquisitionOwnership.LocalCapture)?.capture
    internal val resourcesStep: LegacyStep get() = rulesetState.resourcesStep
    internal val failure: Throwable? get() = failures.failure
    internal val rawCleanupFailure: Throwable? get() = failures.rawCleanupFailure
    internal val historyBlocked: Boolean get() = failures.historyBlocked
    internal val pendingDomain: OwnedDomain? get() = lifecycle.pendingDomain
    internal val reservedGeneration: Long get() = lifecycle.reservedGeneration

    init {
        check(runtime.matchesLegacyControl(key, control) && control.contextMatches(key, gate, manager, environment, effects))
    }

    fun matchesDirectPermit(
        candidate: DirectClaimPermit,
        action: DirectClaimAction,
    ): Boolean {
        val state = ownership as? AcquisitionOwnership.DirectOperation ?: return false
        if (!Thread.holdsLock(gate) || state.permit !== candidate) return false
        val domain = state.domain
        return when {
            domain != null -> control.matchesDirectCommitted(this, key, candidate, domain, action)
            !control.isOnManager(this, key) -> false
            else -> matchesPreparingDirectAction(state, action)
        }
    }

    private fun matchesPreparingDirectAction(
        state: AcquisitionOwnership.DirectOperation,
        action: DirectClaimAction,
    ): Boolean {
        val preparing = lifecycle.started && lifecycle.waiter != LegacyWaiter.Abandoned && !lifecycle.rollbackRequested
        return when (action) {
            DirectClaimAction.CLAIM -> preparing
            DirectClaimAction.ALLOCATE_LANDLOCK, DirectClaimAction.PREPARE_LANDLOCK -> state.claimed && preparing
            DirectClaimAction.ROLLBACK_RULESET ->
                state.claimed &&
                    lifecycle.rollbackRequested &&
                    (rulesetState.rulesetStep == LegacyStep.InFlight || rulesetState.resourcesStep == LegacyStep.InFlight)
            DirectClaimAction.APPLY_WORKER, DirectClaimAction.RETIRE_DOMAIN -> false
        }
    }

    fun matchesDirectShell(shell: PreparedLandlock): Boolean = Thread.holdsLock(gate) && landlock === shell

    fun mayRetireDirectCarrier(): Boolean = Thread.holdsLock(gate) && rulesetState.rulesetStep == LegacyStep.Complete && rulesetState.resourcesStep == LegacyStep.InFlight

    val hasDirectRulesetReceipt: Boolean
        get() {
            if (!Thread.holdsLock(gate)) return false
            val state = ownership as? AcquisitionOwnership.DirectOperation ?: return false
            return state.domain?.hasDirectRulesetReceipt == true
        }

    fun commitDirectClaim(
        permit: DirectClaimPermit,
        operation: PreparedOperationResources,
    ): Boolean {
        val state = ownership as? AcquisitionOwnership.DirectOperation
        check(
            Thread.holdsLock(gate) &&
                state != null &&
                state.permit === permit &&
                state.operation === operation &&
                matchesDirectPermit(permit, DirectClaimAction.CLAIM),
        )
        val attached = operation.attachDirectPermit(runtime, permit)
        if (attached) state.claimed = true
        return attached
    }

    fun matchesDirectBinding(
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
    ): Boolean = Thread.holdsLock(gate) && request.artifact?.binding === binding && request.artifact.document.policy === policy

    fun isDirectAssociation(candidate: DirectClaimPermit): Boolean {
        val state = ownership as? AcquisitionOwnership.DirectOperation ?: return false
        return Thread.holdsLock(gate) &&
            state.permit === candidate &&
            runtime.matchesLegacyControl(key, control) &&
            control.contextMatches(key, gate, manager, environment, effects)
    }

    fun commitDirectDomain(domain: OwnedDomain) {
        check(Thread.holdsLock(gate) && pendingDomain === domain && runtime.matchesLegacyControl(key, control))
        val state = ownership as? AcquisitionOwnership.DirectOperation ?: return
        if (state.permit != null) state.domain = domain
    }

    fun directRulesetStored(
        permit: DirectClaimPermit,
        shell: PreparedLandlock,
    ) {
        requireLegacyManager(control, this, key)
        synchronized(gate) {
            val state = ownership as? AcquisitionOwnership.DirectOperation
            check(landlock === shell && state != null && state.permit === permit && lifecycle.started && !hasRuleset)
            rulesetState = rulesetState.copy(hasRuleset = true)
        }
        effects.afterTypedStore()
    }

    fun matchesCapture(
        candidateRuntime: ManagedRuntime,
        candidateKey: LegacyOwnershipKey,
        candidate: PreparedResourceSet.ManagedCapture,
        native: NativeEngine,
        cleanup: Boolean,
    ): Boolean {
        val state = ownership as? AcquisitionOwnership.LocalCapture ?: return false
        return candidateRuntime === runtime &&
            candidateKey === key &&
            control.isOnManager(this, key) &&
            state.capture === candidate &&
            native === environment.native &&
            if (cleanup) {
                lifecycle.rollbackRequested && rulesetState.resourcesStep == LegacyStep.InFlight
            } else {
                lifecycle.started && !lifecycle.rollbackRequested && rulesetState.resourcesStep == LegacyStep.NotAttempted
            }
    }

    fun isPendingDomain(
        domain: OwnedDomain,
        ref: AtomicReference<OwnedDomain?>,
    ): Boolean = control.isOnManager(this, key) && pendingDomain === domain && request.resourceRef === ref && reservedGeneration == domain.generation

    fun cleanForRelease(): Boolean =
        control.isOnManager(this, key) &&
            lifecycle.waiter == LegacyWaiter.Delivered &&
            !failures.cleanupFailed &&
            rulesetState.rulesetStep == LegacyStep.Complete &&
            rulesetState.resourcesStep == LegacyStep.Complete

    fun cleanForAcknowledgment(): Boolean =
        Thread.holdsLock(gate) &&
            Thread.currentThread() === waiterThread &&
            lifecycle.waiter == LegacyWaiter.Delivered &&
            !failures.cleanupFailed &&
            rulesetState.rulesetStep == LegacyStep.Complete &&
            rulesetState.resourcesStep == LegacyStep.Complete

    fun canCommit(): Boolean = Thread.holdsLock(gate) && lifecycle.waiter != LegacyWaiter.Abandoned

    fun markWaiter(delivered: Boolean) {
        check(Thread.currentThread() === waiterThread && runtime.matchesLegacyControl(key, control) && control.contextMatches(key, gate, manager, environment, effects))
        synchronized(gate) {
            check(lifecycle.waiter == LegacyWaiter.Waiting)
            lifecycle = lifecycle.copy(waiter = if (delivered) LegacyWaiter.Delivered else LegacyWaiter.Abandoned)
            if (delivered) control.acknowledgeClean(this, key)
        }
    }

    fun failureObservation(): Throwable? = if (control.isCurrent(this, key)) failures.failure else null

    fun retirementSnapshot(): DomainDrainSnapshot =
        synchronized(gate) {
            check(control.isCurrent(this, key))
            DomainDrainSnapshot(rulesetState.rulesetStep == LegacyStep.Complete && rulesetState.resourcesStep == LegacyStep.Complete, 0, 0, failures.failure)
        }

    fun acquireAndCommit(): OwnedDomain {
        requireLegacyManager(control, this, key)
        synchronized(gate) {
            check(!lifecycle.started)
            lifecycle = lifecycle.copy(started = true)
        }
        return FailureBoundary.runCatchingAll(
            action = {
                control.retireStopped(this, key)
                claimOperation()
                if (request.definition.enforceLandlock) {
                    prepareLocalCaptureIfUnclaimed()
                    allocateAndPrepareLandlock()
                }
                check(!Thread.currentThread().isInterrupted) { "Domain preparation was cancelled" }
                commitNewDomain()
            },
            onFailure = { problem ->
                synchronized(gate) {
                    failures = failures.copy(failure = problem)
                    lifecycle = lifecycle.copy(rollbackRequested = true)
                }
                cleanup()
                if (cleanForRelease()) control.releaseClean(this, key)
                throw checkNotNull(synchronized(gate) { failures.failure })
            },
        )
    }

    fun awaitCleanup(
        deadline: Deadline,
        permit: LegacyDrainPermit,
    ): Boolean {
        if (deadline.remainingNanos() == 0L || !control.boundaryQuiescent(this, key, permit)) return false
        val reservation = reserveSweep(control.drainEpoch(this, key, permit), permit) ?: return false
        val submitted = !reservation.second || submitLegacySweep(manager, checkNotNull(reservation.first)) { task ->
            synchronized(gate) {
                if (sweepState.taskOrNull === task) sweepState = LegacySweepState.Idle(sweepState.epoch)
            }
        }
        return submitted && awaitLegacySweep(reservation.first, deadline) && settled()
    }

    private fun reserveSweep(
        epoch: Long,
        permit: LegacyDrainPermit,
    ): Pair<FutureTask<Unit>?, Boolean>? =
        synchronized(gate) {
            val existing = sweepState.taskOrNull
            when {
                !control.canReserve(this, key, epoch, permit) -> null
                existing != null && !existing.isDone -> existing to false
                (rulesetState.rulesetStep == LegacyStep.NotAttempted || (rulesetState.rulesetStep == LegacyStep.Complete && rulesetState.resourcesStep == LegacyStep.NotAttempted)) &&
                    !manager.isShutdown &&
                    sweepState.epoch != epoch -> {
                    val task = FutureTask { cleanup() }
                    sweepState = LegacySweepState.Scheduled(task, epoch)
                    task to true
                }
                else -> existing to false
            }
        }

    private fun settled(): Boolean =
        synchronized(gate) {
            control.isCurrent(this, key) &&
                rulesetState.rulesetStep != LegacyStep.NotAttempted &&
                rulesetState.rulesetStep != LegacyStep.InFlight &&
                (rulesetState.rulesetStep == LegacyStep.Unknown || (rulesetState.resourcesStep != LegacyStep.NotAttempted && rulesetState.resourcesStep != LegacyStep.InFlight))
        }

    private fun reserveCleanup(stage: CleanupStage): Boolean =
        synchronized(gate) {
            check(lifecycle.rollbackRequested)
            val currentRules = rulesetState
            val allowed =
                when (stage) {
                    CleanupStage.Ruleset -> currentRules.rulesetStep == LegacyStep.NotAttempted && (currentRules.initialCleanup || sweepState is LegacySweepState.Scheduled)
                    CleanupStage.Resources -> currentRules.rulesetStep == LegacyStep.Complete && currentRules.resourcesStep == LegacyStep.NotAttempted
                }
            if (failures.isReadyForCleanup() && allowed) {
                rulesetState = when (stage) {
                    CleanupStage.Ruleset -> currentRules.copy(rulesetStep = LegacyStep.InFlight, initialCleanup = false)
                    CleanupStage.Resources -> currentRules.copy(resourcesStep = LegacyStep.InFlight)
                }
                true
            } else {
                false
            }
        }

    private fun updateCleanup(
        stage: CleanupStage,
        disposition: LegacyStep,
        problem: Throwable?,
        metadata: Boolean,
    ) = synchronized(gate) {
        failures = failures.withStageFailure(problem, metadata)
        rulesetState = when (stage) {
            CleanupStage.Ruleset -> rulesetState.copy(rulesetStep = disposition)
            CleanupStage.Resources -> rulesetState.copy(resourcesStep = disposition)
        }
    }

    private fun reconcileFailure(
        next: Throwable?,
        stage: CleanupStage,
        retryPending: Boolean,
    ): Boolean {
        if (next == null) {
            synchronized(gate) {
                val cleared = failures.clearTransientIfUnblocked()
                if (cleared != null) {
                    failures = cleared
                    if (stage is CleanupStage.Resources && retryPending) {
                        rulesetState = rulesetState.copy(resourcesStep = LegacyStep.NotAttempted)
                    }
                }
            }
            return true
        }
        val previous = synchronized(gate) { failures.failure }
        synchronized(gate) { failures = failures.copy(failure = CleanupDecisions.selectPrimaryFailure(previous, next)) }
        val merged = CleanupFailures.merge(previous, next)
        val represented = CleanupDecisions.isFailureRepresented(previous, next, merged)
        if (!represented) updateCleanup(stage, LegacyStep.Unknown, null, true)
        return represented
    }

    private object CleanupDecisions {
        fun beforeDispatch(
            stage: CleanupStage,
            ownership: AcquisitionOwnership,
            hasRuleset: Boolean,
            effects: LegacyAcquisitionEffects,
        ) {
            when (stage) {
                CleanupStage.Ruleset -> {
                    if (ownership is AcquisitionOwnership.DirectOperation && ownership.claimed) {
                        ownership.operation.awaitDirectValidators(DirectClaimAction.ROLLBACK_RULESET)
                    }
                    if (hasRuleset) effects.beforeRollbackDispatch()
                }
                CleanupStage.Resources -> beforeResourcesDispatch(ownership, effects)
            }
        }

        private fun beforeResourcesDispatch(
            ownership: AcquisitionOwnership,
            effects: LegacyAcquisitionEffects,
        ) {
            when (ownership) {
                is AcquisitionOwnership.LocalCapture ->
                    if (ownership.resources == null && ownership.capture != null) effects.beforeRollbackDispatch()
                is AcquisitionOwnership.DirectOperation ->
                    if (ownership.claimed) ownership.operation.requireDirectRetirementReady(DirectClaimAction.ROLLBACK_RULESET)
                is AcquisitionOwnership.LegacyOperation -> Unit
            }
        }

        fun dispatch(
            stage: CleanupStage,
            ownership: AcquisitionOwnership,
            landlock: PreparedLandlock?,
        ) {
            when (stage) {
                CleanupStage.Ruleset -> dispatchRuleset(ownership, landlock)
                CleanupStage.Resources -> dispatchResources(ownership)
            }
        }

        private fun dispatchRuleset(
            ownership: AcquisitionOwnership,
            landlock: PreparedLandlock?,
        ) {
            if (ownership is AcquisitionOwnership.DirectOperation && ownership.claimed) {
                landlock?.closeDirect(DirectClaimAction.ROLLBACK_RULESET)
            } else {
                landlock?.closeOwnedRuleset()
            }
        }

        private fun dispatchResources(ownership: AcquisitionOwnership) {
            when (ownership) {
                is AcquisitionOwnership.LocalCapture -> {
                    val resources = ownership.resources
                    if (resources != null) resources.retire() else ownership.capture?.closeOwned()
                }
                is AcquisitionOwnership.DirectOperation ->
                    if (ownership.claimed) ownership.operation.retireDirect(DirectClaimAction.ROLLBACK_RULESET)
                is AcquisitionOwnership.LegacyOperation ->
                    if (ownership.claimed) ownership.operation.retire()
            }
        }

        fun isDirectRetirementPending(ownership: AcquisitionOwnership): Boolean =
            when (ownership) {
                is AcquisitionOwnership.DirectOperation -> ownership.operation.directRetirementPending()
                is AcquisitionOwnership.LegacyOperation, is AcquisitionOwnership.LocalCapture -> false
            }

        fun selectPrimaryFailure(
            previous: Throwable?,
            next: Throwable,
        ): Throwable = if (next is Error && previous !is Error) next else previous ?: next

        fun isFailureRepresented(
            previous: Throwable?,
            next: Throwable,
            merged: Throwable,
        ): Boolean =
            previous == null ||
                previous === next ||
                (merged === previous && merged.suppressed.any { it === next }) ||
                (merged === next && merged.suppressed.any { it === previous })

        fun failedStep(dispatched: Boolean): LegacyStep = if (dispatched) LegacyStep.Unknown else LegacyStep.NotAttempted

        fun proofRequired(
            pending: Boolean,
            dispatched: Boolean,
        ): Boolean = pending && dispatched

        fun retryPending(
            pending: Boolean,
            dispatched: Boolean,
            retained: Boolean,
            proof: Throwable?,
        ): Boolean = pending && dispatched && retained && proof == null

        fun firstFatal(
            previous: Throwable?,
            problem: Throwable,
            proof: Throwable?,
        ): Error? = (previous as? Error) ?: (problem as? Error) ?: (proof as? Error)
    }

    private fun cleanup() {
        requireLegacyManager(control, this, key)
        val first = runCleanupStage(CleanupStage.Ruleset)
        val second = runCleanupStage(CleanupStage.Resources)
        if (first != null) throw first
        if (second != null) throw second
    }

    private fun runCleanupStage(stage: CleanupStage): Error? {
        if (!reserveCleanup(stage)) return null
        var dispatched = false
        val problem =
            FailureBoundary.captureThrowable {
                CleanupDecisions.beforeDispatch(stage, ownership, hasRuleset, effects)
                dispatched = true
                CleanupDecisions.dispatch(stage, ownership, landlock)
                updateCleanup(stage, LegacyStep.Complete, null, false)
            } ?: return null
        val directPending = problem is DirectPendingException && stage is CleanupStage.Resources
        updateCleanup(stage, CleanupDecisions.failedStep(dispatched), problem, false)
        var retainedPending = false
        val proofFailure =
            FailureBoundary.captureThrowable {
                if (CleanupDecisions.proofRequired(directPending, dispatched)) {
                    retainedPending = CleanupDecisions.isDirectRetirementPending(ownership)
                }
            }
        if (proofFailure != null) {
            synchronized(gate) { failures = failures.copy(rawProofFailure = proofFailure) }
        }
        var fatal = CleanupDecisions.firstFatal(synchronized(gate) { failures.failure }, problem, proofFailure)
        val metadataFailure =
            FailureBoundary.captureThrowable {
                if (reconcileFailure(problem, stage, false) && proofFailure != null) {
                    val _ = reconcileFailure(proofFailure, stage, false)
                }
                val _ = reconcileFailure(
                    null,
                    stage,
                    CleanupDecisions.retryPending(directPending, dispatched, retainedPending, proofFailure),
                )
            }
        if (metadataFailure != null) {
            updateCleanup(stage, LegacyStep.Unknown, metadataFailure, true)
            fatal = fatal ?: metadataFailure as? Error
        }
        return fatal
    }

    private fun claimOperation() {
        when (val state = ownership) {
            is AcquisitionOwnership.LocalCapture -> return
            is AcquisitionOwnership.DirectOperation -> {
                val reviewed = checkNotNull(request.artifact)
                val abi = environment.platform.capabilities.matrix.landlockAbiVersion
                val permit = DirectClaimPermit(runtime, this, state.operation, environment, abi, gate)
                synchronized(gate) {
                    check(state.permit == null)
                    state.permit = permit
                }
                state.operation.claimDirect(
                    runtime,
                    permit,
                    reviewed.binding,
                    reviewed.document.policy as CanonicalPolicyArtifact.Worker,
                    environment.native,
                    abi,
                )
                state.claimed = true
            }
            is AcquisitionOwnership.LegacyOperation -> {
                val reviewed = checkNotNull(request.artifact)
                state.operation.claim(
                    reviewed.binding,
                    reviewed.document.policy as CanonicalPolicyArtifact.Worker,
                    environment.native,
                    environment.platform.capabilities.matrix.landlockAbiVersion,
                )
                state.claimed = true
            }
        }
    }

    private fun prepareLocalCaptureIfUnclaimed() {
        val state = ownership as? AcquisitionOwnership.LocalCapture ?: return
        val capture =
            PreparedResourceSet.ManagedCapture(
                runtime,
                key,
                this,
                request.definition,
                environment.native,
                effects.afterPathStore,
            )
        synchronized(gate) { state.capture = capture }
        val resources = capture.capture()
        synchronized(gate) {
            state.resources = resources
            state.capture = null
        }
    }

    private fun allocateAndPrepareLandlock() {
        when (val state = ownership) {
            is AcquisitionOwnership.LocalCapture -> {
                val prepared = PreparedLandlock.allocateOwnedAcquisition(checkNotNull(state.resources), environment)
                rulesetState = rulesetState.copy(landlock = prepared)
                prepareOwnedLegacyLandlock(request, environment, prepared, effects) { rulesetState = rulesetState.copy(hasRuleset = true) }
            }
            is AcquisitionOwnership.DirectOperation -> {
                val prepared = state.operation.allocateDirectLandlock(runtime, checkNotNull(state.permit), environment)
                rulesetState = rulesetState.copy(landlock = prepared)
                prepared.prepareDirect()
            }
            is AcquisitionOwnership.LegacyOperation -> {
                val prepared = PreparedLandlock.allocateOwnedAcquisition(state.operation, environment)
                rulesetState = rulesetState.copy(landlock = prepared)
                prepareOwnedLegacyLandlock(request, environment, prepared, effects) { rulesetState = rulesetState.copy(hasRuleset = true) }
            }
        }
    }

    private fun commitNewDomain(): OwnedDomain {
        lifecycle = lifecycle.copy(reservedGeneration = control.nextGeneration(this, key))
        effects.afterGenerationReserved()
        val domain =
            OwnedDomain(
                reservedGeneration,
                request.limits,
                request.definition,
                environment,
                landlock,
                request.operation,
                "${request.namePrefix}$reservedGeneration-",
                request.frozenScoping,
                request.confined,
            )
        lifecycle = lifecycle.copy(pendingDomain = domain)
        control.commitDomain(this, key, domain, request.resourceRef)
        return domain
    }
}

private fun requireLegacyManager(
    control: LegacyControlOps,
    record: LegacyAcquisition,
    key: LegacyOwnershipKey,
) {
    check(control.isOnManager(record, key)) { "Foreign or inactive acquisition manager" }
}

private fun submitLegacySweep(
    manager: ThreadPoolExecutor,
    task: FutureTask<Unit>,
    onRejected: (FutureTask<Unit>) -> Unit,
): Boolean =
    try {
        manager.execute(task)
        true
    } catch (_: RejectedExecutionException) {
        onRejected(task)
        false
    }

private fun awaitLegacySweep(
    task: FutureTask<Unit>?,
    deadline: Deadline,
): Boolean =
    try {
        task?.get(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
        true
    } catch (_: TimeoutException) {
        false
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        false
    } catch (_: ExecutionException) {
        true // The owner records the failure before its sweep completes.
    } catch (_: CancellationException) {
        false
    }

private fun prepareOwnedLegacyLandlock(
    request: LegacyAcquisitionRequest,
    environment: InstallationEnvironment,
    prepared: PreparedLandlock,
    effects: LegacyAcquisitionEffects,
    onStored: () -> Unit,
) {
    val afterStore: () -> Unit = {
        onStored()
        effects.afterTypedStore()
    }
    val _ = PreparedLandlock.prepareOwnedAcquisitionWithPostStore(
        request.definition,
        environment,
        prepared,
        afterStore,
    )
}
