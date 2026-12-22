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
    internal enum class Step { NOT_ATTEMPTED, IN_FLIGHT, COMPLETE, UNKNOWN }

    private enum class Waiter { WAITING, DELIVERED, ABANDONED }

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

    private class AcquisitionFailureLedger {
        var failure: Throwable? = null
        var rawCleanupFailure: Throwable? = null
        var rawProofFailure: Throwable? = null
        var rawMetadataFailure: Throwable? = null
        var historyBlocked: Boolean = false
        var cleanupFailed: Boolean = false

        fun isReadyForCleanup(): Boolean = !historyBlocked && rawCleanupFailure == null && rawProofFailure == null && rawMetadataFailure == null

        fun recordStageFailure(
            problem: Throwable?,
            metadata: Boolean,
        ) {
            if (problem != null) {
                if (metadata) {
                    rawMetadataFailure = problem
                } else {
                    rawCleanupFailure = problem
                    cleanupFailed = true
                }
            }
            if (metadata) historyBlocked = true
        }

        fun clearTransientIfUnblocked(): Boolean {
            if (historyBlocked) return false
            rawCleanupFailure = null
            rawProofFailure = null
            return true
        }
    }

    private val waiterThread = Thread.currentThread()
    private var waiter = Waiter.WAITING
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
    private val failures = AcquisitionFailureLedger()

    internal var landlock: PreparedLandlock? = null
    internal var hasRuleset = false
    internal val claimed: Boolean
        get() =
            when (val state = ownership) {
                is AcquisitionOwnership.LocalCapture -> false
                is AcquisitionOwnership.LegacyOperation -> state.claimed
                is AcquisitionOwnership.DirectOperation -> state.claimed
            }
    internal val localResources: PreparedResourceSet?
        get() = (ownership as? AcquisitionOwnership.LocalCapture)?.resources
    internal val managedCapture: PreparedResourceSet.ManagedCapture?
        get() = (ownership as? AcquisitionOwnership.LocalCapture)?.capture
    private var rulesetStep = Step.NOT_ATTEMPTED
    internal var resourcesStep = Step.NOT_ATTEMPTED
    internal var failure: Throwable?
        get() = failures.failure
        set(value) {
            failures.failure = value
        }
    internal val rawCleanupFailure: Throwable?
        get() = failures.rawCleanupFailure
    internal var historyBlocked: Boolean
        get() = failures.historyBlocked
        set(value) {
            failures.historyBlocked = value
        }
    internal var pendingDomain: OwnedDomain? = null
    internal var reservedGeneration = 0L
    private var sweep: FutureTask<Unit>? = null
    private var sweepEpoch = 0L
    private var initialCleanup = true
    private var started = false
    private var rollbackRequested = false
    internal val directPermit: DirectClaimPermit?
        get() = (ownership as? AcquisitionOwnership.DirectOperation)?.permit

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
        val preparing = started && waiter != Waiter.ABANDONED && !rollbackRequested
        return when (action) {
            DirectClaimAction.CLAIM -> preparing
            DirectClaimAction.ALLOCATE_LANDLOCK, DirectClaimAction.PREPARE_LANDLOCK -> state.claimed && preparing
            DirectClaimAction.ROLLBACK_RULESET -> state.claimed && rollbackRequested && (rulesetStep == Step.IN_FLIGHT || resourcesStep == Step.IN_FLIGHT)
            DirectClaimAction.APPLY_WORKER, DirectClaimAction.RETIRE_DOMAIN -> false
        }
    }

    fun matchesDirectShell(shell: PreparedLandlock): Boolean = Thread.holdsLock(gate) && landlock === shell

    fun mayRetireDirectCarrier(): Boolean = Thread.holdsLock(gate) && rulesetStep == Step.COMPLETE && resourcesStep == Step.IN_FLIGHT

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
            check(landlock === shell && state != null && state.permit === permit && started && !hasRuleset)
            hasRuleset = true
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
            if (cleanup) rollbackRequested && resourcesStep == Step.IN_FLIGHT else started && !rollbackRequested && resourcesStep == Step.NOT_ATTEMPTED
    }

    fun isPendingDomain(
        domain: OwnedDomain,
        ref: AtomicReference<OwnedDomain?>,
    ): Boolean = control.isOnManager(this, key) && pendingDomain === domain && request.resourceRef === ref && reservedGeneration == domain.generation

    fun cleanForRelease(): Boolean = control.isOnManager(this, key) && waiter == Waiter.DELIVERED && !failures.cleanupFailed && rulesetStep == Step.COMPLETE && resourcesStep == Step.COMPLETE

    fun cleanForAcknowledgment(): Boolean =
        Thread.holdsLock(gate) && Thread.currentThread() === waiterThread && waiter == Waiter.DELIVERED && !failures.cleanupFailed && rulesetStep == Step.COMPLETE && resourcesStep == Step.COMPLETE

    fun canCommit(): Boolean = Thread.holdsLock(gate) && waiter != Waiter.ABANDONED

    fun markWaiter(delivered: Boolean) {
        check(Thread.currentThread() === waiterThread && runtime.matchesLegacyControl(key, control) && control.contextMatches(key, gate, manager, environment, effects))
        synchronized(gate) {
            check(waiter == Waiter.WAITING)
            waiter = if (delivered) Waiter.DELIVERED else Waiter.ABANDONED
            if (delivered) control.acknowledgeClean(this, key)
        }
    }

    fun failureObservation(): Throwable? = if (control.isCurrent(this, key)) failures.failure else null

    fun retirementSnapshot(): DomainDrainSnapshot =
        synchronized(gate) {
            check(control.isCurrent(this, key))
            DomainDrainSnapshot(rulesetStep == Step.COMPLETE && resourcesStep == Step.COMPLETE, 0, 0, failures.failure)
        }

    fun acquireAndCommit(): OwnedDomain {
        requireLegacyManager(control, this, key)
        synchronized(gate) {
            check(!started)
            started = true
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
                    failures.failure = problem
                    rollbackRequested = true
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
            synchronized(gate) { if (sweep === task) sweep = null }
        }
        return submitted && awaitLegacySweep(reservation.first, deadline) && settled()
    }

    private fun reserveSweep(
        epoch: Long,
        permit: LegacyDrainPermit,
    ): Pair<FutureTask<Unit>?, Boolean>? =
        synchronized(gate) {
            val existing = sweep
            when {
                !control.canReserve(this, key, epoch, permit) -> null
                existing != null && !existing.isDone -> existing to false
                (rulesetStep == Step.NOT_ATTEMPTED || (rulesetStep == Step.COMPLETE && resourcesStep == Step.NOT_ATTEMPTED)) &&
                    !manager.isShutdown &&
                    sweepEpoch != epoch -> {
                    val task = FutureTask { cleanup() }
                    sweep = task
                    sweepEpoch = epoch
                    task to true
                }
                else -> existing to false
            }
        }

    private fun settled(): Boolean =
        synchronized(gate) {
            control.isCurrent(this, key) &&
                rulesetStep != Step.NOT_ATTEMPTED &&
                rulesetStep != Step.IN_FLIGHT &&
                (rulesetStep == Step.UNKNOWN || (resourcesStep != Step.NOT_ATTEMPTED && resourcesStep != Step.IN_FLIGHT))
        }

    private fun reserveCleanup(stage: CleanupStage): Boolean =
        synchronized(gate) {
            check(rollbackRequested)
            val allowed =
                when (stage) {
                    CleanupStage.Ruleset -> rulesetStep == Step.NOT_ATTEMPTED && (initialCleanup || sweep != null)
                    CleanupStage.Resources -> rulesetStep == Step.COMPLETE && resourcesStep == Step.NOT_ATTEMPTED
                }
            if (failures.isReadyForCleanup() && allowed) {
                when (stage) {
                    CleanupStage.Ruleset -> {
                        rulesetStep = Step.IN_FLIGHT
                        initialCleanup = false
                    }
                    CleanupStage.Resources -> resourcesStep = Step.IN_FLIGHT
                }
                true
            } else {
                false
            }
        }

    private fun updateCleanup(
        stage: CleanupStage,
        disposition: Step,
        problem: Throwable?,
        metadata: Boolean,
    ) = synchronized(gate) {
        failures.recordStageFailure(problem, metadata)
        when (stage) {
            CleanupStage.Ruleset -> rulesetStep = disposition
            CleanupStage.Resources -> resourcesStep = disposition
        }
    }

    private fun reconcileFailure(
        next: Throwable?,
        stage: CleanupStage,
        retryPending: Boolean,
    ): Boolean {
        if (next == null) {
            synchronized(gate) {
                if (failures.clearTransientIfUnblocked() && stage is CleanupStage.Resources && retryPending) {
                    resourcesStep = Step.NOT_ATTEMPTED
                }
            }
            return true
        }
        val previous = synchronized(gate) { failures.failure }
        synchronized(gate) { failures.failure = CleanupDecisions.selectPrimaryFailure(previous, next) }
        val merged = CleanupFailures.merge(previous, next)
        val represented = CleanupDecisions.isFailureRepresented(previous, next, merged)
        if (!represented) updateCleanup(stage, Step.UNKNOWN, null, true)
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
                    if (resources != null) resources.close() else ownership.capture?.closeOwned()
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

        fun failedStep(dispatched: Boolean): Step = if (dispatched) Step.UNKNOWN else Step.NOT_ATTEMPTED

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
                updateCleanup(stage, Step.COMPLETE, null, false)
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
            synchronized(gate) { failures.rawProofFailure = proofFailure }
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
            updateCleanup(stage, Step.UNKNOWN, metadataFailure, true)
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
                landlock = prepared
                prepareOwnedLegacyLandlock(request, environment, prepared, effects) { hasRuleset = true }
            }
            is AcquisitionOwnership.DirectOperation -> {
                val prepared = state.operation.allocateDirectLandlock(runtime, checkNotNull(state.permit), environment)
                landlock = prepared
                prepared.prepareDirect()
            }
            is AcquisitionOwnership.LegacyOperation -> {
                val prepared = PreparedLandlock.allocateOwnedAcquisition(state.operation, environment)
                landlock = prepared
                prepareOwnedLegacyLandlock(request, environment, prepared, effects) { hasRuleset = true }
            }
        }
    }

    private fun commitNewDomain(): OwnedDomain {
        reservedGeneration = control.nextGeneration(this, key)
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
        pendingDomain = domain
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
