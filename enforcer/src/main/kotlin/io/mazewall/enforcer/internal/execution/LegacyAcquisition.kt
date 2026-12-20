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

    private val waiterThread = Thread.currentThread()
    private var waiter = Waiter.WAITING

    internal var landlock: PreparedLandlock? = null
    internal var hasRuleset = false
    internal var claimed = false
    private var cleanupFailed = false
    internal var localResources: PreparedResourceSet? = null
    internal var managedCapture: PreparedResourceSet.ManagedCapture? = null
    private var rulesetStep = Step.NOT_ATTEMPTED
    internal var resourcesStep = Step.NOT_ATTEMPTED
    internal var failure: Throwable? = null
    private var initialFailure: Throwable? = null
    internal var rawCleanupFailure: Throwable? = null
        private set
    private var rawProofFailure: Throwable? = null
    private var rawMetadataFailure: Throwable? = null
    internal var historyBlocked = false
    internal var pendingDomain: OwnedDomain? = null
    internal var reservedGeneration = 0L
    private var sweep: FutureTask<Unit>? = null
    private var sweepEpoch = 0L
    private var initialCleanup = true
    private var started = false
    private var rollbackRequested = false
    internal var directPermit: DirectClaimPermit? = null
    private var directDomain: OwnedDomain? = null

    init {
        check(runtime.matchesLegacyControl(key, control) && control.contextMatches(key, gate, manager, environment, effects))
    }

    fun matchesDirectPermit(
        candidate: DirectClaimPermit,
        action: DirectClaimAction,
    ): Boolean {
        if (!Thread.holdsLock(gate) || directPermit !== candidate) return false
        val domain = directDomain
        return if (domain != null) {
            control.matchesDirectCommitted(this, key, candidate, domain, action)
        } else if (!control.isOnManager(this, key)) {
            false
        } else {
            val preparing = started && waiter != Waiter.ABANDONED && !rollbackRequested
            when (action) {
                DirectClaimAction.CLAIM -> preparing
                DirectClaimAction.ALLOCATE_LANDLOCK, DirectClaimAction.PREPARE_LANDLOCK -> claimed && preparing
                DirectClaimAction.ROLLBACK_RULESET -> claimed && rollbackRequested && (rulesetStep == Step.IN_FLIGHT || resourcesStep == Step.IN_FLIGHT)
                DirectClaimAction.APPLY_WORKER, DirectClaimAction.RETIRE_DOMAIN -> false
            }
        }
    }

    fun matchesDirectShell(shell: PreparedLandlock): Boolean = Thread.holdsLock(gate) && landlock === shell

    fun mayRetireDirectCarrier(): Boolean = Thread.holdsLock(gate) && rulesetStep == Step.COMPLETE && resourcesStep == Step.IN_FLIGHT

    val hasDirectRulesetReceipt: Boolean
        get() {
            if (!Thread.holdsLock(gate)) return false
            val domain = directDomain ?: return false
            return domain.hasDirectRulesetReceipt
        }

    fun commitDirectClaim(
        permit: DirectClaimPermit,
        operation: PreparedOperationResources,
    ): Boolean {
        check(Thread.holdsLock(gate) && directPermit === permit && request.operation === operation && matchesDirectPermit(permit, DirectClaimAction.CLAIM))
        val attached = operation.attachDirectPermit(runtime, permit)
        if (attached) claimed = true
        return attached
    }

    fun matchesDirectBinding(
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
    ): Boolean = Thread.holdsLock(gate) && request.artifact?.binding === binding && request.artifact.document.policy === policy

    fun isDirectAssociation(candidate: DirectClaimPermit): Boolean =
        Thread.holdsLock(gate) &&
            directPermit === candidate &&
            runtime.matchesLegacyControl(key, control) &&
            control.contextMatches(key, gate, manager, environment, effects)

    fun commitDirectDomain(domain: OwnedDomain) {
        check(Thread.holdsLock(gate) && pendingDomain === domain && runtime.matchesLegacyControl(key, control))
        if (directPermit != null) directDomain = domain
    }

    fun directRulesetStored(
        permit: DirectClaimPermit,
        shell: PreparedLandlock,
    ) {
        requireManager()
        synchronized(gate) {
            check(landlock === shell && directPermit === permit && started && !hasRuleset)
            hasRuleset = true
        }
        effects.afterTypedStore()
    }

    private fun requireManager() {
        check(control.isOnManager(this, key)) { "Foreign or inactive acquisition manager" }
    }

    fun matchesCapture(
        candidateRuntime: ManagedRuntime,
        candidateKey: LegacyOwnershipKey,
        candidate: PreparedResourceSet.ManagedCapture,
        native: NativeEngine,
        cleanup: Boolean,
    ): Boolean =
        candidateRuntime === runtime &&
            candidateKey === key &&
            control.isOnManager(this, key) &&
            managedCapture === candidate &&
            native === environment.native &&
            if (cleanup) rollbackRequested && resourcesStep == Step.IN_FLIGHT else started && !rollbackRequested && resourcesStep == Step.NOT_ATTEMPTED

    fun isPendingDomain(
        domain: OwnedDomain,
        ref: AtomicReference<OwnedDomain?>,
    ): Boolean = control.isOnManager(this, key) && pendingDomain === domain && request.resourceRef === ref && reservedGeneration == domain.generation

    fun cleanForRelease(): Boolean = control.isOnManager(this, key) && waiter == Waiter.DELIVERED && !cleanupFailed && rulesetStep == Step.COMPLETE && resourcesStep == Step.COMPLETE

    fun cleanForAcknowledgment(): Boolean =
        Thread.holdsLock(gate) && Thread.currentThread() === waiterThread && waiter == Waiter.DELIVERED && !cleanupFailed && rulesetStep == Step.COMPLETE && resourcesStep == Step.COMPLETE

    fun canCommit(): Boolean = Thread.holdsLock(gate) && waiter != Waiter.ABANDONED

    fun markWaiter(delivered: Boolean) {
        check(Thread.currentThread() === waiterThread && runtime.matchesLegacyControl(key, control) && control.contextMatches(key, gate, manager, environment, effects))
        synchronized(gate) {
            check(waiter == Waiter.WAITING)
            waiter = if (delivered) Waiter.DELIVERED else Waiter.ABANDONED
            if (delivered) control.acknowledgeClean(this, key)
        }
    }

    fun failureObservation(): Throwable? = if (control.isCurrent(this, key)) failure else null

    fun retirementSnapshot(): DomainDrainSnapshot =
        synchronized(gate) {
            check(control.isCurrent(this, key))
            DomainDrainSnapshot(rulesetStep == Step.COMPLETE && resourcesStep == Step.COMPLETE, 0, 0, failure)
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record acquisition failure under gate before staged cleanup and reconciled rethrow.
    fun acquireAndCommit(): OwnedDomain {
        requireManager()
        synchronized(gate) {
            check(!started)
            started = true
        }
        try {
            control.retireStopped(this, key)
            claimLegacyOperation(this)
            if (request.definition.enforceLandlock) {
                prepareLocalCaptureIfUnclaimed(this)
                allocateAndPrepareLegacyLandlock(this)
            }
            check(!Thread.currentThread().isInterrupted) { "Domain preparation was cancelled" }
            return commitNewLegacyDomain(this)
        } catch (problem: Throwable) {
            synchronized(gate) {
                failure = problem
                initialFailure = problem
                rollbackRequested = true
            }
            cleanup()
            if (cleanForRelease()) control.releaseClean(this, key)
            throw checkNotNull(synchronized(gate) { failure })
        }
    }

    fun awaitCleanup(
        deadline: Deadline,
        permit: LegacyDrainPermit,
    ): Boolean {
        if (deadline.remainingNanos() == 0L || !control.boundaryQuiescent(this, key, permit)) return false
        val reservation = reserveSweep(control.drainEpoch(this, key, permit), permit) ?: return false
        return (!reservation.second || submitSweep(checkNotNull(reservation.first))) && awaitSweep(reservation.first, deadline) && settled()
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

    private fun submitSweep(task: FutureTask<Unit>): Boolean =
        try {
            manager.execute(task)
            true
        } catch (_: RejectedExecutionException) {
            synchronized(gate) { if (sweep === task) sweep = null }
            false
        }

    private fun awaitSweep(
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

    private fun settled(): Boolean =
        synchronized(gate) {
            control.isCurrent(this, key) &&
                rulesetStep != Step.NOT_ATTEMPTED &&
                rulesetStep != Step.IN_FLIGHT &&
                (rulesetStep == Step.UNKNOWN || (resourcesStep != Step.NOT_ATTEMPTED && resourcesStep != Step.IN_FLIGHT))
        }

    private fun reserveCleanup(ruleset: Boolean): Boolean =
        synchronized(gate) {
            check(rollbackRequested)
            val ready = !historyBlocked && rawCleanupFailure == null && rawProofFailure == null && rawMetadataFailure == null
            val allowed = if (ruleset) {
                rulesetStep == Step.NOT_ATTEMPTED && (initialCleanup || sweep != null)
            } else {
                rulesetStep == Step.COMPLETE && resourcesStep == Step.NOT_ATTEMPTED
            }
            if (ready && allowed) {
                if (ruleset) {
                    rulesetStep = Step.IN_FLIGHT
                    initialCleanup = false
                } else {
                    resourcesStep = Step.IN_FLIGHT
                }
                true
            } else {
                false
            }
        }

    private fun updateCleanup(
        ruleset: Boolean,
        disposition: Step,
        problem: Throwable?,
        metadata: Boolean,
    ) = synchronized(gate) {
        if (problem != null) {
            if (metadata) {
                rawMetadataFailure = problem
            } else {
                rawCleanupFailure = problem
                cleanupFailed = true
            }
        }
        if (metadata) historyBlocked = true
        if (ruleset) rulesetStep = disposition else resourcesStep = disposition
    }

    private fun reconcileFailure(
        next: Throwable?,
        ruleset: Boolean,
        retryPending: Boolean,
    ): Boolean {
        if (next == null) {
            synchronized(gate) {
                if (!historyBlocked) {
                    rawCleanupFailure = null
                    rawProofFailure = null
                    if (!ruleset && retryPending) resourcesStep = Step.NOT_ATTEMPTED
                }
            }
            return true
        }
        val previous = synchronized(gate) { failure }
        synchronized(gate) { failure = CleanupDecisions.selectPrimaryFailure(previous, next) }
        val merged = CleanupFailures.merge(previous, next)
        val represented = CleanupDecisions.isFailureRepresented(previous, next, merged)
        if (!represented) updateCleanup(ruleset, Step.UNKNOWN, null, true)
        return represented
    }

    private fun beforeCleanupDispatch(ruleset: Boolean) {
        val direct = request.operation?.isDirectResult() == true
        if (ruleset) {
            if (claimed && direct) checkNotNull(request.operation).awaitDirectValidators(DirectClaimAction.ROLLBACK_RULESET)
            if (hasRuleset) effects.beforeRollbackDispatch()
        } else {
            if (!claimed && localResources == null && managedCapture != null) effects.beforeRollbackDispatch()
            if (claimed && direct) checkNotNull(request.operation).requireDirectRetirementReady(DirectClaimAction.ROLLBACK_RULESET)
        }
    }

    private fun dispatchCleanup(ruleset: Boolean) {
        val operation = request.operation
        if (ruleset) {
            if (claimed && operation?.isDirectResult() == true) landlock?.closeDirect(DirectClaimAction.ROLLBACK_RULESET) else landlock?.closeOwnedRuleset()
            return
        }
        if (claimed) {
            if (operation?.isDirectResult() == true) operation.retireDirect(DirectClaimAction.ROLLBACK_RULESET) else operation?.retire()
            return
        }
        val resources = localResources
        if (resources != null) resources.close() else managedCapture?.closeOwned()
    }

    private object CleanupDecisions {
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
        requireManager()
        val first = runCleanupStage(true)
        val second = runCleanupStage(false)
        if (first != null) throw first
        if (second != null) throw second
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Isolate per-stage cleanup/proof/metadata failures so sibling stages finish before rethrowing Errors.
    private fun runCleanupStage(ruleset: Boolean): Error? {
        if (!reserveCleanup(ruleset)) return null
        var dispatched = false
        var problem: Throwable? = null
        var directPending = false
        try {
            beforeCleanupDispatch(ruleset)
            dispatched = true
            dispatchCleanup(ruleset)
            updateCleanup(ruleset, Step.COMPLETE, null, false)
        } catch (pending: DirectPendingException) {
            updateCleanup(ruleset, CleanupDecisions.failedStep(dispatched), pending, false)
            problem = pending
            directPending = !ruleset
        } catch (other: Throwable) {
            updateCleanup(ruleset, CleanupDecisions.failedStep(dispatched), other, false)
            problem = other
        }
        val recordedProblem = problem ?: return null
        var retainedPending = false
        var proofFailure: Throwable? = null
        try {
            if (CleanupDecisions.proofRequired(directPending, dispatched)) retainedPending = request.operation?.directRetirementPending() == true
        } catch (proof: Throwable) {
            synchronized(gate) { rawProofFailure = proof }
            proofFailure = proof
        }
        var fatal = CleanupDecisions.firstFatal(synchronized(gate) { failure }, recordedProblem, proofFailure)
        try {
            if (reconcileFailure(recordedProblem, ruleset, false) && proofFailure != null) reconcileFailure(proofFailure, ruleset, false)
            reconcileFailure(null, ruleset, CleanupDecisions.retryPending(directPending, dispatched, retainedPending, proofFailure))
        } catch (metadata: Throwable) {
            updateCleanup(ruleset, Step.UNKNOWN, metadata, true)
            fatal = fatal ?: metadata as? Error
        }
        return fatal
    }
}

private fun claimLegacyOperation(acquisition: LegacyAcquisition) {
    val operation = acquisition.request.operation ?: return
    val reviewed = checkNotNull(acquisition.request.artifact)
    if (operation.isDirectResult()) {
        val abi = acquisition.environment.platform.capabilities.matrix.landlockAbiVersion
        val permit = DirectClaimPermit(acquisition.runtime, acquisition, operation, acquisition.environment, abi, acquisition.gate)
        synchronized(acquisition.gate) {
            check(acquisition.directPermit == null)
            acquisition.directPermit = permit
        }
        operation.claimDirect(
            acquisition.runtime,
            permit,
            reviewed.binding,
            reviewed.document.policy as CanonicalPolicyArtifact.Worker,
            acquisition.environment.native,
            abi,
        )
    } else {
        operation.claim(
            reviewed.binding,
            reviewed.document.policy as CanonicalPolicyArtifact.Worker,
            acquisition.environment.native,
            acquisition.environment.platform.capabilities.matrix.landlockAbiVersion,
        )
    }
    acquisition.claimed = true
}

private fun prepareLocalCaptureIfUnclaimed(acquisition: LegacyAcquisition) {
    if (acquisition.request.operation != null) return
    val capture = PreparedResourceSet.ManagedCapture(
        acquisition.runtime,
        acquisition.key,
        acquisition,
        acquisition.request.definition,
        acquisition.environment.native,
        acquisition.effects.afterPathStore,
    )
    synchronized(acquisition.gate) { acquisition.managedCapture = capture }
    val resources = capture.capture()
    synchronized(acquisition.gate) {
        acquisition.localResources = resources
        acquisition.managedCapture = null
    }
}

private fun allocateAndPrepareLegacyLandlock(acquisition: LegacyAcquisition) {
    val operation = acquisition.request.operation
    acquisition.landlock = when {
        operation == null -> PreparedLandlock.allocateOwnedAcquisition(checkNotNull(acquisition.localResources), acquisition.environment)
        operation.isDirectResult() -> operation.allocateDirectLandlock(acquisition.runtime, checkNotNull(acquisition.directPermit), acquisition.environment)
        else -> PreparedLandlock.allocateOwnedAcquisition(operation, acquisition.environment)
    }
    if (operation?.isDirectResult() == true) {
        checkNotNull(acquisition.landlock).prepareDirect()
    } else {
        val afterStore: () -> Unit = {
            acquisition.hasRuleset = true
            acquisition.effects.afterTypedStore()
        }
        PreparedLandlock.prepareOwnedAcquisitionWithPostStore(
            acquisition.request.definition,
            acquisition.environment,
            checkNotNull(acquisition.landlock),
            afterStore,
        )
    }
}

private fun commitNewLegacyDomain(acquisition: LegacyAcquisition): OwnedDomain {
    acquisition.reservedGeneration = acquisition.control.nextGeneration(acquisition, acquisition.key)
    acquisition.effects.afterGenerationReserved()
    val domain =
        OwnedDomain(
            acquisition.reservedGeneration,
            acquisition.request.limits,
            acquisition.request.definition,
            acquisition.environment,
            acquisition.landlock,
            acquisition.request.operation,
            "${acquisition.request.namePrefix}${acquisition.reservedGeneration}-",
            acquisition.request.frozenScoping,
            acquisition.request.confined,
        )
    acquisition.pendingDomain = domain
    acquisition.control.commitDomain(acquisition, acquisition.key, domain, acquisition.request.resourceRef)
    return domain
}
