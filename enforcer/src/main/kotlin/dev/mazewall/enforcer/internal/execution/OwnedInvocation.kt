package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.InvocationContextSnapshot
import dev.mazewall.enforcer.api.execution.InvocationEvidence
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.enforcer.internal.containmentFailureForCaller
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.ResourceRetirement
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** One admission lease; cancellation cannot release a running body's physical lifetime. */
internal class OwnedInvocation<T>(
    private val owner: OwnedDomain,
    private val action: Callable<T>,
    private val cancellationPermit: LiveCancellationPermit,
) : Runnable,
    InvocationHandle<T> {
    private sealed interface Phase {
        data object Queued : Phase

        data class Running(
            val worker: Thread,
        ) : Phase

        data object Ended : Phase
    }

    internal sealed interface LiveCancellation {
        data object NotStarted : LiveCancellation

        data class Running(
            val worker: Thread,
        ) : LiveCancellation

        data object Ended : LiveCancellation
    }

    private sealed interface LiveTaskLease {
        object None : LiveTaskLease

        class PendingBegin(
            val receipt: dev.mazewall.platform.engine.TaskBeginReceipt,
        ) : LiveTaskLease

        class Active(
            val receipt: dev.mazewall.platform.engine.TaskBeginReceipt,
            val lease: dev.mazewall.platform.engine.TaskLease,
        ) : LiveTaskLease

        class Ended(
            val receipt: dev.mazewall.platform.engine.TaskBeginReceipt?,
            val lease: dev.mazewall.platform.engine.TaskLease?,
            val outcome: dev.mazewall.platform.engine.LiveCompletion?,
        ) : LiveTaskLease
    }

    private val lock = Any()
    private var phase: Phase = Phase.Queued
    private val delivered = CompletableFuture<T>()
    private val ended = CompletableFuture<ExecutionEnd>()
    private val deliveryClaimed = AtomicBoolean(false)
    private val endClaimed = AtomicBoolean(false)
    private val resultView = delivered.minimalCompletionStage()
    private val endView = ended.minimalCompletionStage()
    private val observedFailure = AtomicReference<Throwable?>()
    private val failureLock = Any()
    private var liveTaskLease: LiveTaskLease = LiveTaskLease.None
    internal val taskReceipt: dev.mazewall.platform.engine.TaskBeginReceipt?
        get() =
            when (val current = liveTaskLease) {
                LiveTaskLease.None -> null
                is LiveTaskLease.PendingBegin -> current.receipt
                is LiveTaskLease.Active -> current.receipt
                is LiveTaskLease.Ended -> current.receipt
            }
    internal val taskEnd: dev.mazewall.platform.engine.LiveCompletion?
        get() = (liveTaskLease as? LiveTaskLease.Ended)?.outcome
    private val isLive = owner.scoping is FrozenStackScoping.Live
    private val liveCancellationFailure = if (isLive) CancellationException("Owned invocation cancellation requested") else null

    private fun mergeObservedFailure(failure: Throwable): Throwable =
        synchronized(failureLock) {
            val merged = CleanupFailures.merge(observedFailure.get(), failure)
            observedFailure.set(merged)
            merged
        }

    fun recordObservedFailure(failure: Throwable) {
        synchronized(failureLock) {
            if (observedFailure.get() == null) {
                observedFailure.set(failure)
            }
        }
    }

    internal fun retainInlineFatal(failure: Error) {
        val primary = mergeObservedFailure(failure)
        owner.fail(primary)
    }

    internal fun refuseUnhealthyInstallation() {
        owner.blockedEntryFailure()?.let { throw it }
        val unhealthy = dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
            .installationHealthFailure() ?: return
        val refusal = IllegalStateException("Permanent supervisor installation failed or retired; use a new platform thread", unhealthy)
        val _ = mergeObservedFailure(refusal)
        owner.fail(unhealthy)
        throw refusal
    }

    private fun contextFailed(failure: Throwable) {
        val primary = mergeObservedFailure(failure)
        owner.fail(primary)
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Quarantine on apply/restore failure or Error; leave ordinary body exceptions unquarantined.
    fun <R> withContext(
        snapshot: InvocationContextSnapshot,
        body: Callable<R>,
    ): R {
        val restoration = try {
            snapshot.apply()
        } catch (applicationFailure: Throwable) {
            contextFailed(applicationFailure)
            throw applicationFailure
        }
        var bodyResult: Result<R>? = null
        var restorationFailure: Throwable? = null
        try {
            val capturedFailure =
                dev.mazewall.platform.fd.FailureBoundary.captureThrowable {
                    bodyResult = Result.success(body.call())
                }
            if (capturedFailure != null) bodyResult = Result.failure(capturedFailure)
        } finally {
            restorationFailure = dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable { restoration.close() }
        }
        val outcome = checkNotNull(bodyResult)
        val settlement = InvocationSettlement.resolve(
            bodyFailure = outcome.exceptionOrNull(),
            restorationFailure = restorationFailure,
        )
        val failure = settlement.failure
        if (settlement.quarantine) contextFailed(checkNotNull(failure))
        if (failure != null) throw failure
        return outcome.getOrThrow()
    }

    fun evidence(): InvocationEvidence = InvocationEvidence(owner.generation, observedFailure.get())

    override fun result(): CompletionStage<T> = resultView

    override fun executionEnd(): CompletionStage<ExecutionEnd> = endView

    internal fun belongsTo(domain: OwnedDomain): Boolean = owner === domain

    /** Called only on the original worker; these fields are worker-owned. */
    internal fun retainsLiveLease(lease: dev.mazewall.platform.engine.TaskLease): Boolean {
        val current = liveTaskLease
        return current is LiveTaskLease.Active && current.lease === lease && RuntimeWorkerContext.liveWorker === lease.worker
    }

    override fun requestCancellation(): CancellationDisposition {
        if (isLive) return requestLiveCancellation()
        val neverStarted = synchronized(lock) {
            when (val current = phase) {
                Phase.Ended -> return CancellationDisposition.ALREADY_ENDED
                Phase.Queued -> {
                    phase = Phase.Ended
                    true
                }
                is Phase.Running -> {
                    current.worker.interrupt()
                    false
                }
            }
        }
        val failure = CancellationException("Owned invocation cancellation requested")
        owner.invocationMetrics.recordCancellation()
        if (neverStarted) finishNotStarted(failure) else deliverFailure(failure)
        return CancellationDisposition.REQUESTED
    }

    internal fun markLiveCancellation(permit: LiveCancellationPermit): LiveCancellation =
        synchronized(lock) {
            check(permit === cancellationPermit) { "Live cancellation permit does not match" }
            when (val current = phase) {
                Phase.Ended -> LiveCancellation.Ended
                Phase.Queued -> {
                    phase = Phase.Ended
                    LiveCancellation.NotStarted
                }
                is Phase.Running -> LiveCancellation.Running(current.worker)
            }
        }

    private fun requestLiveCancellation(): CancellationDisposition =
        when (val transition = owner.cancelLiveInvocation(this, cancellationPermit)) {
            LiveCancellation.Ended -> CancellationDisposition.ALREADY_ENDED
            is LiveCancellation.Running -> {
                val cleanup = ResourceRetirement()
                cleanup.attempt { transition.worker.interrupt() }
                owner.invocationMetrics.recordCancellation()
                cleanup.attempt { owner.closeLiveAdmission() }
                cleanup.attempt { deliverFailure(checkNotNull(liveCancellationFailure)) }
                cleanup.finish()
                CancellationDisposition.REQUESTED
            }
            LiveCancellation.NotStarted -> {
                val cleanup = ResourceRetirement()
                owner.invocationMetrics.recordCancellation()
                cleanup.attempt { owner.closeLiveAdmission() }
                cleanup.attempt { finishNotStarted(checkNotNull(liveCancellationFailure)) }
                cleanup.finish()
                CancellationDisposition.REQUESTED
            }
        }

    internal fun isRunning(): Boolean = synchronized(lock) { phase is Phase.Running }

    fun generationFailed(failure: Throwable) {
        val neverStarted = synchronized(lock) {
            when (val current = phase) {
                Phase.Ended -> return
                Phase.Queued -> {
                    phase = Phase.Ended
                    true
                }
                is Phase.Running -> {
                    // The originating body retains canonical classification/delivery after its context cleanup.
                    if (current.worker === Thread.currentThread()) return
                    // An outside failure must not cut a held body. A sibling worker still interrupts the other.
                    if (owner.ownsThread(Thread.currentThread())) current.worker.interrupt()
                    return
                }
            }
        }
        if (neverStarted) finishNotStarted(failure) else deliverFailure(failure)
    }

    private fun completeDelivery(value: T) {
        if (deliveryClaimed.compareAndSet(false, true)) {
            owner.invocationMetrics.recordDelivery()
            delivered.complete(value)
        }
    }

    private fun completeEnd(end: ExecutionEnd) {
        if (endClaimed.compareAndSet(false, true)) {
            owner.invocationMetrics.recordEnd()
            ended.complete(end)
        }
    }

    private fun finishNotStarted(failure: Throwable) {
        owner.finished(this, removeQueued = true)
        try {
            deliverFailure(failure)
        } finally {
            completeEnd(ExecutionEnd.NotStarted(failure))
        }
    }

    private fun deliverFailure(failure: Throwable) {
        if (deliveryClaimed.compareAndSet(false, true)) {
            owner.invocationMetrics.recordDelivery()
            delivered.completeExceptionally(failure)
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Classify body Throwables, quarantine/rethrow only Errors, and always complete executionEnd.
    override fun run() {
        synchronized(lock) {
            if (phase == Phase.Ended) return
            check(phase == Phase.Queued)
            phase = Phase.Running(Thread.currentThread())
        }
        if (isLive) {
            runLive(LiveRunState())
            return
        }
        var failure: Throwable? = null
        try {
            refuseUnhealthyInstallation()
            val value = RuntimeWorkerContext.withInvocation(this) { action.call() }
            observedFailure.get()?.let { throw it }
            completeDelivery(value)
        } catch (bodyFailure: Error) {
            failure = recordBodyOutcome(observedFailure.get(), bodyFailure, owner::fail, ::deliverFailure)
            throw bodyFailure
        } catch (bodyFailure: Exception) {
            failure = recordBodyOutcome(observedFailure.get(), bodyFailure, owner::fail, ::deliverFailure)
        } finally {
            synchronized(lock) {
                phase = Phase.Ended
            }
            Thread.interrupted()
            owner.finished(this)
            completeEnd(ExecutionEnd.Finished(failure))
        }
    }

    private class LiveRunState {
        var failure: Throwable? = null
        var interrupted = false
        var slot: LiveWorkerSlot? = null
        var quarantined = false
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Quarantine on live-task Throwable, guarantee one endLiveTask, and rethrow only Errors.
    private fun runLive(state: LiveRunState) {
        try {
            refuseUnhealthyInstallation()
            val lease = beginLiveTask(state)
            deliverLiveTask(state, lease)
        } catch (problem: Error) {
            if (wasInterrupted(problem)) state.interrupted = true
            state.failure = CleanupFailures.merge(state.failure, problem)
            quarantineLive(state)
            deliverFailure(checkNotNull(state.failure))
            throw problem
        } catch (problem: Exception) {
            if (wasInterrupted(problem)) state.interrupted = true
            state.failure = CleanupFailures.merge(state.failure, problem)
            quarantineLive(state)
            deliverFailure(checkNotNull(state.failure))
        } finally {
            state.failure = endActiveLiveTaskOnce(state, state.failure)
            finishLiveTask(state)
        }
        val failure = state.failure
        if (failure is Error) throw failure
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Recover/end any attached native lease on beginCurrent failure before rethrowing original.
    private fun beginLiveTask(state: LiveRunState): dev.mazewall.platform.engine.TaskLease {
        val slot = owner.liveTaskAdmission.claimLiveTask(this)
        state.slot = slot
        val workerOwner = checkNotNull(RuntimeWorkerContext.liveWorker)
        val receipt = workerOwner.owner.capability.prepareTaskReceipt(workerOwner)
        liveTaskLease = LiveTaskLease.PendingBegin(receipt)
        val result = try {
            workerOwner.owner.capability.beginCurrent(workerOwner, receipt)
        } catch (problem: Throwable) {
            recoverFailedLiveBegin(slot, workerOwner, receipt, problem)
        }
        val lease = when (result) {
            is dev.mazewall.platform.engine.LiveSetup.Ready -> result.value
            is dev.mazewall.platform.engine.LiveSetup.Refused -> recoverFailedLiveBegin(
                slot,
                workerOwner,
                receipt,
                IllegalStateException("Live task begin refused: ${result.failure}", result.failure.cause),
            )
        }
        check(lease.worker === workerOwner) { "Live task belongs to a different worker" }
        liveTaskLease = LiveTaskLease.Active(receipt, lease)
        owner.liveTaskAdmission.publishLiveTask(slot, this, lease)
        return lease
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Guarantee one endLiveTask on wrapper failure; defer interrupt restore to finishLiveTask.
    private fun deliverLiveTask(state: LiveRunState, lease: dev.mazewall.platform.engine.TaskLease) {
        var contextFailure: Throwable? = null
        var invocationEntered = false
        var liveTaskEntered = false
        try {
            RuntimeWorkerContext.enterInvocation(this)
            invocationEntered = true
            RuntimeWorkerContext.enterLiveTask(lease)
            liveTaskEntered = true
            runLiveBody(state)
        } catch (problem: Error) {
            contextFailure = problem
            throw problem
        } catch (problem: Exception) {
            contextFailure = problem
        } finally {
            if (liveTaskEntered) RuntimeWorkerContext.exitLiveTask()
            if (invocationEntered) RuntimeWorkerContext.exitInvocation()
            contextFailure = endActiveLiveTaskOnce(state, contextFailure)
        }
        contextFailure?.let { throw it }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Classify body Throwables, merge late observedFailure, and fold endLiveTask into LiveRunState.
    private fun runLiveBody(state: LiveRunState) {
        try {
            val value = action.call()
            observedFailure.get()?.let { throw it }
            completeDelivery(value)
        } catch (bodyFailure: Error) {
            if (wasInterrupted(bodyFailure)) state.interrupted = true
            state.failure = containmentFailureForCaller(CleanupFailures.merge(observedFailure.get(), bodyFailure))
            quarantineLive(state)
            deliverFailure(checkNotNull(state.failure))
            throw bodyFailure
        } catch (bodyFailure: Exception) {
            if (wasInterrupted(bodyFailure)) state.interrupted = true
            state.failure = containmentFailureForCaller(CleanupFailures.merge(observedFailure.get(), bodyFailure))
            if (state.failure is Error) quarantineLive(state)
            deliverFailure(checkNotNull(state.failure))
        } finally {
            observedFailure.get()?.let { late ->
                state.failure = containmentFailureForCaller(CleanupFailures.merge(state.failure, late))
            }
            state.failure = endActiveLiveTaskOnce(state, state.failure)
        }
    }

    private fun endActiveLiveTaskOnce(
        state: LiveRunState,
        priorFailure: Throwable?,
    ): Throwable? {
        val active = liveTaskLease as? LiveTaskLease.Active ?: return priorFailure
        val ending =
            dev.mazewall.platform.fd.FailureBoundary.captureThrowable {
                endLiveTask(checkNotNull(state.slot), active.lease)
            } ?: return priorFailure
        if (wasInterrupted(ending)) state.interrupted = true
        return CleanupFailures.merge(priorFailure, ending)
    }

    private fun quarantineLive(state: LiveRunState) {
        if (state.quarantined) return
        state.quarantined = true
        val cleanup =
            dev.mazewall.platform.fd.FailureBoundary.captureThrowable {
                owner.fail(checkNotNull(state.failure))
            } ?: return
        if (wasInterrupted(cleanup)) state.interrupted = true
        state.failure = CleanupFailures.merge(state.failure, cleanup)
    }

    private fun finishLiveTask(state: LiveRunState) {
        val failure = state.failure
        val slot = state.slot
        if (failure != null) {
            if (failure is Error || (slot != null && slot.activeTask === this)) quarantineLive(state)
        }
        synchronized(lock) {
            phase = Phase.Ended
        }
        state.interrupted = Thread.interrupted() || state.interrupted
        try {
            owner.finished(this)
            completeEnd(ExecutionEnd.Finished(state.failure))
        } finally {
            if (state.interrupted) Thread.currentThread().interrupt()
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Recover/end attached TaskLease after failed beginCurrent preserving original/Error precedence.
    private fun recoverFailedLiveBegin(
        slot: LiveWorkerSlot,
        worker: dev.mazewall.platform.engine.WorkerOwner,
        receipt: dev.mazewall.platform.engine.TaskBeginReceipt,
        original: Throwable,
    ): Nothing {
        var failure = original
        val recovered = try {
            worker.owner.capability.recoverTask(receipt)
        } catch (recovery: Throwable) {
            restoreLiveInterrupt(recovery)
            failure = CleanupFailures.merge(original, recovery)
            null
        }
        if (recovered is dev.mazewall.platform.engine.LiveSetup.Ready) {
            if (recovered.value.worker === worker) {
                liveTaskLease = LiveTaskLease.Active(receipt, recovered.value)
                try {
                    owner.liveTaskAdmission.registerLiveCleanup(slot, this, recovered.value)
                    endLiveTask(slot, recovered.value)
                } catch (ending: Error) {
                    restoreLiveInterrupt(ending)
                    failure = CleanupFailures.merge(original, ending)
                    throw failure
                } catch (ending: Exception) {
                    restoreLiveInterrupt(ending)
                    failure = CleanupFailures.merge(original, ending)
                }
            }
        }
        throw failure
    }

    internal fun endLiveTask(
        slot: LiveWorkerSlot,
        lease: dev.mazewall.platform.engine.TaskLease,
    ) {
        val current = liveTaskLease
        check(current is LiveTaskLease.Active && current.lease === lease)
        owner.liveTaskAdmission.revokeLiveTask(slot, this, lease)
        liveTaskLease = LiveTaskLease.Ended(current.receipt, current.lease, outcome = null)
        val outcome = lease.worker.owner.capability
            .endCurrent(lease)
        liveTaskLease = LiveTaskLease.Ended(current.receipt, current.lease, outcome)
        when (outcome) {
            dev.mazewall.platform.engine.LiveCompletion.Complete -> {
                slot.complete(this)
                liveTaskLease = LiveTaskLease.Ended(null, null, outcome)
            }
            is dev.mazewall.platform.engine.LiveCompletion.Pending -> {
                owner.closeLiveAdmission()
                throw LiveTaskEndPending(outcome)
            }
            is dev.mazewall.platform.engine.LiveCompletion.Refused -> {
                owner.closeLiveAdmission()
                throw IllegalStateException("Live task end refused: ${outcome.failure}", outcome.failure.cause)
            }
        }
    }
}

private fun wasInterrupted(failure: Throwable): Boolean = failure is InterruptedException

private fun restoreLiveInterrupt(failure: Throwable) {
    if (wasInterrupted(failure)) Thread.currentThread().interrupt()
}

/** Pure settlement decision for context-bridged invocation outcomes. */
internal object InvocationSettlement {
    data class Decision(
        val failure: Throwable?,
        val quarantine: Boolean,
    )

    fun resolve(
        bodyFailure: Throwable? = null,
        restorationFailure: Throwable? = null,
        observedFailure: Throwable? = null,
        applicationFailure: Throwable? = null,
    ): Decision {
        if (applicationFailure != null) {
            val merged = observedFailure?.let { CleanupFailures.merge(it, applicationFailure) } ?: applicationFailure
            return Decision(failure = merged, quarantine = true)
        }
        var merged = observedFailure
        if (bodyFailure != null) merged = CleanupFailures.merge(merged, bodyFailure)
        if (restorationFailure != null) merged = CleanupFailures.merge(merged, restorationFailure)
        val quarantine = restorationFailure != null || merged is Error
        return Decision(failure = merged, quarantine = quarantine)
    }
}

/** Pending is a retained native observation, not a native failure. */
private class LiveTaskEndPending(
    val observation: dev.mazewall.platform.engine.LiveCompletion.Pending,
) : IllegalStateException("Live task end remains pending: ${observation.reason}")

private fun recordBodyOutcome(
    observed: Throwable?,
    bodyFailure: Throwable,
    onFatal: (Error) -> Unit,
    deliver: (Throwable) -> Unit,
): Throwable {
    val merged = containmentFailureForCaller(CleanupFailures.merge(observed, bodyFailure))
    if (merged is Error) onFatal(merged)
    deliver(merged)
    return merged
}
