package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.execution.CancellationDisposition
import io.mazewall.enforcer.api.execution.ExecutionEnd
import io.mazewall.enforcer.api.execution.InvocationContextSnapshot
import io.mazewall.enforcer.api.execution.InvocationEvidence
import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.enforcer.internal.containmentFailureForCaller
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.ResourceRetirement
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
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
            val receipt: io.mazewall.platform.engine.TaskBeginReceipt,
        ) : LiveTaskLease

        class Active(
            val receipt: io.mazewall.platform.engine.TaskBeginReceipt,
            val lease: io.mazewall.platform.engine.TaskLease,
        ) : LiveTaskLease

        class Ended(
            val receipt: io.mazewall.platform.engine.TaskBeginReceipt?,
            val lease: io.mazewall.platform.engine.TaskLease?,
            val outcome: io.mazewall.platform.engine.LiveCompletion?,
        ) : LiveTaskLease
    }

    private val lock = Any()
    private var phase: Phase = Phase.Queued
    private val delivered = CompletableFuture<T>()
    private val ended = CompletableFuture<ExecutionEnd>()
    private val resultView = delivered.minimalCompletionStage()
    private val endView = ended.minimalCompletionStage()
    private val observedFailure = AtomicReference<Throwable?>()
    private var liveTaskLease: LiveTaskLease = LiveTaskLease.None
    internal val taskReceipt: io.mazewall.platform.engine.TaskBeginReceipt?
        get() =
            when (val current = liveTaskLease) {
                LiveTaskLease.None -> null
                is LiveTaskLease.PendingBegin -> current.receipt
                is LiveTaskLease.Active -> current.receipt
                is LiveTaskLease.Ended -> current.receipt
            }
    internal val taskEnd: io.mazewall.platform.engine.LiveCompletion?
        get() = (liveTaskLease as? LiveTaskLease.Ended)?.outcome
    private val liveRunState = if (owner.scoping is FrozenStackScoping.Live) LiveRunState() else null
    private val liveCancellationFailure = if (liveRunState != null) CancellationException("Owned invocation cancellation requested") else null

    fun recordObservedFailure(failure: Throwable) {
        observedFailure.compareAndSet(null, failure)
    }

    internal fun retainInlineFatal(failure: Error) {
        val primary = observedFailure.updateAndGet { CleanupFailures.merge(it, failure) }
        owner.fail(checkNotNull(primary))
    }

    internal fun refuseUnhealthyInstallation() {
        owner.blockedEntryFailure()?.let { throw it }
        val unhealthy = io.mazewall.enforcer.internal.supervisor.SupervisorInstaller
            .installationHealthFailure() ?: return
        val refusal = IllegalStateException("Permanent supervisor installation failed or retired; use a new platform thread", unhealthy)
        observedFailure.updateAndGet { CleanupFailures.merge(it, refusal) }
        owner.fail(unhealthy)
        throw refusal
    }

    private fun contextFailed(failure: Throwable) {
        val primary = observedFailure.updateAndGet {
            CleanupFailures.merge(it, failure)
        }
        owner.fail(checkNotNull(primary))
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
        var restorationFailure: Throwable? = null
        val outcome = try {
            Result.success(body.call())
        } catch (bodyFailure: Throwable) {
            Result.failure<R>(bodyFailure)
        } finally {
            try {
                restoration.close()
            } catch (cleanup: Throwable) {
                restorationFailure = cleanup
            }
        }
        val primary = outcome.exceptionOrNull()
        val failure = restorationFailure?.let {
            CleanupFailures.merge(primary, it)
        } ?: primary
        if (restorationFailure != null || failure is Error) contextFailed(checkNotNull(failure))
        if (failure != null) throw failure
        return outcome.getOrThrow()
    }

    fun evidence(): InvocationEvidence = InvocationEvidence(owner.generation, observedFailure.get())

    override fun result(): CompletionStage<T> = resultView

    override fun executionEnd(): CompletionStage<ExecutionEnd> = endView

    internal fun belongsTo(domain: OwnedDomain): Boolean = owner === domain

    /** Called only on the original worker; these fields are worker-owned. */
    internal fun retainsLiveLease(lease: io.mazewall.platform.engine.TaskLease): Boolean {
        val current = liveTaskLease
        return current is LiveTaskLease.Active && current.lease === lease && RuntimeWorkerContext.liveWorker === lease.worker
    }

    override fun requestCancellation(): CancellationDisposition {
        if (liveRunState != null) return requestLiveCancellation()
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

    internal fun isRunningOn(thread: Thread): Boolean =
        synchronized(lock) {
            val current = phase
            current is Phase.Running && current.worker === thread
        }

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

    private fun finishNotStarted(failure: Throwable) {
        owner.finished(this, removeQueued = true)
        try {
            deliverFailure(failure)
        } finally {
            if (ended.complete(ExecutionEnd.NotStarted(failure))) owner.invocationMetrics.recordEnd()
        }
    }

    private fun deliverFailure(failure: Throwable) {
        if (delivered.completeExceptionally(failure)) owner.invocationMetrics.recordDelivery()
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Classify body Throwables, quarantine/rethrow only Errors, and always complete executionEnd.
    override fun run() {
        val liveState = liveRunState
        synchronized(lock) {
            if (phase == Phase.Ended) return
            check(phase == Phase.Queued)
            phase = Phase.Running(Thread.currentThread())
        }
        if (liveState != null) {
            runLive(liveState)
            return
        }
        var failure: Throwable? = null
        try {
            refuseUnhealthyInstallation()
            val value = RuntimeWorkerContext.withInvocation(this) { action.call() }
            observedFailure.get()?.let { throw it }
            if (delivered.complete(value)) owner.invocationMetrics.recordDelivery()
        } catch (bodyFailure: Throwable) {
            failure = containmentFailureForCaller(
                CleanupFailures.merge(observedFailure.get(), bodyFailure),
            )
            if (failure is Error) owner.fail(failure)
            deliverFailure(failure)
        } finally {
            synchronized(lock) {
                phase = Phase.Ended
            }
            Thread.interrupted()
            owner.finished(this)
            if (ended.complete(ExecutionEnd.Finished(failure))) owner.invocationMetrics.recordEnd()
        }
        if (failure is Error) throw failure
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
        } catch (problem: Throwable) {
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
    private fun beginLiveTask(state: LiveRunState): io.mazewall.platform.engine.TaskLease {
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
            is io.mazewall.platform.engine.LiveSetup.Ready -> result.value
            is io.mazewall.platform.engine.LiveSetup.Refused -> recoverFailedLiveBegin(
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
    private fun deliverLiveTask(state: LiveRunState, lease: io.mazewall.platform.engine.TaskLease) {
        var contextFailure: Throwable? = null
        var invocationEntered = false
        var liveTaskEntered = false
        try {
            RuntimeWorkerContext.enterInvocation(this)
            invocationEntered = true
            RuntimeWorkerContext.enterLiveTask(lease)
            liveTaskEntered = true
            runLiveBody(state)
        } catch (problem: Throwable) {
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
            if (delivered.complete(value)) owner.invocationMetrics.recordDelivery()
        } catch (bodyFailure: Throwable) {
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

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Guarantee at-most-once endLiveTask and merge ending failure into priorFailure.
    private fun endActiveLiveTaskOnce(
        state: LiveRunState,
        priorFailure: Throwable?,
    ): Throwable? {
        val active = liveTaskLease as? LiveTaskLease.Active ?: return priorFailure
        return try {
            endLiveTask(checkNotNull(state.slot), active.lease)
            priorFailure
        } catch (ending: Throwable) {
            if (wasInterrupted(ending)) state.interrupted = true
            CleanupFailures.merge(priorFailure, ending)
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Fold quarantine failure into LiveRunState; defer interrupt restore to finishLiveTask.
    private fun quarantineLive(state: LiveRunState) {
        if (state.quarantined) return
        state.quarantined = true
        try {
            owner.fail(checkNotNull(state.failure))
        } catch (cleanup: Throwable) {
            if (wasInterrupted(cleanup)) state.interrupted = true
            state.failure = CleanupFailures.merge(state.failure, cleanup)
        }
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
            if (ended.complete(ExecutionEnd.Finished(state.failure))) owner.invocationMetrics.recordEnd()
        } finally {
            if (state.interrupted) Thread.currentThread().interrupt()
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Recover/end attached TaskLease after failed beginCurrent preserving original/Error precedence.
    private fun recoverFailedLiveBegin(
        slot: LiveWorkerSlot,
        worker: io.mazewall.platform.engine.WorkerOwner,
        receipt: io.mazewall.platform.engine.TaskBeginReceipt,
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
        if (recovered is io.mazewall.platform.engine.LiveSetup.Ready) {
            if (recovered.value.worker === worker) {
                liveTaskLease = LiveTaskLease.Active(receipt, recovered.value)
                try {
                    owner.liveTaskAdmission.registerLiveCleanup(slot, this, recovered.value)
                    endLiveTask(slot, recovered.value)
                } catch (ending: Throwable) {
                    restoreLiveInterrupt(ending)
                    failure = CleanupFailures.merge(original, ending)
                }
            }
        }
        throw failure
    }

    internal fun endLiveTask(
        slot: LiveWorkerSlot,
        lease: io.mazewall.platform.engine.TaskLease,
    ) {
        val current = liveTaskLease
        check(current is LiveTaskLease.Active && current.lease === lease)
        owner.liveTaskAdmission.revokeLiveTask(slot, this, lease)
        liveTaskLease = LiveTaskLease.Ended(current.receipt, current.lease, outcome = null)
        val outcome = lease.worker.owner.capability
            .endCurrent(lease)
        liveTaskLease = LiveTaskLease.Ended(current.receipt, current.lease, outcome)
        when (outcome) {
            io.mazewall.platform.engine.LiveCompletion.Complete -> {
                slot.complete(this)
                liveTaskLease = LiveTaskLease.Ended(null, null, outcome)
            }
            is io.mazewall.platform.engine.LiveCompletion.Pending -> {
                owner.closeLiveAdmission()
                throw LiveTaskEndPending(outcome)
            }
            is io.mazewall.platform.engine.LiveCompletion.Refused -> {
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

/** Pending is a retained native observation, not a native failure. */
private class LiveTaskEndPending(
    val observation: io.mazewall.platform.engine.LiveCompletion.Pending,
) : IllegalStateException("Live task end remains pending: ${observation.reason}")
