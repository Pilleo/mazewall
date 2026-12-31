package dev.mazewall.portal.internal
import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.platform.fd.CleanupFailures
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage

internal class OwnedPortalInvocation<T>(
    private val owner: PortalOperationOwner,
    private val retirement: PortalInvocationRetirement,
    private var action: Callable<T>? = null,
) : Runnable,
    InvocationHandle<T> {
    private sealed class State(
        val phase: PortalInvocationPhase,
    ) {
        data object Queued : State(PortalInvocationPhase.QUEUED)

        data class Running(
            val worker: Thread,
        ) : State(PortalInvocationPhase.RUNNING)

        data object Retiring : State(PortalInvocationPhase.RETIRING)

        data object Ended : State(PortalInvocationPhase.ENDED)
    }

    private val lock = Any()
    private var state: State = State.Queued
    private val delivered = CompletableFuture<T>()
    private val ended = CompletableFuture<ExecutionEnd>()
    private val resultView = delivered.minimalCompletionStage()
    private val endView = ended.minimalCompletionStage()

    override fun result(): CompletionStage<T> = resultView

    override fun executionEnd(): CompletionStage<ExecutionEnd> = endView

    fun isEnded(): Boolean = synchronized(lock) { state == State.Ended }

    fun setSnapshot(task: Callable<T>) {
        check(action == null)
        action = task
    }

    override fun requestCancellation(): CancellationDisposition {
        val queued = synchronized(lock) {
            when (val current = state) {
                State.Ended -> return if (ended.isDone) CancellationDisposition.ALREADY_ENDED else CancellationDisposition.REQUESTED
                State.Queued -> {
                    transition(PortalInvocationEvent.CANCEL, State.Ended)
                    true
                }
                is State.Running -> {
                    current.worker.interrupt()
                    false
                }
                State.Retiring -> false
            }
        }
        val failure = CancellationException("Portal invocation cancellation requested")
        owner.recordCancellation()
        if (queued) finishNotStarted(failure) else deliverFailure(failure)
        return CancellationDisposition.REQUESTED
    }

    fun reject(failure: Throwable) {
        val rejected = synchronized(lock) {
            if (state != State.Queued) {
                false
            } else {
                transition(PortalInvocationEvent.CANCEL, State.Ended)
                true
            }
        }
        if (rejected) finishNotStarted(failure)
    }

    /** Called with the invocation lock held. */
    private fun transition(
        event: PortalInvocationEvent,
        next: State,
    ) {
        check(PortalInvocationLifecycle.evaluate(state.phase, event) == next.phase)
        state = next
    }

    private fun finishNotStarted(failure: Throwable) {
        action = null
        owner.finished(this) { cleanup ->
            publishEnd(ExecutionEnd.NotStarted(cleanup?.let { CleanupFailures.merge(failure, it) } ?: failure))
        }
        deliverFailure(failure)
    }

    private fun deliverFailure(failure: Throwable) {
        if (delivered.completeExceptionally(failure)) owner.recordDelivery()
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [worker-boundary] Capture every mapping Throwable (incl. Error) to deliver on CompletableFuture and still retire.
    override fun run() {
        val body = synchronized(lock) {
            if (state != State.Queued) return
            transition(PortalInvocationEvent.START, State.Running(Thread.currentThread()))
            checkNotNull(action).also { action = null }
        }
        var failure: Throwable? = null
        try {
            check(retirement.deadline.remainingMillis() > 0) { "Portal operation expired before mapping began" }
            val value = retirement.run(body)
            retirement.failure?.let { throw it }
            check(retirement.started) { "Portal operation mapping returned without invoking its prepared worker" }
            if (delivered.complete(value)) owner.recordDelivery()
        } catch (bodyFailure: Error) {
            failure = recordBodyFailure(bodyFailure)
            throw bodyFailure
        } catch (bodyFailure: Exception) {
            failure = recordBodyFailure(bodyFailure)
        } finally {
            synchronized(lock) {
                transition(PortalInvocationEvent.BODY_ENDED, State.Retiring)
            }
            // Clear a cancellation interrupt from the mapping body so retirement waits for physical worker teardown;
            // State.Retiring ignores further cancellation interrupts, while a fresh interrupt during awaitRetirement still breaks out.
            Thread.interrupted()
            retirement.awaitRetirement()?.let { cleanup ->
                failure = CleanupFailures.merge(failure, cleanup)
            }
            synchronized(lock) { transition(PortalInvocationEvent.RETIREMENT_ENDED, State.Ended) }
            Thread.interrupted()
            owner.finished(this) { cleanup ->
                val finalFailure = cleanup?.let { next -> failure?.let { CleanupFailures.merge(it, next) } ?: next } ?: failure
                publishEnd(if (retirement.started) ExecutionEnd.Finished(finalFailure) else ExecutionEnd.NotStarted(checkNotNull(finalFailure)))
            }
        }
    }

    private fun recordBodyFailure(bodyFailure: Throwable): Throwable {
        val terminal = retirement.failure?.let { CleanupFailures.merge(bodyFailure, it) } ?: bodyFailure
        deliverFailure(terminal)
        return terminal
    }

    private fun publishEnd(outcome: ExecutionEnd) {
        if (ended.complete(outcome)) owner.recordEnd()
    }
}
