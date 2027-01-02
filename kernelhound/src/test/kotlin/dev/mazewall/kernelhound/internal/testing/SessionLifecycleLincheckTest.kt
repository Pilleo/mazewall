package dev.mazewall.kernelhound.internal.testing

import org.jetbrains.lincheck.datastructures.BooleanGen
import org.jetbrains.lincheck.datastructures.LongGen
import org.jetbrains.lincheck.datastructures.ModelCheckingOptions
import org.jetbrains.lincheck.datastructures.Operation
import org.jetbrains.lincheck.datastructures.Param
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicReference

/**
 * Lincheck model-checking tests verifying linearizability and deadlock freedom of
 * [SessionLifecycleMachine] driven via a single-reference CAS loop.
 */
@Param(name = "threadId", gen = LongGen::class, conf = "1:2")
@Param(name = "attemptId", gen = LongGen::class, conf = "1:2")
@Param(name = "onlyIfStarted", gen = BooleanGen::class)
class SessionLifecycleLincheckTest {
    private val stateRef = AtomicReference<SessionLifecycleState>(SessionLifecycleState.Idle)

    @Operation
    fun onStartRequested(
        @Param(name = "threadId") threadId: Long,
        @Param(name = "attemptId") nextAttemptId: Long,
    ): String {
        val decision =
            casTransition { current ->
                SessionLifecycleMachine.onStartRequested(current, threadId, nextAttemptId)
            }
        return when (decision) {
            is SessionStartDecision.Launch -> "Launch(${decision.attemptId})"
            is SessionStartDecision.Join -> "Join(${decision.attemptId})"
            SessionStartDecision.UseExisting -> "UseExisting"
            is SessionStartDecision.Rejected -> "Rejected"
        }
    }

    @Operation
    fun onStartupSucceeded(
        @Param(name = "attemptId") attemptId: Long,
    ): String {
        val decision =
            casTransition { current ->
                SessionLifecycleMachine.onStartupSucceeded(current, attemptId)
            }
        return when (decision) {
            SessionStartupCompleteDecision.Commit -> "Commit"
            SessionStartupCompleteDecision.Discard -> "Discard"
        }
    }

    @Operation
    fun onStartupFailed(
        @Param(name = "attemptId") attemptId: Long,
    ) {
        while (true) {
            val current = stateRef.get()
            val next = SessionLifecycleMachine.onStartupFailed(current, attemptId)
            if (next === current || stateRef.compareAndSet(current, next)) return
        }
    }

    @Operation
    fun onShutdownRequested(
        @Param(name = "threadId") threadId: Long,
        @Param(name = "onlyIfStarted") onlyIfStarted: Boolean,
    ): String {
        val decision =
            casTransition { current ->
                SessionLifecycleMachine.onShutdownRequested(current, threadId, onlyIfStarted)
            }
        return when (decision) {
            SessionShutdownDecision.NotStarted -> "NotStarted"
            is SessionShutdownDecision.Begin -> "Begin(${decision.hadSession},${decision.awaitInFlightStartup})"
            SessionShutdownDecision.SelfThreadNoOp -> "SelfThreadNoOp"
            SessionShutdownDecision.AwaitInProgress -> "AwaitInProgress"
            SessionShutdownDecision.AlreadyShutdown -> "AlreadyShutdown"
        }
    }

    @Operation
    fun onShutdownCompleted() {
        while (true) {
            val current = stateRef.get()
            val next = SessionLifecycleMachine.onShutdownCompleted(current)
            if (next === current || stateRef.compareAndSet(current, next)) return
        }
    }

    @Operation
    fun isTerminal(): Boolean = SessionLifecycleMachine.isTerminal(stateRef.get())

    private fun <D> casTransition(step: (SessionLifecycleState) -> SessionTransition<D>): D {
        while (true) {
            val current = stateRef.get()
            val transition = step(current)
            if (transition.state === current || stateRef.compareAndSet(current, transition.state)) {
                return transition.decision
            }
        }
    }

    @Test
    fun `SessionLifecycleMachine CAS transitions remain linearizable and deadlock-free`() {
        ModelCheckingOptions()
            .threads(2)
            .actorsPerThread(2)
            .actorsBefore(0)
            .actorsAfter(1)
            .iterations(25)
            .invocationsPerIteration(50)
            .check(this::class)
    }
}
