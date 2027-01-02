package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state machine governing `TestSupervisorDaemonMode`'s reactor lifecycle mode,
 * socket outbound enqueue contract, and `inFlight -> heldBarrier` ledger transition.
 */
internal sealed interface SupervisorReactorPhase {
    data class Active(
        val ruleMask: Int,
        val forwardFutex: Boolean,
    ) : SupervisorReactorPhase

    data object PassThrough : SupervisorReactorPhase

    data object DisconnectedPassThrough : SupervisorReactorPhase
}

internal sealed interface SupervisorEnqueueOutcome {
    data object Enqueued : SupervisorEnqueueOutcome

    data object RejectedSocketClosed : SupervisorEnqueueOutcome
}

internal sealed interface SupervisorHoldBarrierOutcome {
    data object Held : SupervisorHoldBarrierOutcome

    data object NotInFlight : SupervisorHoldBarrierOutcome
}

internal object SupervisorReactorMachine {
    fun initialPhase(): SupervisorReactorPhase = SupervisorReactorPhase.Active(ruleMask = 0, forwardFutex = false)

    fun ruleMaskOf(phase: SupervisorReactorPhase): Int =
        when (phase) {
            is SupervisorReactorPhase.Active -> phase.ruleMask
            SupervisorReactorPhase.PassThrough,
            SupervisorReactorPhase.DisconnectedPassThrough,
            -> 0
        }

    fun forwardFutexOf(phase: SupervisorReactorPhase): Boolean =
        when (phase) {
            is SupervisorReactorPhase.Active -> phase.forwardFutex
            SupervisorReactorPhase.PassThrough,
            SupervisorReactorPhase.DisconnectedPassThrough,
            -> false
        }

    fun isPassThrough(phase: SupervisorReactorPhase): Boolean =
        when (phase) {
            is SupervisorReactorPhase.Active -> false
            SupervisorReactorPhase.PassThrough,
            SupervisorReactorPhase.DisconnectedPassThrough,
            -> true
        }

    fun isSocketOpen(phase: SupervisorReactorPhase): Boolean =
        when (phase) {
            is SupervisorReactorPhase.Active,
            SupervisorReactorPhase.PassThrough,
            -> true
            SupervisorReactorPhase.DisconnectedPassThrough -> false
        }

    fun onSetMode(
        phase: SupervisorReactorPhase,
        ruleMask: Int,
        forwardFutex: Boolean,
    ): SupervisorReactorPhase =
        when (phase) {
            is SupervisorReactorPhase.Active -> SupervisorReactorPhase.Active(ruleMask = ruleMask, forwardFutex = forwardFutex)
            SupervisorReactorPhase.PassThrough,
            SupervisorReactorPhase.DisconnectedPassThrough,
            -> phase
        }

    fun onEnterPassThrough(phase: SupervisorReactorPhase): SupervisorReactorPhase =
        when (phase) {
            is SupervisorReactorPhase.Active,
            SupervisorReactorPhase.PassThrough,
            -> SupervisorReactorPhase.PassThrough
            SupervisorReactorPhase.DisconnectedPassThrough -> SupervisorReactorPhase.DisconnectedPassThrough
        }

    fun onClientDisconnected(): SupervisorReactorPhase = SupervisorReactorPhase.DisconnectedPassThrough

    fun evaluateHoldBarrier(wasInFlight: Boolean): SupervisorHoldBarrierOutcome =
        if (wasInFlight) {
            SupervisorHoldBarrierOutcome.Held
        } else {
            SupervisorHoldBarrierOutcome.NotInFlight
        }

    fun evaluateEnqueue(socketOpen: Boolean): SupervisorEnqueueOutcome =
        if (socketOpen) {
            SupervisorEnqueueOutcome.Enqueued
        } else {
            SupervisorEnqueueOutcome.RejectedSocketClosed
        }
}
