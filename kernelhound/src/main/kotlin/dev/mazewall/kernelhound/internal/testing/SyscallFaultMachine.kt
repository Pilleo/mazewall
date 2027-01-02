package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state machine for `SyscallFaultCoordinator` phase and reservation budget decisions.
 */
internal sealed interface FaultCoordinatorPhase {
    data object Active : FaultCoordinatorPhase

    data object Closed : FaultCoordinatorPhase
}

internal sealed interface FaultReservationDecision {
    data object Reserve : FaultReservationDecision

    data object SkipOccurrence : FaultReservationDecision

    data object ExhaustedOrClosed : FaultReservationDecision
}

internal object SyscallFaultMachine {
    fun evaluateReservation(
        phase: FaultCoordinatorPhase,
        skippedOccurrences: Int,
        skipTarget: Int,
        committedCount: Int,
        stagedCount: Int,
        maxInjections: Int,
    ): FaultReservationDecision =
        when (phase) {
            FaultCoordinatorPhase.Closed -> FaultReservationDecision.ExhaustedOrClosed
            FaultCoordinatorPhase.Active ->
                when {
                    skippedOccurrences < skipTarget -> FaultReservationDecision.SkipOccurrence
                    committedCount + stagedCount >= maxInjections -> FaultReservationDecision.ExhaustedOrClosed
                    else -> FaultReservationDecision.Reserve
                }
        }

    fun close(phase: FaultCoordinatorPhase): FaultCoordinatorPhase =
        when (phase) {
            FaultCoordinatorPhase.Active,
            FaultCoordinatorPhase.Closed,
            -> FaultCoordinatorPhase.Closed
        }
}
