package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state machine for [ResilienceSuiteRecorder].
 *
 * Uses exhaustive `when` branches with zero `else ->` (ADR-006). Observation buffering is
 * bounded at [MAX_OBSERVATIONS] (dropping newest on overflow and marking `truncated = true`),
 * while structural events (`scope_open`, `scope_close`, `fault_delivered`, `violation`) are
 * never dropped while the recorder is active or overflowed.
 */
internal sealed interface ResilienceRecorderPhase {
    data object Disabled : ResilienceRecorderPhase

    data object Active : ResilienceRecorderPhase

    data object Overflowed : ResilienceRecorderPhase

    data object Flushed : ResilienceRecorderPhase
}

internal sealed interface ObservationRecordDecision {
    data object Accept : ObservationRecordDecision

    data object OverflowAndDrop : ObservationRecordDecision

    data object Drop : ObservationRecordDecision
}

internal sealed interface StructuralRecordDecision {
    data object Accept : StructuralRecordDecision

    data object Ignore : StructuralRecordDecision
}

internal object ResilienceRecorderMachine {
    const val MAX_OBSERVATIONS: Int = 100_000

    fun isTruncated(phase: ResilienceRecorderPhase): Boolean =
        when (phase) {
            ResilienceRecorderPhase.Disabled,
            ResilienceRecorderPhase.Active,
            ResilienceRecorderPhase.Flushed,
            -> false
            ResilienceRecorderPhase.Overflowed -> true
        }

    fun canFlush(phase: ResilienceRecorderPhase): Boolean =
        when (phase) {
            ResilienceRecorderPhase.Active,
            ResilienceRecorderPhase.Overflowed,
            -> true
            ResilienceRecorderPhase.Disabled,
            ResilienceRecorderPhase.Flushed,
            -> false
        }

    fun evaluateObservation(
        phase: ResilienceRecorderPhase,
        currentObservationCount: Int,
        maxObservations: Int = MAX_OBSERVATIONS,
    ): ObservationRecordDecision =
        when (phase) {
            ResilienceRecorderPhase.Disabled,
            ResilienceRecorderPhase.Flushed,
            ResilienceRecorderPhase.Overflowed,
            -> ObservationRecordDecision.Drop
            ResilienceRecorderPhase.Active ->
                if (currentObservationCount < maxObservations) {
                    ObservationRecordDecision.Accept
                } else {
                    ObservationRecordDecision.OverflowAndDrop
                }
        }

    fun nextPhaseAfterObservation(
        phase: ResilienceRecorderPhase,
        decision: ObservationRecordDecision,
    ): ResilienceRecorderPhase =
        when (phase) {
            ResilienceRecorderPhase.Disabled -> ResilienceRecorderPhase.Disabled
            ResilienceRecorderPhase.Flushed -> ResilienceRecorderPhase.Flushed
            ResilienceRecorderPhase.Overflowed -> ResilienceRecorderPhase.Overflowed
            ResilienceRecorderPhase.Active ->
                when (decision) {
                    ObservationRecordDecision.Accept -> ResilienceRecorderPhase.Active
                    ObservationRecordDecision.OverflowAndDrop,
                    ObservationRecordDecision.Drop,
                    -> ResilienceRecorderPhase.Overflowed
                }
        }

    fun evaluateStructuralRecord(phase: ResilienceRecorderPhase): StructuralRecordDecision =
        when (phase) {
            ResilienceRecorderPhase.Active,
            ResilienceRecorderPhase.Overflowed,
            -> StructuralRecordDecision.Accept
            ResilienceRecorderPhase.Disabled,
            ResilienceRecorderPhase.Flushed,
            -> StructuralRecordDecision.Ignore
        }

    fun flush(phase: ResilienceRecorderPhase): ResilienceRecorderPhase =
        when (phase) {
            ResilienceRecorderPhase.Disabled -> ResilienceRecorderPhase.Disabled
            ResilienceRecorderPhase.Active,
            ResilienceRecorderPhase.Overflowed,
            ResilienceRecorderPhase.Flushed,
            -> ResilienceRecorderPhase.Flushed
        }
}
