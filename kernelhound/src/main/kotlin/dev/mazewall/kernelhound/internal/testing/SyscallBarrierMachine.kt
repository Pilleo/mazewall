package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.BarrierArrival
import dev.mazewall.kernelhound.api.BarrierReleaseOrder

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state machine for `SyscallBarrierCoordinator` lifecycle transitions,
 * including distinct `WatchdogReleased` tracking when a watchdog expires after `ArrivedHeld`.
 */
internal sealed interface BarrierPhaseState {
    data object Waiting : BarrierPhaseState

    class ArrivedHeld(
        val arrivals: List<BarrierArrival>,
    ) : BarrierPhaseState

    data object Released : BarrierPhaseState

    class WatchdogReleased(
        val arrived: Int,
        val elapsedMillis: Long,
        val telemetry: BarrierTelemetry,
    ) : BarrierPhaseState

    class TimedOut(
        val arrived: Int,
        val elapsedMillis: Long,
        val telemetry: BarrierTelemetry,
    ) : BarrierPhaseState
}

internal data class BarrierReleaseBatch(
    val immediate: LongArray = EMPTY_IDS,
    val staggered: LongArray = EMPTY_IDS,
) {
    private companion object {
        val EMPTY_IDS = LongArray(0)
    }
}

internal object SyscallBarrierMachine {
    fun isReleased(phase: BarrierPhaseState): Boolean =
        when (phase) {
            BarrierPhaseState.Waiting,
            is BarrierPhaseState.ArrivedHeld,
            -> false
            BarrierPhaseState.Released,
            is BarrierPhaseState.WatchdogReleased,
            is BarrierPhaseState.TimedOut,
            -> true
        }

    fun isWaiting(phase: BarrierPhaseState): Boolean = phase is BarrierPhaseState.Waiting

    fun onTimeout(
        phase: BarrierPhaseState,
        arrived: Int,
        elapsedMillis: Long,
        telemetry: BarrierTelemetry,
    ): BarrierPhaseState =
        when (phase) {
            BarrierPhaseState.Waiting -> BarrierPhaseState.TimedOut(arrived, elapsedMillis, telemetry)
            is BarrierPhaseState.ArrivedHeld -> BarrierPhaseState.WatchdogReleased(arrived, elapsedMillis, telemetry)
            BarrierPhaseState.Released,
            is BarrierPhaseState.WatchdogReleased,
            is BarrierPhaseState.TimedOut,
            -> phase
        }

    fun onDrainRemaining(phase: BarrierPhaseState): BarrierPhaseState =
        when (phase) {
            BarrierPhaseState.Waiting,
            is BarrierPhaseState.ArrivedHeld,
            -> BarrierPhaseState.Released
            BarrierPhaseState.Released,
            is BarrierPhaseState.WatchdogReleased,
            is BarrierPhaseState.TimedOut,
            -> phase
        }

    fun partitionReleaseBatch(
        releaseOrder: BarrierReleaseOrder,
        heldBatch: LongArray,
        pendingBatch: LongArray,
    ): BarrierReleaseBatch {
        val combined = SyscallBarrierInspection.concatIds(heldBatch, pendingBatch)
        if (combined.isEmpty()) return BarrierReleaseBatch()
        return when (releaseOrder) {
            BarrierReleaseOrder.SIMULTANEOUS -> BarrierReleaseBatch(immediate = combined)
            BarrierReleaseOrder.FIFO_STAGGERED -> BarrierReleaseBatch(staggered = combined)
        }
    }
}
