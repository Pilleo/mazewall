package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state machine unifying `TwoStepTsyncInstaller`'s pre-Step-1 phase and
 * handshake command into a single atomic snapshot, eliminating split-brain transitions.
 */
internal enum class TsyncHandshakeCommand {
    WAIT,
    PROCEED,
    ABORT,
}

internal sealed interface TsyncPreStep1Phase {
    data object Prewarming : TsyncPreStep1Phase

    data object PrewarmDone : TsyncPreStep1Phase

    data object SnapshotTaken : TsyncPreStep1Phase

    data object Aborted : TsyncPreStep1Phase
}

internal data class TsyncHandshakeSnapshot(
    val phase: TsyncPreStep1Phase,
    val command: TsyncHandshakeCommand,
) {
    init {
        require(command != TsyncHandshakeCommand.ABORT || phase == TsyncPreStep1Phase.Aborted) {
            "Split-brain TsyncHandshakeSnapshot: command=ABORT requires phase=Aborted, got phase=$phase"
        }
        require(phase != TsyncPreStep1Phase.Aborted || command == TsyncHandshakeCommand.ABORT) {
            "Split-brain TsyncHandshakeSnapshot: phase=Aborted requires command=ABORT, got command=$command"
        }
    }

    val isAborted: Boolean
        get() = phase == TsyncPreStep1Phase.Aborted

    val canProceedToStep1: Boolean
        get() = phase == TsyncPreStep1Phase.SnapshotTaken && command == TsyncHandshakeCommand.WAIT

    val isWaitingForSnapshot: Boolean
        get() = phase != TsyncPreStep1Phase.SnapshotTaken && phase != TsyncPreStep1Phase.Aborted && command == TsyncHandshakeCommand.WAIT

    companion object {
        val Initial: TsyncHandshakeSnapshot =
            TsyncHandshakeSnapshot(
                phase = TsyncPreStep1Phase.Prewarming,
                command = TsyncHandshakeCommand.WAIT,
            )
    }
}

internal sealed interface TsyncTransitionResult {
    data class Updated(
        val snapshot: TsyncHandshakeSnapshot,
        val applied: Boolean,
    ) : TsyncTransitionResult

    data class Invalid(
        val reason: String,
    ) : TsyncTransitionResult
}

internal object TsyncHandshakeMachine {
    fun markPrewarmDone(current: TsyncHandshakeSnapshot): TsyncTransitionResult =
        when (current.phase) {
            TsyncPreStep1Phase.Prewarming ->
                when (current.command) {
                    TsyncHandshakeCommand.WAIT,
                    TsyncHandshakeCommand.PROCEED,
                    ->
                        TsyncTransitionResult.Updated(
                            snapshot = current.copy(phase = TsyncPreStep1Phase.PrewarmDone),
                            applied = true,
                        )
                    TsyncHandshakeCommand.ABORT ->
                        TsyncTransitionResult.Updated(snapshot = current, applied = false)
                }
            TsyncPreStep1Phase.Aborted ->
                TsyncTransitionResult.Updated(snapshot = current, applied = false)
            TsyncPreStep1Phase.PrewarmDone,
            TsyncPreStep1Phase.SnapshotTaken,
            ->
                TsyncTransitionResult.Invalid("Invalid PreStep1Phase transition: ${current.phase} -> PrewarmDone")
        }

    fun markSnapshotTaken(current: TsyncHandshakeSnapshot): TsyncTransitionResult =
        when (current.phase) {
            TsyncPreStep1Phase.PrewarmDone ->
                when (current.command) {
                    TsyncHandshakeCommand.WAIT,
                    TsyncHandshakeCommand.PROCEED,
                    ->
                        TsyncTransitionResult.Updated(
                            snapshot = current.copy(phase = TsyncPreStep1Phase.SnapshotTaken),
                            applied = true,
                        )
                    TsyncHandshakeCommand.ABORT ->
                        TsyncTransitionResult.Updated(snapshot = current, applied = false)
                }
            TsyncPreStep1Phase.Aborted ->
                TsyncTransitionResult.Updated(snapshot = current, applied = false)
            TsyncPreStep1Phase.Prewarming ->
                TsyncTransitionResult.Invalid("Cannot snapshot /proc/self/fd before prewarm finishes")
            TsyncPreStep1Phase.SnapshotTaken ->
                TsyncTransitionResult.Invalid("Invalid PreStep1Phase transition: ${current.phase} -> SnapshotTaken")
        }

    fun transitionCommand(
        current: TsyncHandshakeSnapshot,
        next: TsyncHandshakeCommand,
    ): TsyncTransitionResult =
        when (next) {
            TsyncHandshakeCommand.WAIT ->
                TsyncTransitionResult.Invalid("Cannot transition handshake command back to WAIT")
            TsyncHandshakeCommand.PROCEED ->
                when (current.command) {
                    TsyncHandshakeCommand.WAIT ->
                        TsyncTransitionResult.Updated(
                            snapshot = current.copy(command = TsyncHandshakeCommand.PROCEED),
                            applied = true,
                        )
                    TsyncHandshakeCommand.PROCEED ->
                        TsyncTransitionResult.Updated(snapshot = current, applied = true)
                    TsyncHandshakeCommand.ABORT ->
                        TsyncTransitionResult.Invalid("Cannot transition handshake command from ABORT to PROCEED")
                }
            TsyncHandshakeCommand.ABORT ->
                when (current.command) {
                    TsyncHandshakeCommand.WAIT ->
                        TsyncTransitionResult.Updated(
                            snapshot =
                                TsyncHandshakeSnapshot(
                                    phase = TsyncPreStep1Phase.Aborted,
                                    command = TsyncHandshakeCommand.ABORT,
                                ),
                            applied = true,
                        )
                    TsyncHandshakeCommand.ABORT ->
                        TsyncTransitionResult.Updated(snapshot = current, applied = true)
                    TsyncHandshakeCommand.PROCEED ->
                        TsyncTransitionResult.Updated(snapshot = current, applied = false)
                }
        }
}
