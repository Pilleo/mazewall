package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state machine governing `TestInspectorBridge`'s lifecycle from pre-start `Idle`
 * through `Starting` -> `Running` -> `Stopped` / `Failed`.
 */
internal sealed interface InspectorLoopState {
    data object Idle : InspectorLoopState

    data object Starting : InspectorLoopState

    data object Running : InspectorLoopState

    data object Stopped : InspectorLoopState

    class Failed(
        val cause: Throwable,
    ) : InspectorLoopState
}

internal object InspectorBridgeMachine {
    fun initialState(): InspectorLoopState = InspectorLoopState.Idle

    fun isRunning(state: InspectorLoopState): Boolean = state is InspectorLoopState.Running

    fun isActiveOrStarting(state: InspectorLoopState): Boolean =
        when (state) {
            InspectorLoopState.Idle,
            InspectorLoopState.Starting,
            InspectorLoopState.Running,
            -> true
            InspectorLoopState.Stopped,
            is InspectorLoopState.Failed,
            -> false
        }

    fun isStopped(state: InspectorLoopState): Boolean =
        when (state) {
            InspectorLoopState.Idle,
            InspectorLoopState.Starting,
            InspectorLoopState.Running,
            -> false
            InspectorLoopState.Stopped,
            is InspectorLoopState.Failed,
            -> true
        }

    fun onStartRequested(state: InspectorLoopState): InspectorLoopState =
        when (state) {
            InspectorLoopState.Idle -> InspectorLoopState.Starting
            InspectorLoopState.Starting,
            InspectorLoopState.Running,
            InspectorLoopState.Stopped,
            is InspectorLoopState.Failed,
            -> state
        }

    fun onLoopEntered(state: InspectorLoopState): InspectorLoopState =
        when (state) {
            InspectorLoopState.Idle,
            InspectorLoopState.Starting,
            -> InspectorLoopState.Running
            InspectorLoopState.Running,
            InspectorLoopState.Stopped,
            is InspectorLoopState.Failed,
            -> state
        }

    fun onStopRequested(state: InspectorLoopState): InspectorLoopState =
        when (state) {
            InspectorLoopState.Idle,
            InspectorLoopState.Starting,
            InspectorLoopState.Running,
            -> InspectorLoopState.Stopped
            InspectorLoopState.Stopped,
            is InspectorLoopState.Failed,
            -> state
        }

    fun onFailed(
        state: InspectorLoopState,
        cause: Throwable,
    ): InspectorLoopState =
        when (state) {
            InspectorLoopState.Idle,
            InspectorLoopState.Starting,
            InspectorLoopState.Running,
            InspectorLoopState.Stopped,
            -> InspectorLoopState.Failed(cause)
            is InspectorLoopState.Failed -> state
        }

    fun terminalFailureOrNull(state: InspectorLoopState): Throwable? =
        when (state) {
            InspectorLoopState.Idle,
            InspectorLoopState.Starting,
            InspectorLoopState.Running,
            -> null
            InspectorLoopState.Stopped -> IllegalStateException("mazewall-test-inspector loop is stopped")
            is InspectorLoopState.Failed -> state.cause
        }
}
