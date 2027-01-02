package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state machine governing `TestProfilerRuntime` / `SingleFlightSessionStarter`
 * startup, single-flight joining, concurrent shutdown, and terminal gating.
 */
internal sealed interface SessionLifecycleState {
    data object Idle : SessionLifecycleState

    data class Starting(
        val attemptId: Long,
        val starterThreadId: Long,
    ) : SessionLifecycleState

    data class Running(
        val attemptId: Long,
    ) : SessionLifecycleState

    data class ShuttingDown(
        val hadSession: Boolean,
        val shutdownThreadId: Long,
    ) : SessionLifecycleState

    data class Shutdown(
        val hadSession: Boolean,
    ) : SessionLifecycleState
}

internal sealed interface SessionStartDecision {
    data class Launch(
        val attemptId: Long,
    ) : SessionStartDecision

    data class Join(
        val attemptId: Long,
    ) : SessionStartDecision

    data object UseExisting : SessionStartDecision

    data class Rejected(
        val reason: String,
    ) : SessionStartDecision
}

internal sealed interface SessionStartupCompleteDecision {
    data object Commit : SessionStartupCompleteDecision

    data object Discard : SessionStartupCompleteDecision
}

internal sealed interface SessionShutdownDecision {
    data object NotStarted : SessionShutdownDecision

    data class Begin(
        val hadSession: Boolean,
        val awaitInFlightStartup: Boolean,
    ) : SessionShutdownDecision

    data object SelfThreadNoOp : SessionShutdownDecision

    data object AwaitInProgress : SessionShutdownDecision

    data object AlreadyShutdown : SessionShutdownDecision
}

internal data class SessionTransition<out D>(
    val state: SessionLifecycleState,
    val decision: D,
)

internal object SessionLifecycleMachine {
    fun isUsable(state: SessionLifecycleState): Boolean =
        when (state) {
            SessionLifecycleState.Idle,
            is SessionLifecycleState.Starting,
            is SessionLifecycleState.Running,
            -> true
            is SessionLifecycleState.ShuttingDown,
            is SessionLifecycleState.Shutdown,
            -> false
        }

    fun isTerminal(state: SessionLifecycleState): Boolean = !isUsable(state)

    fun hasHadSession(state: SessionLifecycleState): Boolean =
        when (state) {
            SessionLifecycleState.Idle -> false
            is SessionLifecycleState.Starting,
            is SessionLifecycleState.Running,
            -> true
            is SessionLifecycleState.ShuttingDown -> state.hadSession
            is SessionLifecycleState.Shutdown -> state.hadSession
        }

    fun onStartRequested(
        state: SessionLifecycleState,
        threadId: Long,
        nextAttemptId: Long,
    ): SessionTransition<SessionStartDecision> =
        when (state) {
            SessionLifecycleState.Idle ->
                SessionTransition(
                    state = SessionLifecycleState.Starting(attemptId = nextAttemptId, starterThreadId = threadId),
                    decision = SessionStartDecision.Launch(nextAttemptId),
                )
            is SessionLifecycleState.Starting ->
                if (state.starterThreadId == threadId) {
                    SessionTransition(
                        state = state,
                        decision = SessionStartDecision.Rejected("Reentrant supervisor session startup detected on thread id=$threadId"),
                    )
                } else {
                    SessionTransition(
                        state = state,
                        decision = SessionStartDecision.Join(state.attemptId),
                    )
                }
            is SessionLifecycleState.Running ->
                SessionTransition(
                    state = state,
                    decision = SessionStartDecision.UseExisting,
                )
            is SessionLifecycleState.ShuttingDown,
            is SessionLifecycleState.Shutdown,
            ->
                SessionTransition(
                    state = state,
                    decision = SessionStartDecision.Rejected("Supervisor session has already been shut down"),
                )
        }

    fun onStartupSucceeded(
        state: SessionLifecycleState,
        attemptId: Long,
    ): SessionTransition<SessionStartupCompleteDecision> =
        when (state) {
            is SessionLifecycleState.Starting ->
                if (state.attemptId == attemptId) {
                    SessionTransition(
                        state = SessionLifecycleState.Running(attemptId),
                        decision = SessionStartupCompleteDecision.Commit,
                    )
                } else {
                    SessionTransition(
                        state = state,
                        decision = SessionStartupCompleteDecision.Discard,
                    )
                }
            SessionLifecycleState.Idle,
            is SessionLifecycleState.Running,
            is SessionLifecycleState.ShuttingDown,
            is SessionLifecycleState.Shutdown,
            ->
                SessionTransition(
                    state = state,
                    decision = SessionStartupCompleteDecision.Discard,
                )
        }

    fun onStartupFailed(
        state: SessionLifecycleState,
        attemptId: Long,
    ): SessionLifecycleState =
        when (state) {
            is SessionLifecycleState.Starting ->
                if (state.attemptId == attemptId) {
                    SessionLifecycleState.Idle
                } else {
                    state
                }
            SessionLifecycleState.Idle,
            is SessionLifecycleState.Running,
            is SessionLifecycleState.ShuttingDown,
            is SessionLifecycleState.Shutdown,
            -> state
        }

    fun onShutdownRequested(
        state: SessionLifecycleState,
        threadId: Long,
        onlyIfStarted: Boolean,
    ): SessionTransition<SessionShutdownDecision> =
        when (state) {
            SessionLifecycleState.Idle ->
                if (onlyIfStarted) {
                    SessionTransition(
                        state = SessionLifecycleState.Idle,
                        decision = SessionShutdownDecision.NotStarted,
                    )
                } else {
                    SessionTransition(
                        state = SessionLifecycleState.Shutdown(hadSession = false),
                        decision = SessionShutdownDecision.NotStarted,
                    )
                }
            is SessionLifecycleState.Starting ->
                SessionTransition(
                    state = SessionLifecycleState.ShuttingDown(hadSession = true, shutdownThreadId = threadId),
                    decision =
                        SessionShutdownDecision.Begin(
                            hadSession = true,
                            awaitInFlightStartup = state.starterThreadId != threadId,
                        ),
                )
            is SessionLifecycleState.Running ->
                SessionTransition(
                    state = SessionLifecycleState.ShuttingDown(hadSession = true, shutdownThreadId = threadId),
                    decision =
                        SessionShutdownDecision.Begin(
                            hadSession = true,
                            awaitInFlightStartup = false,
                        ),
                )
            is SessionLifecycleState.ShuttingDown ->
                if (state.shutdownThreadId == threadId) {
                    SessionTransition(
                        state = state,
                        decision = SessionShutdownDecision.SelfThreadNoOp,
                    )
                } else {
                    SessionTransition(
                        state = state,
                        decision = SessionShutdownDecision.AwaitInProgress,
                    )
                }
            is SessionLifecycleState.Shutdown ->
                SessionTransition(
                    state = state,
                    decision =
                        if (onlyIfStarted && !state.hadSession) {
                            SessionShutdownDecision.NotStarted
                        } else {
                            SessionShutdownDecision.AlreadyShutdown
                        },
                )
        }

    fun onShutdownCompleted(state: SessionLifecycleState): SessionLifecycleState =
        when (state) {
            is SessionLifecycleState.ShuttingDown -> SessionLifecycleState.Shutdown(hadSession = state.hadSession)
            SessionLifecycleState.Idle,
            is SessionLifecycleState.Starting,
            is SessionLifecycleState.Running,
            is SessionLifecycleState.Shutdown,
            -> state
        }
}
