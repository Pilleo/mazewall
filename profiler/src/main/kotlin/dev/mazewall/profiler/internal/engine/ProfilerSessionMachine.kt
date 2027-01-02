package dev.mazewall.profiler.internal.engine
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState

internal sealed interface ProfilerSessionEvent {
    data class NotificationReceived(
        val id: Long,
        val event: SyscallEvent<SyscallEventState.Resolved>,
    ) : ProfilerSessionEvent

    data object EventDelivered : ProfilerSessionEvent

    data class AckSucceeded(
        val action: ProfilerAckOutcome.Action = ProfilerAckOutcome.Action.Continue,
    ) : ProfilerSessionEvent

    data object HandshakeFailed : ProfilerSessionEvent

    data object PassThroughRequested : ProfilerSessionEvent

    /** A notification was intentionally continued without publishing a trace event. */
    data object NoisePathBypassed : ProfilerSessionEvent

    /** Socket or notification I/O failed before this session could complete its protocol step. */
    data object TransportFailed : ProfilerSessionEvent

    /** A terminal session was observed again; modeled as a benign no-op for the reactor. */
    data object PostTerminalObserved : ProfilerSessionEvent
}

internal sealed interface SessionDirective {
    data object Continue : SessionDirective

    data object BypassNoise : SessionDirective

    data object EnterPassThrough : SessionDirective

    data class Terminate(
        val protocolViolation: Boolean = false,
    ) : SessionDirective
}

internal data class ProfilerSessionTransition(
    val state: ProfilerState,
    val directive: SessionDirective = SessionDirective.Continue,
)

/**
 * FD-free lifecycle phase for a single in-flight notification inside [ProfilerSessionHandler].
 * Live native/IPC handles (`job`, `preRead`, `postRead`, `exchange`) remain narrowly owned by the
 * handler while phase transitions stay pure, exhaustive, and unit-testable here.
 */
internal sealed interface NotificationWorkPhase {
    data object Idle : NotificationWorkPhase

    data object Preparing : NotificationWorkPhase

    data object WaitingForControlSocket : NotificationWorkPhase

    data class AwaitingAck(
        val sentRecorded: Boolean = false,
    ) : NotificationWorkPhase

    data object Completed : NotificationWorkPhase
}

internal sealed interface NotificationWorkEvent {
    data object BeginPrepare : NotificationWorkEvent

    data object WaitForControlSocket : NotificationWorkEvent

    data object BeginAckWait : NotificationWorkEvent

    data object AckSentRecorded : NotificationWorkEvent

    data object Complete : NotificationWorkEvent

    data object Retire : NotificationWorkEvent
}

internal data class NotificationWorkTransition(
    val phase: NotificationWorkPhase,
    val decrementWaiterCount: Boolean = false,
    val terminateSession: Boolean = false,
    val retirePreparationJob: Boolean = false,
)

internal object ProfilerSessionMachine {
    fun evaluateWork(
        phase: NotificationWorkPhase,
        event: NotificationWorkEvent,
    ): NotificationWorkTransition =
        when (event) {
            NotificationWorkEvent.Retire ->
                NotificationWorkTransition(
                    phase = NotificationWorkPhase.Completed,
                    decrementWaiterCount = phase is NotificationWorkPhase.WaitingForControlSocket,
                    terminateSession = phase !is NotificationWorkPhase.Completed,
                    retirePreparationJob = phase is NotificationWorkPhase.Preparing,
                )
            NotificationWorkEvent.Complete ->
                NotificationWorkTransition(
                    phase = NotificationWorkPhase.Completed,
                    decrementWaiterCount = phase is NotificationWorkPhase.WaitingForControlSocket,
                )
            NotificationWorkEvent.BeginPrepare ->
                when (phase) {
                    NotificationWorkPhase.Idle -> NotificationWorkTransition(NotificationWorkPhase.Preparing)
                    NotificationWorkPhase.Preparing,
                    NotificationWorkPhase.WaitingForControlSocket,
                    is NotificationWorkPhase.AwaitingAck,
                    NotificationWorkPhase.Completed,
                    -> error("Cannot begin preparation from work phase $phase")
                }
            NotificationWorkEvent.WaitForControlSocket ->
                when (phase) {
                    NotificationWorkPhase.Idle,
                    NotificationWorkPhase.Preparing,
                    -> NotificationWorkTransition(NotificationWorkPhase.WaitingForControlSocket)
                    NotificationWorkPhase.WaitingForControlSocket,
                    is NotificationWorkPhase.AwaitingAck,
                    NotificationWorkPhase.Completed,
                    -> error("Cannot wait for control socket from work phase $phase")
                }
            NotificationWorkEvent.BeginAckWait ->
                when (phase) {
                    NotificationWorkPhase.Idle,
                    NotificationWorkPhase.Preparing,
                    NotificationWorkPhase.WaitingForControlSocket,
                    -> NotificationWorkTransition(
                        phase = NotificationWorkPhase.AwaitingAck(sentRecorded = false),
                        decrementWaiterCount = phase is NotificationWorkPhase.WaitingForControlSocket,
                    )
                    is NotificationWorkPhase.AwaitingAck,
                    NotificationWorkPhase.Completed,
                    -> error("Cannot begin ACK wait from work phase $phase")
                }
            NotificationWorkEvent.AckSentRecorded ->
                when (phase) {
                    is NotificationWorkPhase.AwaitingAck ->
                        NotificationWorkTransition(phase.copy(sentRecorded = true))
                    NotificationWorkPhase.Idle,
                    NotificationWorkPhase.Preparing,
                    NotificationWorkPhase.WaitingForControlSocket,
                    NotificationWorkPhase.Completed,
                    -> error("Cannot record ACK send from work phase $phase")
                }
        }

    fun evaluate(
        state: ProfilerState,
        event: ProfilerSessionEvent,
    ): ProfilerSessionTransition {
        if (event is ProfilerSessionEvent.TransportFailed) return transportFailure(state)
        return when (state) {
            is ProfilerState.ActiveSession -> active(state, event)
            is ProfilerState.Notified -> notified(state, event)
            is ProfilerState.WaitingForAck -> waitingForAck(state, event)
            is ProfilerState.Terminated ->
                if (event == ProfilerSessionEvent.PostTerminalObserved) ProfilerSessionTransition(state) else violation(state)
            is ProfilerState.PassThrough,
            is ProfilerState.Connected,
            is ProfilerState.HandshakeAck,
            -> violation(state)
        }
    }

    private fun active(
        state: ProfilerState.ActiveSession,
        event: ProfilerSessionEvent,
    ): ProfilerSessionTransition =
        when (event) {
                is ProfilerSessionEvent.NotificationReceived ->
                    ProfilerSessionTransition(state.notified(event.id, event.event))
                is ProfilerSessionEvent.NoisePathBypassed ->
                    ProfilerSessionTransition(state, SessionDirective.BypassNoise)
                is ProfilerSessionEvent.EventDelivered,
                is ProfilerSessionEvent.AckSucceeded,
                is ProfilerSessionEvent.HandshakeFailed,
                is ProfilerSessionEvent.PassThroughRequested,
                is ProfilerSessionEvent.TransportFailed,
                is ProfilerSessionEvent.PostTerminalObserved,
                -> violation(state)
            }

    private fun notified(
        state: ProfilerState.Notified,
        event: ProfilerSessionEvent,
    ): ProfilerSessionTransition =
        when (event) {
                is ProfilerSessionEvent.EventDelivered ->
                    ProfilerSessionTransition(state.waitingForAck())
                is ProfilerSessionEvent.HandshakeFailed ->
                    ProfilerSessionTransition(state.terminate(), SessionDirective.Terminate(protocolViolation = false))
                is ProfilerSessionEvent.NoisePathBypassed ->
                    ProfilerSessionTransition(state, SessionDirective.BypassNoise)
                is ProfilerSessionEvent.NotificationReceived,
                is ProfilerSessionEvent.AckSucceeded,
                is ProfilerSessionEvent.PassThroughRequested,
                is ProfilerSessionEvent.TransportFailed,
                is ProfilerSessionEvent.PostTerminalObserved,
                -> violation(state)
            }

    private fun waitingForAck(
        state: ProfilerState.WaitingForAck,
        event: ProfilerSessionEvent,
    ): ProfilerSessionTransition =
        when (event) {
                is ProfilerSessionEvent.AckSucceeded ->
                    if (event.action.withPendingPassThrough(state.passThroughRequested) == ProfilerAckOutcome.Action.PassThrough) {
                        ProfilerSessionTransition(ProfilerState.PassThrough(state.socketFd, state.listenerFd), SessionDirective.EnterPassThrough)
                    } else {
                        ProfilerSessionTransition(ProfilerState.ActiveSession(state.socketFd, state.listenerFd))
                    }
                is ProfilerSessionEvent.PassThroughRequested ->
                    ProfilerSessionTransition(state.copy(passThroughRequested = true))
                is ProfilerSessionEvent.HandshakeFailed ->
                    ProfilerSessionTransition(state.terminate(), SessionDirective.Terminate(protocolViolation = false))
                is ProfilerSessionEvent.NoisePathBypassed ->
                    ProfilerSessionTransition(state, SessionDirective.BypassNoise)
                is ProfilerSessionEvent.NotificationReceived,
                is ProfilerSessionEvent.EventDelivered,
                is ProfilerSessionEvent.TransportFailed,
                is ProfilerSessionEvent.PostTerminalObserved,
                -> violation(state)
            }

    private fun transportFailure(state: ProfilerState) =
        ProfilerSessionTransition(
            ProfilerState.Terminated(state.socketFd, state.listenerFd),
            SessionDirective.Terminate(protocolViolation = false),
        )

    private fun violation(state: ProfilerState) =
        ProfilerSessionTransition(
            ProfilerState.Terminated(state.socketFd, state.listenerFd),
            SessionDirective.Terminate(protocolViolation = true),
        )
}
