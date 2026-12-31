package dev.mazewall.portal.worker

import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload

/** Pure worker RPC lifecycle; socket I/O and received descriptor ownership stay in the serve loop. */
internal sealed interface PortalWorkerState {
    data object AwaitingRequest : PortalWorkerState

    data class Dispatching(
        val request: PortalFrame,
        val callbackHops: Int = 0,
    ) : PortalWorkerState {
        init {
            require(callbackHops >= 0) { "callbackHops must be non-negative: $callbackHops" }
        }
    }

    data class AwaitingCallbackReply(
        val request: PortalFrame,
        val callbackHops: Int = 1,
    ) : PortalWorkerState {
        init {
            require(callbackHops >= 0) { "callbackHops must be non-negative: $callbackHops" }
        }
    }

    data class SendingReply(
        val request: PortalFrame,
        val reply: PortalFrame,
    ) : PortalWorkerState

    data object Stopped : PortalWorkerState
}

internal sealed interface PortalWorkerEvent {
    data class FrameReceived(
        val frame: PortalFrame,
    ) : PortalWorkerEvent

    data class DispatchSucceeded(
        val payload: PortalPayload,
    ) : PortalWorkerEvent

    data class DispatchFailed(
        val message: PortalPayload,
    ) : PortalWorkerEvent

    data object IdleTick : PortalWorkerEvent

    data object PeerClosed : PortalWorkerEvent

    data object ReplySucceeded : PortalWorkerEvent

    data class ReplyFailed(
        val reason: String,
    ) : PortalWorkerEvent

    data object FatalDispatchFailed : PortalWorkerEvent

    /** Any fatal driver or transport failure ends this worker before it is propagated. */
    data object FatalFailure : PortalWorkerEvent

    data class CallbackRequested(
        val payload: PortalPayload,
        val maxCallbackHops: Int = PortalWorkerMachine.DEFAULT_MAX_CALLBACK_HOPS,
    ) : PortalWorkerEvent {
        init {
            require(maxCallbackHops >= 0) { "maxCallbackHops must be non-negative: $maxCallbackHops" }
        }
    }

    data class CallbackReplyReceived(
        val frame: PortalFrame,
    ) : PortalWorkerEvent
}

internal sealed interface PortalWorkerTransition {
    val state: PortalWorkerState

    data class Dispatch(
        override val state: PortalWorkerState.Dispatching,
        val request: PortalFrame,
    ) : PortalWorkerTransition

    data class Send(
        override val state: PortalWorkerState,
        val frame: PortalFrame,
    ) : PortalWorkerTransition

    /** A peer or local driver violated the one-request-at-a-time worker protocol. */
    data class ProtocolViolation(
        override val state: PortalWorkerState.Stopped,
        val reason: String,
    ) : PortalWorkerTransition

    data class Await(
        override val state: PortalWorkerState,
    ) : PortalWorkerTransition

    data class Close(
        override val state: PortalWorkerState.Stopped,
    ) : PortalWorkerTransition

    /** Late events cannot dispatch, transmit, or schedule another close after termination. */
    data class PostTerminalObservation(
        val event: PortalWorkerEvent,
    ) : PortalWorkerTransition {
        override val state: PortalWorkerState.Stopped = PortalWorkerState.Stopped
    }
}

internal object PortalWorkerMachine {
    const val DEFAULT_MAX_CALLBACK_HOPS: Int = 64

    fun evaluate(
        state: PortalWorkerState,
        event: PortalWorkerEvent,
    ): PortalWorkerTransition =
        when (state) {
            PortalWorkerState.AwaitingRequest -> awaiting(event)
            is PortalWorkerState.Dispatching -> dispatching(state, event)
            is PortalWorkerState.AwaitingCallbackReply -> awaitingCallbackReply(state, event)
            is PortalWorkerState.SendingReply -> sending(event)
            PortalWorkerState.Stopped -> PortalWorkerTransition.PostTerminalObservation(event)
        }

    private fun awaiting(event: PortalWorkerEvent): PortalWorkerTransition =
        when (event) {
            is PortalWorkerEvent.FrameReceived -> evaluateIncomingFrame(event.frame)
            PortalWorkerEvent.IdleTick -> PortalWorkerTransition.Await(PortalWorkerState.AwaitingRequest)
            PortalWorkerEvent.PeerClosed -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            PortalWorkerEvent.FatalFailure -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            is PortalWorkerEvent.DispatchSucceeded,
            is PortalWorkerEvent.DispatchFailed,
            PortalWorkerEvent.ReplySucceeded,
            is PortalWorkerEvent.ReplyFailed,
            PortalWorkerEvent.FatalDispatchFailed,
            -> violation("received a dispatch result without a request")
            is PortalWorkerEvent.CallbackRequested -> violation("callback requested without an active request")
            is PortalWorkerEvent.CallbackReplyReceived -> violation("callback reply received without an active callback")
        }

    private fun evaluateIncomingFrame(frame: PortalFrame): PortalWorkerTransition =
        when (frame.kind) {
            PortalKind.Request -> PortalWorkerTransition.Dispatch(PortalWorkerState.Dispatching(frame), frame)
            PortalKind.Response,
            PortalKind.Error,
            PortalKind.CallbackYield,
            PortalKind.CallbackReply,
            -> violation("expected a request frame")
        }

    private fun dispatching(
        state: PortalWorkerState.Dispatching,
        event: PortalWorkerEvent,
    ): PortalWorkerTransition =
        when (event) {
            is PortalWorkerEvent.DispatchSucceeded -> reply(state.request, PortalKind.Response, event.payload)
            is PortalWorkerEvent.DispatchFailed -> reply(state.request, PortalKind.Error, event.message)
            is PortalWorkerEvent.CallbackRequested -> requestCallback(state, event)
            is PortalWorkerEvent.CallbackReplyReceived -> violation("callback reply received without pending callback")
            PortalWorkerEvent.FatalDispatchFailed -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            PortalWorkerEvent.FatalFailure -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            PortalWorkerEvent.PeerClosed -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            is PortalWorkerEvent.FrameReceived -> violation("received a second frame while dispatching")
            PortalWorkerEvent.IdleTick -> PortalWorkerTransition.Await(state)
            PortalWorkerEvent.ReplySucceeded,
            is PortalWorkerEvent.ReplyFailed,
            -> violation("received a reply result before sending a reply")
        }

    private fun requestCallback(
        state: PortalWorkerState.Dispatching,
        event: PortalWorkerEvent.CallbackRequested,
    ): PortalWorkerTransition {
        if (state.callbackHops >= event.maxCallbackHops) {
            return violation("callback hop limit exceeded (${event.maxCallbackHops})")
        }
        val nextHop = state.callbackHops + 1
        val frame = PortalFrame(PortalKind.CallbackYield, state.request.requestId, state.request.method, event.payload, 0)
        return PortalWorkerTransition.Send(PortalWorkerState.AwaitingCallbackReply(state.request, nextHop), frame)
    }

    private fun awaitingCallbackReply(
        state: PortalWorkerState.AwaitingCallbackReply,
        event: PortalWorkerEvent,
    ): PortalWorkerTransition =
        when (event) {
            is PortalWorkerEvent.CallbackReplyReceived -> evaluateCallbackReply(state, event.frame)
            PortalWorkerEvent.IdleTick -> PortalWorkerTransition.Await(state)
            PortalWorkerEvent.PeerClosed,
            PortalWorkerEvent.FatalFailure,
            PortalWorkerEvent.FatalDispatchFailed,
            -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            is PortalWorkerEvent.FrameReceived,
            is PortalWorkerEvent.DispatchSucceeded,
            is PortalWorkerEvent.DispatchFailed,
            PortalWorkerEvent.ReplySucceeded,
            is PortalWorkerEvent.ReplyFailed,
            is PortalWorkerEvent.CallbackRequested,
            -> violation("unexpected event while awaiting callback reply")
        }

    private fun evaluateCallbackReply(
        state: PortalWorkerState.AwaitingCallbackReply,
        frame: PortalFrame,
    ): PortalWorkerTransition {
        if (frame.requestId != state.request.requestId) return violation("callback reply request id mismatch")
        if (frame.method != state.request.method) return violation("callback reply method mismatch")
        return when (frame.kind) {
            PortalKind.CallbackReply -> PortalWorkerTransition.Await(PortalWorkerState.Dispatching(state.request, state.callbackHops))
            PortalKind.Request,
            PortalKind.Response,
            PortalKind.Error,
            PortalKind.CallbackYield,
            -> violation("expected a callback reply frame")
        }
    }

    private fun sending(event: PortalWorkerEvent): PortalWorkerTransition =
        when (event) {
            PortalWorkerEvent.ReplySucceeded -> PortalWorkerTransition.Await(PortalWorkerState.AwaitingRequest)
            is PortalWorkerEvent.ReplyFailed -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            PortalWorkerEvent.PeerClosed -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
            is PortalWorkerEvent.FrameReceived,
            is PortalWorkerEvent.DispatchSucceeded,
            is PortalWorkerEvent.DispatchFailed,
            PortalWorkerEvent.IdleTick,
            PortalWorkerEvent.FatalDispatchFailed,
            is PortalWorkerEvent.CallbackRequested,
            is PortalWorkerEvent.CallbackReplyReceived,
            -> violation("received an event while sending a reply")
            PortalWorkerEvent.FatalFailure -> PortalWorkerTransition.Close(PortalWorkerState.Stopped)
        }

    private fun reply(
        request: PortalFrame,
        kind: PortalKind,
        payload: PortalPayload,
    ): PortalWorkerTransition.Send {
        val frame = PortalFrame(kind, request.requestId, request.method, payload, 0)
        return PortalWorkerTransition.Send(PortalWorkerState.SendingReply(request, frame), frame)
    }

    private fun violation(reason: String): PortalWorkerTransition.ProtocolViolation = PortalWorkerTransition.ProtocolViolation(PortalWorkerState.Stopped, reason)
}
