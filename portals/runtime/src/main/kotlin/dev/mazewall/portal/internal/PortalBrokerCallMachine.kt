package dev.mazewall.portal.internal

import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload

/** Pure lifecycle for one broker-to-worker RPC; socket and FD operations stay in its interpreter. */
internal sealed interface PortalBrokerCallState {
    data object Idle : PortalBrokerCallState

    data class AwaitingReply(
        val request: PortalFrame,
        val callbackHops: Int = 0,
        val maxCallbackHops: Int = 0,
    ) : PortalBrokerCallState {
        init {
            require(callbackHops >= 0) { "callbackHops must be non-negative: $callbackHops" }
            require(maxCallbackHops >= 0) { "maxCallbackHops must be non-negative: $maxCallbackHops" }
        }
    }

    /** Host callback aborted via 0-byte `HOST_ABORT`; awaiting the worker's clean `Error` ack frame. */
    data class AwaitingCallbackAbortAck(
        val request: PortalFrame,
    ) : PortalBrokerCallState

    data class ValidatingReply(
        val request: PortalFrame,
    ) : PortalBrokerCallState

    data object Completed : PortalBrokerCallState

    data object Failed : PortalBrokerCallState
}

internal sealed interface PortalBrokerCallEvent {
    data class RequestSent(
        val request: PortalFrame,
        val maxCallbackHops: Int = 0,
    ) : PortalBrokerCallEvent {
        init {
            require(maxCallbackHops >= 0) { "maxCallbackHops must be non-negative: $maxCallbackHops" }
        }
    }

    data class ReplyReceived(
        val reply: PortalFrame,
    ) : PortalBrokerCallEvent

    data object CallbackHostAborted : PortalBrokerCallEvent

    data object ReplyValidated : PortalBrokerCallEvent

    data class ReplyValidationFailed(
        val reason: String,
    ) : PortalBrokerCallEvent

    data object TransportFailed : PortalBrokerCallEvent
}

internal sealed interface PortalBrokerCallEffect {
    data class ValidatePayload(
        val payload: PortalPayload,
    ) : PortalBrokerCallEffect

    data object ReleaseWorker : PortalBrokerCallEffect

    data class RemoteError(
        val payload: PortalPayload,
    ) : PortalBrokerCallEffect

    /** Worker cleanly acknowledged `HOST_ABORT`; validate ack payload, release worker, rethrow host exception. */
    data class CallbackAbortAcknowledged(
        val payload: PortalPayload,
    ) : PortalBrokerCallEffect

    data class RecycleWorker(
        val reason: String,
    ) : PortalBrokerCallEffect

    /** The worker crossed the broker protocol boundary out of order; recycle it fail-closed. */
    data class ProtocolViolation(
        val reason: String,
    ) : PortalBrokerCallEffect

    /** A late event after the call was already resolved; it is never an ordinary empty result. */
    data class PostTerminalObservation(
        val state: PortalBrokerCallState,
        val event: PortalBrokerCallEvent,
    ) : PortalBrokerCallEffect

    /** Transmission completed; awaiting a reply is a named progress outcome. */
    data object AwaitReply : PortalBrokerCallEffect

    /** The worker yielded a synchronous caller-thread callback sub-frame within the hop bound. */
    data class ServiceCallback(
        val payload: PortalPayload,
        val hop: Int,
    ) : PortalBrokerCallEffect
}

internal data class PortalBrokerCallTransition(
    val state: PortalBrokerCallState,
    val effect: PortalBrokerCallEffect,
)

internal object PortalBrokerCallMachine {
    const val DEFAULT_MAX_CALLBACK_HOPS: Int = 64

    fun evaluate(
        state: PortalBrokerCallState,
        event: PortalBrokerCallEvent,
    ): PortalBrokerCallTransition =
        when (state) {
            PortalBrokerCallState.Idle -> fromIdle(event)
            is PortalBrokerCallState.AwaitingReply -> fromAwaitingReply(state, event)
            is PortalBrokerCallState.AwaitingCallbackAbortAck -> fromAwaitingCallbackAbortAck(state, event)
            is PortalBrokerCallState.ValidatingReply -> fromValidatingReply(event)
            PortalBrokerCallState.Completed,
            PortalBrokerCallState.Failed,
            -> PortalBrokerCallTransition(state, PortalBrokerCallEffect.PostTerminalObservation(state, event))
        }

    private fun fromIdle(event: PortalBrokerCallEvent): PortalBrokerCallTransition =
        when (event) {
            is PortalBrokerCallEvent.RequestSent ->
                PortalBrokerCallTransition(
                    PortalBrokerCallState.AwaitingReply(event.request, callbackHops = 0, maxCallbackHops = event.maxCallbackHops),
                    PortalBrokerCallEffect.AwaitReply,
                )
            is PortalBrokerCallEvent.ReplyReceived -> protocolViolation("reply received before request")
            PortalBrokerCallEvent.CallbackHostAborted -> protocolViolation("callback host abort before request")
            PortalBrokerCallEvent.ReplyValidated -> protocolViolation("reply validated before request")
            is PortalBrokerCallEvent.ReplyValidationFailed -> protocolViolation(event.reason)
            PortalBrokerCallEvent.TransportFailed -> failed("portal RPC failed")
        }

    private fun fromAwaitingReply(
        state: PortalBrokerCallState.AwaitingReply,
        event: PortalBrokerCallEvent,
    ): PortalBrokerCallTransition =
        when (event) {
            is PortalBrokerCallEvent.RequestSent -> protocolViolation("request sent while awaiting reply")
            PortalBrokerCallEvent.CallbackHostAborted ->
                PortalBrokerCallTransition(
                    PortalBrokerCallState.AwaitingCallbackAbortAck(state.request),
                    PortalBrokerCallEffect.AwaitReply,
                )
            PortalBrokerCallEvent.ReplyValidated -> protocolViolation("reply validated before reply received")
            is PortalBrokerCallEvent.ReplyValidationFailed -> protocolViolation(event.reason)
            PortalBrokerCallEvent.TransportFailed -> failed("portal RPC failed")
            is PortalBrokerCallEvent.ReplyReceived -> evaluateReply(state, event.reply)
        }

    private fun fromAwaitingCallbackAbortAck(
        state: PortalBrokerCallState.AwaitingCallbackAbortAck,
        event: PortalBrokerCallEvent,
    ): PortalBrokerCallTransition =
        when (event) {
            is PortalBrokerCallEvent.RequestSent -> protocolViolation("request sent while awaiting callback abort ack")
            PortalBrokerCallEvent.CallbackHostAborted -> protocolViolation("duplicate callback host abort")
            PortalBrokerCallEvent.ReplyValidated -> protocolViolation("reply validated while awaiting callback abort ack")
            is PortalBrokerCallEvent.ReplyValidationFailed -> protocolViolation(event.reason)
            PortalBrokerCallEvent.TransportFailed -> failed("portal RPC failed")
            is PortalBrokerCallEvent.ReplyReceived -> evaluateAbortAck(state, event.reply)
        }

    private fun fromValidatingReply(event: PortalBrokerCallEvent): PortalBrokerCallTransition =
        when (event) {
            PortalBrokerCallEvent.ReplyValidated -> PortalBrokerCallTransition(PortalBrokerCallState.Completed, PortalBrokerCallEffect.ReleaseWorker)
            is PortalBrokerCallEvent.ReplyValidationFailed -> protocolViolation(event.reason)
            PortalBrokerCallEvent.TransportFailed -> failed("portal RPC failed")
            is PortalBrokerCallEvent.RequestSent -> protocolViolation("request sent while validating reply")
            PortalBrokerCallEvent.CallbackHostAborted -> protocolViolation("callback host abort while validating reply")
            is PortalBrokerCallEvent.ReplyReceived -> protocolViolation("duplicate reply while validating reply")
        }

    private fun evaluateReply(
        state: PortalBrokerCallState.AwaitingReply,
        reply: PortalFrame,
    ): PortalBrokerCallTransition {
        val request = state.request
        if (reply.requestId != request.requestId) return protocolViolation("request id mismatch")
        if (reply.method != request.method) return protocolViolation("method mismatch")
        return when (reply.kind) {
            PortalKind.Response -> PortalBrokerCallTransition(PortalBrokerCallState.ValidatingReply(request), PortalBrokerCallEffect.ValidatePayload(reply.payload))
            PortalKind.Error -> PortalBrokerCallTransition(PortalBrokerCallState.Completed, PortalBrokerCallEffect.RemoteError(reply.payload))
            PortalKind.CallbackYield -> evaluateCallbackYield(state, reply.payload)
            PortalKind.CallbackReply -> protocolViolation("unexpected callback reply frame")
            PortalKind.Request -> protocolViolation("unexpected request frame")
        }
    }

    private fun evaluateAbortAck(
        state: PortalBrokerCallState.AwaitingCallbackAbortAck,
        reply: PortalFrame,
    ): PortalBrokerCallTransition {
        val request = state.request
        if (reply.requestId != request.requestId) return protocolViolation("request id mismatch")
        if (reply.method != request.method) return protocolViolation("method mismatch")
        return when (reply.kind) {
            PortalKind.Error ->
                PortalBrokerCallTransition(
                    PortalBrokerCallState.Completed,
                    PortalBrokerCallEffect.CallbackAbortAcknowledged(reply.payload),
                )
            PortalKind.Response -> protocolViolation("forged response after host callback abort")
            PortalKind.CallbackYield -> protocolViolation("unexpected callback yield after host callback abort")
            PortalKind.CallbackReply -> protocolViolation("unexpected callback reply frame")
            PortalKind.Request -> protocolViolation("unexpected request frame")
        }
    }

    private fun evaluateCallbackYield(
        state: PortalBrokerCallState.AwaitingReply,
        payload: PortalPayload,
    ): PortalBrokerCallTransition {
        if (state.callbackHops >= state.maxCallbackHops) {
            return protocolViolation("callback hop limit exceeded (${state.maxCallbackHops})")
        }
        val nextHop = state.callbackHops + 1
        return PortalBrokerCallTransition(
            PortalBrokerCallState.AwaitingReply(state.request, nextHop, state.maxCallbackHops),
            PortalBrokerCallEffect.ServiceCallback(payload, nextHop),
        )
    }

    private fun failed(reason: String) = PortalBrokerCallTransition(PortalBrokerCallState.Failed, PortalBrokerCallEffect.RecycleWorker(reason))

    private fun protocolViolation(reason: String) = PortalBrokerCallTransition(PortalBrokerCallState.Failed, PortalBrokerCallEffect.ProtocolViolation(reason))
}
