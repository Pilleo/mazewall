package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.internal.PortalBrokerCallEffect
import dev.mazewall.portal.internal.PortalBrokerCallEvent
import dev.mazewall.portal.internal.PortalBrokerCallMachine
import dev.mazewall.portal.internal.PortalBrokerCallState
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class PortalBrokerCallMachineTest {
    @Test
    fun `accepts a response for the active request and releases only after reply validation`() {
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(1), 0)
        val response = PortalFrame(PortalKind.Response, 7, PortalMethod.Echo, byteArrayOf(2), 0)

        val waiting = PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(request))
        val validating = PortalBrokerCallMachine.evaluate(waiting.state, PortalBrokerCallEvent.ReplyReceived(response))

        assertEquals(PortalBrokerCallState.ValidatingReply(request), validating.state)
        assertEquals(PortalBrokerCallEffect.ValidatePayload(response.payload), validating.effect)

        val released = PortalBrokerCallMachine.evaluate(validating.state, PortalBrokerCallEvent.ReplyValidated)
        assertEquals(PortalBrokerCallState.Completed, released.state)
        assertEquals(PortalBrokerCallEffect.ReleaseWorker, released.effect)
    }

    @Test
    fun `malformed reply validation transitions from ValidatingReply to Failed with ProtocolViolation`() {
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(1), 0)
        val response = PortalFrame(PortalKind.Response, 7, PortalMethod.Echo, byteArrayOf(2), 0)
        val validating = PortalBrokerCallMachine.evaluate(
            PortalBrokerCallState.AwaitingReply(request),
            PortalBrokerCallEvent.ReplyReceived(response),
        )

        val failed = PortalBrokerCallMachine.evaluate(validating.state, PortalBrokerCallEvent.ReplyValidationFailed("trailing bytes"))

        assertEquals(PortalBrokerCallState.Failed, failed.state)
        assertEquals(PortalBrokerCallEffect.ProtocolViolation("trailing bytes"), failed.effect)
        val postTerminal = PortalBrokerCallMachine.evaluate(failed.state, PortalBrokerCallEvent.ReplyValidated)
        assertEquals(
            PortalBrokerCallEffect.PostTerminalObservation(PortalBrokerCallState.Failed, PortalBrokerCallEvent.ReplyValidated),
            postTerminal.effect,
        )
    }

    @Test
    fun `reply validation events out of order and transport failure during validation fail closed`() {
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, ByteArray(0), 0)
        val response = PortalFrame(PortalKind.Response, 7, PortalMethod.Echo, ByteArray(0), 0)

        assertEquals(
            PortalBrokerCallEffect.ProtocolViolation("reply validated before request"),
            PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.ReplyValidated).effect,
        )
        assertEquals(
            PortalBrokerCallEffect.ProtocolViolation("bad"),
            PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.ReplyValidationFailed("bad")).effect,
        )
        assertEquals(
            PortalBrokerCallEffect.ProtocolViolation("reply validated before reply received"),
            PortalBrokerCallMachine.evaluate(PortalBrokerCallState.AwaitingReply(request), PortalBrokerCallEvent.ReplyValidated).effect,
        )
        assertEquals(
            PortalBrokerCallEffect.ProtocolViolation("bad"),
            PortalBrokerCallMachine.evaluate(PortalBrokerCallState.AwaitingReply(request), PortalBrokerCallEvent.ReplyValidationFailed("bad")).effect,
        )
        assertEquals(
            PortalBrokerCallEffect.ProtocolViolation("request sent while validating reply"),
            PortalBrokerCallMachine.evaluate(PortalBrokerCallState.ValidatingReply(request), PortalBrokerCallEvent.RequestSent(request)).effect,
        )
        assertEquals(
            PortalBrokerCallEffect.ProtocolViolation("duplicate reply while validating reply"),
            PortalBrokerCallMachine.evaluate(PortalBrokerCallState.ValidatingReply(request), PortalBrokerCallEvent.ReplyReceived(response)).effect,
        )
        val transportFailed = PortalBrokerCallMachine.evaluate(
            PortalBrokerCallState.ValidatingReply(request),
            PortalBrokerCallEvent.TransportFailed,
        )
        assertEquals(PortalBrokerCallState.Failed, transportFailed.state)
        assertEquals(PortalBrokerCallEffect.RecycleWorker("portal RPC failed"), transportFailed.effect)
    }

    @Test
    fun `rejects a mismatched response id and accepts a remote error`() {
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, ByteArray(0), 0)
        val waiting = PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(request))

        val mismatch = PortalBrokerCallMachine.evaluate(
            waiting.state,
            PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.Response, 8, PortalMethod.Echo, ByteArray(0), 0)),
        )
        val errorPayload = PortalRemoteFailureCodec.encode(PortalRemoteFailure("fixture.Invalid", "no"))
        val remoteError = PortalBrokerCallMachine.evaluate(
            waiting.state,
            PortalBrokerCallEvent.ReplyReceived(
                PortalFrame(
                    PortalKind.Error,
                    7,
                    PortalMethod.Echo,
                    errorPayload,
                    0,
                ),
            ),
        )

        assertEquals(PortalBrokerCallEffect.ProtocolViolation("request id mismatch"), mismatch.effect)
        assertEquals(PortalBrokerCallEffect.RemoteError(PortalPayload(errorPayload)), remoteError.effect)
    }

    @Test
    fun `rejects a response for a different method`() {
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, ByteArray(0), 0)
        val waiting = PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(request))

        val mismatch = PortalBrokerCallMachine.evaluate(
            waiting.state,
            PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.Response, 7, PortalMethod.Checksum, ByteArray(0), 0)),
        )

        assertEquals(PortalBrokerCallEffect.ProtocolViolation("method mismatch"), mismatch.effect)
    }

    @Test
    fun `reply without a request is a protocol violation`() {
        val reply = PortalFrame(PortalKind.Response, 7, PortalMethod.Echo, ByteArray(0), 0)

        val violation = PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.ReplyReceived(reply))

        assertTrue(violation.state is PortalBrokerCallState.Failed)
        assertEquals(PortalBrokerCallEffect.ProtocolViolation("reply received before request"), violation.effect)
    }

    @Test
    fun `transport failure requires worker recycle`() {
        val failed = PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.TransportFailed)

        assertTrue(failed.state is PortalBrokerCallState.Failed)
        assertEquals(PortalBrokerCallEffect.RecycleWorker("portal RPC failed"), failed.effect)
    }

    @Test
    fun `post terminal events are explicit observations`() {
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, ByteArray(0), 0)
        val validating = PortalBrokerCallMachine.evaluate(
            PortalBrokerCallState.AwaitingReply(request),
            PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.Response, 7, PortalMethod.Echo, ByteArray(0), 0)),
        )
        val completed = PortalBrokerCallMachine.evaluate(validating.state, PortalBrokerCallEvent.ReplyValidated)

        val observed = PortalBrokerCallMachine.evaluate(completed.state, PortalBrokerCallEvent.TransportFailed)

        assertEquals(
            PortalBrokerCallEffect.PostTerminalObservation(PortalBrokerCallState.Completed, PortalBrokerCallEvent.TransportFailed),
            observed.effect,
        )
    }

    data class MatrixCell(
        val label: String,
        val state: PortalBrokerCallState,
        val event: PortalBrokerCallEvent,
        val expectedState: PortalBrokerCallState,
        val expectedEffect: PortalBrokerCallEffect,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("fullStateEventMatrix")
    fun `full 6x10 cartesian matrix verifies every state and event pair`(cell: MatrixCell) {
        val transition = PortalBrokerCallMachine.evaluate(cell.state, cell.event)
        assertEquals(cell.expectedState, transition.state)
        assertEquals(cell.expectedEffect, transition.effect)
    }

    companion object {
        @JvmStatic
        fun fullStateEventMatrix(): Stream<MatrixCell> {
            val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(1), 0)
            val responseFrame = PortalFrame(PortalKind.Response, 7, PortalMethod.Echo, byteArrayOf(2), 0)
            val errorFrame = PortalFrame(PortalKind.Error, 7, PortalMethod.Echo, byteArrayOf(3), 0)
            val requestReplyFrame = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(4), 0)
            val wrongIdFrame = PortalFrame(PortalKind.Response, 8, PortalMethod.Echo, byteArrayOf(5), 0)
            val wrongMethodFrame = PortalFrame(PortalKind.Response, 7, PortalMethod.Checksum, byteArrayOf(6), 0)

            val states =
                listOf(
                    "Idle" to PortalBrokerCallState.Idle,
                    "AwaitingReply" to PortalBrokerCallState.AwaitingReply(request),
                    "AwaitingCallbackAbortAck" to PortalBrokerCallState.AwaitingCallbackAbortAck(request),
                    "ValidatingReply" to PortalBrokerCallState.ValidatingReply(request),
                    "Completed" to PortalBrokerCallState.Completed,
                    "Failed" to PortalBrokerCallState.Failed,
                )
            val events =
                listOf(
                    "RequestSent" to PortalBrokerCallEvent.RequestSent(request),
                    "ReplyReceived(Response)" to PortalBrokerCallEvent.ReplyReceived(responseFrame),
                    "ReplyReceived(Error)" to PortalBrokerCallEvent.ReplyReceived(errorFrame),
                    "ReplyReceived(Request)" to PortalBrokerCallEvent.ReplyReceived(requestReplyFrame),
                    "ReplyReceived(WrongId)" to PortalBrokerCallEvent.ReplyReceived(wrongIdFrame),
                    "ReplyReceived(WrongMethod)" to PortalBrokerCallEvent.ReplyReceived(wrongMethodFrame),
                    "CallbackHostAborted" to PortalBrokerCallEvent.CallbackHostAborted,
                    "ReplyValidated" to PortalBrokerCallEvent.ReplyValidated,
                    "ReplyValidationFailed" to PortalBrokerCallEvent.ReplyValidationFailed("bad payload"),
                    "TransportFailed" to PortalBrokerCallEvent.TransportFailed,
                )

            return states.stream().flatMap { (stateLabel, state) ->
                events.stream().map { (eventLabel, event) ->
                    val (expectedState, expectedEffect) =
                        expectedOutcome(
                            state = state,
                            event = event,
                            request = request,
                            responsePayload = responseFrame.payload,
                            errorPayload = errorFrame.payload,
                        )
                    MatrixCell("$stateLabel x $eventLabel", state, event, expectedState, expectedEffect)
                }
            }
        }

        private fun expectedOutcome(
            state: PortalBrokerCallState,
            event: PortalBrokerCallEvent,
            request: PortalFrame,
            responsePayload: PortalPayload,
            errorPayload: PortalPayload,
        ): Pair<PortalBrokerCallState, PortalBrokerCallEffect> =
            when (state) {
                PortalBrokerCallState.Completed,
                PortalBrokerCallState.Failed,
                -> state to PortalBrokerCallEffect.PostTerminalObservation(state, event)
                PortalBrokerCallState.Idle -> expectedIdleOutcome(event)
                is PortalBrokerCallState.AwaitingReply -> expectedAwaitingOutcome(event, request, responsePayload, errorPayload)
                is PortalBrokerCallState.AwaitingCallbackAbortAck -> expectedAbortAckOutcome(event, request, errorPayload)
                is PortalBrokerCallState.ValidatingReply -> expectedValidatingOutcome(event)
            }

        private fun expectedIdleOutcome(event: PortalBrokerCallEvent): Pair<PortalBrokerCallState, PortalBrokerCallEffect> =
            when (event) {
                is PortalBrokerCallEvent.RequestSent ->
                    PortalBrokerCallState.AwaitingReply(event.request) to PortalBrokerCallEffect.AwaitReply
                is PortalBrokerCallEvent.ReplyReceived ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("reply received before request")
                PortalBrokerCallEvent.CallbackHostAborted ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("callback host abort before request")
                PortalBrokerCallEvent.ReplyValidated ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("reply validated before request")
                is PortalBrokerCallEvent.ReplyValidationFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation(event.reason)
                PortalBrokerCallEvent.TransportFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.RecycleWorker("portal RPC failed")
            }

        private fun expectedAwaitingOutcome(
            event: PortalBrokerCallEvent,
            request: PortalFrame,
            responsePayload: PortalPayload,
            errorPayload: PortalPayload,
        ): Pair<PortalBrokerCallState, PortalBrokerCallEffect> =
            when (event) {
                is PortalBrokerCallEvent.RequestSent ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("request sent while awaiting reply")
                PortalBrokerCallEvent.CallbackHostAborted ->
                    PortalBrokerCallState.AwaitingCallbackAbortAck(request) to PortalBrokerCallEffect.AwaitReply
                PortalBrokerCallEvent.ReplyValidated ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("reply validated before reply received")
                is PortalBrokerCallEvent.ReplyValidationFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation(event.reason)
                PortalBrokerCallEvent.TransportFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.RecycleWorker("portal RPC failed")
                is PortalBrokerCallEvent.ReplyReceived ->
                    expectedReplyOutcome(request, event.reply, responsePayload, errorPayload)
            }

        private fun expectedAbortAckOutcome(
            event: PortalBrokerCallEvent,
            request: PortalFrame,
            errorPayload: PortalPayload,
        ): Pair<PortalBrokerCallState, PortalBrokerCallEffect> =
            when (event) {
                is PortalBrokerCallEvent.RequestSent ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("request sent while awaiting callback abort ack")
                PortalBrokerCallEvent.CallbackHostAborted ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("duplicate callback host abort")
                PortalBrokerCallEvent.ReplyValidated ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("reply validated while awaiting callback abort ack")
                is PortalBrokerCallEvent.ReplyValidationFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation(event.reason)
                PortalBrokerCallEvent.TransportFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.RecycleWorker("portal RPC failed")
                is PortalBrokerCallEvent.ReplyReceived ->
                    when {
                        event.reply.requestId != request.requestId ->
                            PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("request id mismatch")
                        event.reply.method != request.method ->
                            PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("method mismatch")
                        event.reply.kind == PortalKind.Error ->
                            PortalBrokerCallState.Completed to PortalBrokerCallEffect.CallbackAbortAcknowledged(errorPayload)
                        event.reply.kind == PortalKind.Response ->
                            PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("forged response after host callback abort")
                        else ->
                            PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("unexpected request frame")
                    }
            }

        private fun expectedValidatingOutcome(event: PortalBrokerCallEvent): Pair<PortalBrokerCallState, PortalBrokerCallEffect> =
            when (event) {
                PortalBrokerCallEvent.ReplyValidated ->
                    PortalBrokerCallState.Completed to PortalBrokerCallEffect.ReleaseWorker
                PortalBrokerCallEvent.CallbackHostAborted ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("callback host abort while validating reply")
                is PortalBrokerCallEvent.ReplyValidationFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation(event.reason)
                PortalBrokerCallEvent.TransportFailed ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.RecycleWorker("portal RPC failed")
                is PortalBrokerCallEvent.RequestSent ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("request sent while validating reply")
                is PortalBrokerCallEvent.ReplyReceived ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("duplicate reply while validating reply")
            }

        private fun expectedReplyOutcome(
            request: PortalFrame,
            reply: PortalFrame,
            responsePayload: PortalPayload,
            errorPayload: PortalPayload,
        ): Pair<PortalBrokerCallState, PortalBrokerCallEffect> =
            when {
                reply.requestId != request.requestId ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("request id mismatch")
                reply.method != request.method ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("method mismatch")
                reply.kind == PortalKind.Response ->
                    PortalBrokerCallState.ValidatingReply(request) to PortalBrokerCallEffect.ValidatePayload(responsePayload)
                reply.kind == PortalKind.Error ->
                    PortalBrokerCallState.Completed to PortalBrokerCallEffect.RemoteError(errorPayload)
                else ->
                    PortalBrokerCallState.Failed to PortalBrokerCallEffect.ProtocolViolation("unexpected request frame")
            }
    }
}
