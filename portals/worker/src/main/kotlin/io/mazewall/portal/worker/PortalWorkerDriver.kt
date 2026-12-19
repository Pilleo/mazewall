package io.mazewall.portal.worker

import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalFrame
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalMethod
import io.mazewall.portal.PortalPayload
import io.mazewall.portal.PortalRemoteFailure
import io.mazewall.portal.PortalRemoteFailureCodec

internal sealed interface PortalWorkerReceive {
    data class Frame(
        val frame: PortalFrame,
        val capabilities: List<Capability.ReadFd> = emptyList(),
    ) : PortalWorkerReceive

    data object Idle : PortalWorkerReceive

    data object PeerClosed : PortalWorkerReceive

    data class Failure(
        val cause: Exception,
    ) : PortalWorkerReceive
}

internal interface PortalWorkerTransport : AutoCloseable {
    fun receive(): PortalWorkerReceive

    fun send(frame: PortalFrame)
}

internal fun interface PortalWorkerDispatcher {
    fun dispatch(
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray
}

/** Authoritative one-request-at-a-time worker loop with injected I/O and dispatch boundaries. */
internal class PortalWorkerDriver(
    private val transport: PortalWorkerTransport,
    private val dispatcher: PortalWorkerDispatcher,
) {
    var state: PortalWorkerState = PortalWorkerState.AwaitingRequest
        private set

    fun run() {
        val primaryFailure = captureFailure(::serve)
        val cleanupFailure = captureFailure(transport::close)
        val terminal = cleanupFailure?.let { CleanupFailures.merge(primaryFailure, it) } ?: primaryFailure
        if (terminal != null) throw terminal
    }

    private fun serve() {
        try {
            serve@ while (state != PortalWorkerState.Stopped) {
                when (val received = transport.receive()) {
                    PortalWorkerReceive.Idle -> state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.IdleTick).state
                    PortalWorkerReceive.PeerClosed -> {
                        state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.PeerClosed).state
                        break@serve
                    }
                    is PortalWorkerReceive.Failure -> {
                        state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalFailure).state
                        throw received.cause
                    }
                    is PortalWorkerReceive.Frame -> handle(received)
                }
            }
        } finally {
            if (state != PortalWorkerState.Stopped) {
                state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalFailure).state
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain reply/close failure so independent driver teardown completes with fatal precedence.
    @Suppress("TooGenericExceptionCaught")
    private fun captureFailure(action: () -> Unit): Throwable? =
        try {
            action()
            null
        } catch (failure: Throwable) {
            failure
        }

    // Dispatch, capability retirement, and reply transmission are distinct terminal boundaries;
    // fatal failures must retain their identity and a failed send must never append another frame.
    @Suppress("TooGenericExceptionCaught")
    private fun handle(received: PortalWorkerReceive.Frame) {
        val transition = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FrameReceived(received.frame))
        state = transition.state
        val dispatch = transition as? PortalWorkerTransition.Dispatch ?: run {
            Capability.closeAll(received.capabilities)
            return
        }
        var result: ByteArray? = null
        var dispatchFailure: Throwable? = null
        try {
            result = dispatcher.dispatch(
                dispatch.request.method,
                dispatch.request.payload.copyToByteArray(),
                received.capabilities,
            )
        } catch (failure: Throwable) {
            dispatchFailure = unwrapInvocation(failure)
        }
        val capabilityFailure = captureFailure { Capability.closeAll(received.capabilities) }
        val actualFailure = dispatchFailure
        if (actualFailure != null && (actualFailure !is Exception || actualFailure is PortalMalformedPayloadException)) {
            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
            capabilityFailure?.takeIf { it !== actualFailure }?.let(actualFailure::addSuppressed)
            raiseWorkerFailure(actualFailure)
        }
        if (capabilityFailure != null) {
            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
            actualFailure?.takeIf { it !== capabilityFailure }?.let(capabilityFailure::addSuppressed)
            raiseWorkerFailure(capabilityFailure)
        }
        val dispatchEvent = if (actualFailure == null) {
            PortalWorkerEvent.DispatchSucceeded(PortalPayload(checkNotNull(result)))
        } else {
            val rawMessage = actualFailure.message ?: actualFailure::class.java.simpleName
            val failure =
                PortalRemoteFailure(
                    actualFailure::class.java.name,
                    rawMessage.take(MAX_ERROR_MESSAGE_LENGTH),
                )
            PortalWorkerEvent.DispatchFailed(PortalPayload(PortalRemoteFailureCodec.encode(failure)))
        }
        val sending = when (val replyTransition = PortalWorkerMachine.evaluate(state, dispatchEvent)) {
            is PortalWorkerTransition.Send -> replyTransition
            is PortalWorkerTransition.Dispatch,
            is PortalWorkerTransition.ProtocolViolation,
            is PortalWorkerTransition.Await,
            is PortalWorkerTransition.Close,
            is PortalWorkerTransition.PostTerminalObservation,
            -> error("Expected Send transition for dispatch outcome, got $replyTransition")
        }
        state = sending.state
        try {
            transport.send(sending.frame)
            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.ReplySucceeded).state
        } catch (failure: Throwable) {
            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.ReplyFailed(failure.message ?: "reply failed")).state
            raiseWorkerFailure(failure)
        }
    }

    private fun unwrapInvocation(
        failure: Throwable,
        depth: Int = 0,
        seen: MutableSet<Int> = mutableSetOf(),
    ): Throwable {
        if (depth >= MAX_UNWRAP_DEPTH || !seen.add(System.identityHashCode(failure))) return failure
        return if (failure is java.lang.reflect.InvocationTargetException && failure.targetException != null) {
            unwrapInvocation(failure.targetException, depth + 1, seen)
        } else {
            failure
        }
    }

    private companion object {
        const val MAX_UNWRAP_DEPTH = 16
        const val MAX_ERROR_MESSAGE_LENGTH = 4096
    }
}

private fun raiseWorkerFailure(failure: Throwable): Nothing = throw failure
