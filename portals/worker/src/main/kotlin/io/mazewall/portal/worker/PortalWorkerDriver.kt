package io.mazewall.portal.worker

import io.mazewall.platform.fd.FailureBoundary
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.wire.PortalDeclaredExceptionMapper
import io.mazewall.portal.wire.PortalMethod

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

internal interface PortalWorkerTransport : Retireable {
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
        ResourceRetirement.runWithCleanup(
            action = ::serve,
            cleanup = { attempt(transport::retire) },
        )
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

    private fun handle(received: PortalWorkerReceive.Frame) {
        val transition = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FrameReceived(received.frame))
        state = transition.state
        val dispatch = transition as? PortalWorkerTransition.Dispatch ?: run {
            Capability.closeAll(received.capabilities)
            return
        }
        val outcome =
            FailureBoundary.runCatchingAll(
                action = {
                    DispatchOutcome.Succeeded(
                        dispatcher.dispatch(
                            dispatch.request.method,
                            dispatch.request.payload.unsafeBytes(),
                            received.capabilities,
                        ),
                    )
                },
                onFailure = { failure -> DispatchOutcome.Failed(unwrapInvocation(failure)) },
            )
        val capabilityRetirement = ResourceRetirement()
        capabilityRetirement.attempt { Capability.closeAll(received.capabilities) }
        val capabilityFailure = capabilityRetirement.finishFailure()
        val dispatchEvent =
            when (outcome) {
                is DispatchOutcome.Succeeded -> {
                    if (capabilityFailure != null) {
                        state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
                        raiseWorkerFailure(capabilityFailure)
                    }
                    PortalWorkerEvent.DispatchSucceeded(PortalPayload.wrapOwned(outcome.payload))
                }
                is DispatchOutcome.Failed -> failedDispatchEvent(outcome.cause, capabilityFailure)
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
        ResourceRetirement.runWithFailureRollback(
            action = {
                transport.send(sending.frame)
                state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.ReplySucceeded).state
            },
            rollback = { failure ->
                state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.ReplyFailed(failure.message ?: "reply failed")).state
            },
        )
    }

    private fun failedDispatchEvent(
        rawFailure: Throwable,
        capabilityFailure: Throwable?,
    ): PortalWorkerEvent.DispatchFailed {
        val declaredFailure = rawFailure as? PortalDeclaredExceptionMapper.DeclaredFailure
        val actualFailure = declaredFailure?.cause ?: rawFailure
        if (actualFailure !is Exception || actualFailure is PortalMalformedPayloadException) {
            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
            capabilityFailure?.takeIf { it !== actualFailure }?.let(actualFailure::addSuppressed)
            raiseWorkerFailure(actualFailure)
        }
        if (capabilityFailure != null) {
            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
            if (actualFailure !== capabilityFailure) capabilityFailure.addSuppressed(actualFailure)
            raiseWorkerFailure(capabilityFailure)
        }
        val rawMessage = actualFailure.message ?: actualFailure::class.java.simpleName
        val failure =
            PortalRemoteFailure(
                actualFailure::class.java.name,
                rawMessage.take(MAX_ERROR_MESSAGE_LENGTH),
                sanitizeStackSummary(actualFailure),
                declaredFailure?.declaredIndex ?: PortalRemoteFailureCodec.UNDECLARED_INDEX,
            )
        return PortalWorkerEvent.DispatchFailed(PortalPayload.wrapOwned(PortalRemoteFailureCodec.encode(failure)))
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

    private fun sanitizeStackSummary(failure: Throwable): List<String> =
        failure.stackTrace
            .take(PortalRemoteFailureCodec.MAX_STACK_FRAMES)
            .map { frame ->
                val className = sanitizeFrameToken(frame.className)
                val methodName = sanitizeFrameToken(frame.methodName)
                val fileName = sanitizeFrameToken(frame.fileName ?: "Unknown Source")
                val line = if (frame.lineNumber >= 0) frame.lineNumber.toString() else "unknown"
                "$className.$methodName($fileName:$line)"
                    .ifBlank { "unknown" }
                    .take(PortalRemoteFailureCodec.MAX_FRAME_LENGTH)
            }

    private fun sanitizeFrameToken(raw: String): String =
        buildString(raw.length) {
            for (ch in raw) {
                append(if (ch.isISOControl()) '?' else ch)
            }
        }

    private sealed interface DispatchOutcome {
        class Succeeded(
            val payload: ByteArray,
        ) : DispatchOutcome

        data class Failed(
            val cause: Throwable,
        ) : DispatchOutcome
    }

    private companion object {
        const val MAX_UNWRAP_DEPTH = 16
        const val MAX_ERROR_MESSAGE_LENGTH = 4096
    }
}

private fun raiseWorkerFailure(failure: Throwable): Nothing = throw failure
