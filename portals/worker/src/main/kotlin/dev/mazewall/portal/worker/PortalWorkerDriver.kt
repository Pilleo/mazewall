// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.worker

import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalHandleTableScope
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import dev.mazewall.portal.wire.WorkerHandleTable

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

    fun maxSendPayloadBytes(): Int = PortalFrame.MAX_PAYLOAD

    fun supportsFdTransfer(): Boolean = true
}

internal fun interface PortalWorkerDispatcher {
    fun dispatch(
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray

    fun supportsCallbacks(method: PortalMethod): Boolean = false

    fun dispatchWithCallbacks(
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
        callbackSink: PortalWorkerCallbackSink?,
    ): ByteArray = dispatch(method, payload, capabilities)

    fun releaseHandles(
        table: WorkerHandleTable,
        payload: ByteArray,
    ): ByteArray = PortalHandleTableScope.handleReleasePayload(table, payload)
}

/** Authoritative worker loop supporting sequential (`maxConcurrency == 1`) and opt-in multiplexed dispatch. */
internal class PortalWorkerDriver(
    private val transport: PortalWorkerTransport,
    private val dispatcher: PortalWorkerDispatcher,
    private val maxConcurrency: Int = 1,
    private val callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults(),
    private val maxHandles: Int = PortalWorkerArgs.DEFAULT_MAX_HANDLES_PER_WORKER,
) {
    init {
        require(maxConcurrency in 1..PortalWorkerArgs.MAX_CONCURRENCY_PER_WORKER) {
            "portal worker maxConcurrency must be in 1..${PortalWorkerArgs.MAX_CONCURRENCY_PER_WORKER}"
        }
        require(maxHandles in 1..PortalWorkerArgs.MAX_HANDLES_PER_WORKER_LIMIT) {
            "portal worker maxHandles must be in 1..${PortalWorkerArgs.MAX_HANDLES_PER_WORKER_LIMIT}"
        }
    }

    private val handleTable = WorkerHandleTable(maxEntries = maxHandles)

    constructor(
        transport: PortalWorkerTransport,
        dispatcher: PortalWorkerDispatcher,
    ) : this(transport, dispatcher, maxConcurrency = 1, callbackLimits = PortalCallbackLimits.defaults())

    constructor(
        transport: PortalWorkerTransport,
        dispatcher: PortalWorkerDispatcher,
        maxConcurrency: Int,
        maxCallbackHops: Int,
    ) : this(
        transport = transport,
        dispatcher = dispatcher,
        maxConcurrency = maxConcurrency,
        callbackLimits = PortalCallbackLimits(maxCallbacksPerCall = maxCallbackHops),
    )

    @Volatile
    var state: PortalWorkerState = PortalWorkerState.AwaitingRequest
        private set

    fun run() {
        ResourceRetirement.runWithCleanup(
            action = {
                if (maxConcurrency == 1) {
                    serve()
                } else {
                    PortalWorkerMuxRunner(
                        transport = transport,
                        dispatcher = dispatcher,
                        maxConcurrency = maxConcurrency,
                        callbackLimits = callbackLimits,
                        handleTable = handleTable,
                        isStopped = { state == PortalWorkerState.Stopped },
                        markStopped = { state = PortalWorkerState.Stopped },
                    ).run()
                }
            },
            cleanup = {
                attempt(handleTable::close)
                attempt(transport::retire)
            },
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
        val callbackSession =
            if (dispatcher.supportsCallbacks(dispatch.request.method)) {
                createSequentialCallbackSession()
            } else {
                null
            }
        val auxScope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = transport.supportsFdTransfer())
        val outcome =
            FailureBoundary.runCatchingAll(
                action = {
                    WorkerDispatchOutcome.Succeeded(
                        invokeSequentialMethod(dispatch, received.capabilities, auxScope, callbackSession),
                    )
                },
                onFailure = { failure -> WorkerDispatchOutcome.Failed(PortalWorkerFailureEncoder.unwrapInvocation(failure)) },
            )
        val sessionFailure = callbackSession?.closeIfIdle()
        val capabilityFailure = PortalWorkerMuxSupport.closeWorkerDispatchResources(auxScope, received.capabilities)
        val fatal = callbackSession?.fatalFailure ?: sessionFailure
        if (fatal != null) {
            capabilityFailure?.takeIf { it !== fatal }?.let(fatal::addSuppressed)
            if (state != PortalWorkerState.Stopped) {
                state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
            }
            PortalWorkerMuxSupport.raiseWorkerFailure(fatal)
        }
        val dispatchEvent =
            if (callbackSession?.isHostAborted == true) {
                if (capabilityFailure != null) {
                    state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
                    PortalWorkerMuxSupport.raiseWorkerFailure(capabilityFailure)
                }
                PortalWorkerEvent.DispatchFailed(PortalPayload.wrapOwned(PortalRemoteFailureCodec.hostAbortAckPayload()))
            } else {
                when (outcome) {
                    is WorkerDispatchOutcome.Succeeded -> {
                        if (capabilityFailure != null) {
                            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
                            PortalWorkerMuxSupport.raiseWorkerFailure(capabilityFailure)
                        }
                        PortalWorkerEvent.DispatchSucceeded(PortalPayload.wrapOwned(outcome.payload))
                    }
                    is WorkerDispatchOutcome.Failed -> failedDispatchEvent(outcome.cause, capabilityFailure)
                }
            }
        sendSequentialReply(dispatchEvent)
    }

    private fun invokeSequentialMethod(
        dispatch: PortalWorkerTransition.Dispatch,
        capabilities: List<Capability.ReadFd>,
        auxScope: PortalAuxiliaryDescriptors.WorkerScope,
        callbackSession: PortalWorkerCallbackSession?,
    ): ByteArray {
        if (dispatch.request.method == PortalInternalMethods.HANDLE_RELEASE) {
            require(capabilities.isEmpty()) { "HANDLE_RELEASE must not carry file descriptors" }
            return dispatcher.releaseHandles(handleTable, dispatch.request.payload.unsafeBytes())
        }
        return PortalHandleTableScope.withTable(handleTable) {
            PortalAuxiliaryDescriptors.withScope(auxScope) {
                dispatcher.dispatchWithCallbacks(
                    dispatch.request.method,
                    dispatch.request.payload.unsafeBytes(),
                    capabilities,
                    callbackSession,
                )
            }
        }
    }

    private fun sendSequentialReply(dispatchEvent: PortalWorkerEvent) {
        val sending =
            when (val replyTransition = PortalWorkerMachine.evaluate(state, dispatchEvent)) {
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

    private fun createSequentialCallbackSession(): PortalWorkerCallbackSession =
        PortalWorkerCallbackSession(
            maxCallbackHops = callbackLimits.maxCallbacksPerCall,
            maxCallbackRequestBytes = PortalWorkerCallbackSession.effectiveMaxRequestBytes(callbackLimits, transport.maxSendPayloadBytes()),
            maxCallbackResponseBytes = callbackLimits.maxCallbackResponseBytes,
            exchangeWire = ::exchangeSequentialCallback,
            onFatal = {
                if (state != PortalWorkerState.Stopped) {
                    state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalFailure).state
                }
            },
        )

    private fun exchangeSequentialCallback(yieldPayload: ByteArray): ByteArray {
        val transition =
            PortalWorkerMachine.evaluate(
                state,
                PortalWorkerEvent.CallbackRequested(PortalPayload.wrapOwned(yieldPayload), callbackLimits.maxCallbacksPerCall),
            )
        state = transition.state
        val send =
            transition as? PortalWorkerTransition.Send
                ?: throw PortalCallException((transition as? PortalWorkerTransition.ProtocolViolation)?.reason ?: "callback protocol violation")
        transport.send(send.frame)
        return awaitSequentialCallbackReply()
    }

    private fun awaitSequentialCallbackReply(): ByteArray {
        while (true) {
            when (val received = transport.receive()) {
                PortalWorkerReceive.Idle -> state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.IdleTick).state
                PortalWorkerReceive.PeerClosed -> {
                    state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.PeerClosed).state
                    throw PortalPeerClosedException()
                }
                is PortalWorkerReceive.Failure -> throw received.cause
                is PortalWorkerReceive.Frame -> return acceptSequentialCallbackReplyFrame(received.frame, received.capabilities)
            }
        }
    }

    private fun acceptSequentialCallbackReplyFrame(
        frame: PortalFrame,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray {
        if (capabilities.isNotEmpty()) {
            val cleanupFailure = PortalWorkerMuxSupport.closeWorkerCapabilitiesOutcome(capabilities)
            val failure = PortalCallException("unexpected file descriptors on callback reply")
            cleanupFailure?.takeIf { it !== failure }?.let(failure::addSuppressed)
            throw failure
        }
        val transition = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.CallbackReplyReceived(frame))
        state = transition.state
        if (transition !is PortalWorkerTransition.Await) {
            throw PortalCallException((transition as? PortalWorkerTransition.ProtocolViolation)?.reason ?: "invalid callback reply")
        }
        return frame.payload.unsafeBytes()
    }

    private fun failedDispatchEvent(
        rawFailure: Throwable,
        capabilityFailure: Throwable?,
    ): PortalWorkerEvent.DispatchFailed =
        PortalWorkerEvent.DispatchFailed(
            requireNotNull(
                PortalWorkerFailureEncoder.buildErrorPayload(rawFailure, capabilityFailure, transport.maxSendPayloadBytes()) { fatal ->
                    state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
                    PortalWorkerMuxSupport.raiseWorkerFailure(fatal)
                },
            ),
        )
}
