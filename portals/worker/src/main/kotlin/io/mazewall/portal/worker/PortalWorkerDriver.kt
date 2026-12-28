package io.mazewall.portal.worker

import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FailureBoundary
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalPeerClosedException
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.wire.PortalAuxiliaryDescriptors
import io.mazewall.portal.wire.PortalCallbackChannel
import io.mazewall.portal.wire.PortalDeclaredExceptionMapper
import io.mazewall.portal.wire.PortalMethod
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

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
}

internal fun interface PortalWorkerDispatcher {
    fun dispatch(
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray
}

/** Authoritative worker loop supporting sequential (`maxConcurrency == 1`) and opt-in multiplexed dispatch. */
internal class PortalWorkerDriver(
    private val transport: PortalWorkerTransport,
    private val dispatcher: PortalWorkerDispatcher,
    private val maxConcurrency: Int = 1,
    private val maxCallbackHops: Int = PortalWorkerMachine.DEFAULT_MAX_CALLBACK_HOPS,
) {
    init {
        require(maxConcurrency in 1..io.mazewall.portal.spi.PortalWorkerArgs.MAX_CONCURRENCY_PER_WORKER) {
            "portal worker maxConcurrency must be in 1..${io.mazewall.portal.spi.PortalWorkerArgs.MAX_CONCURRENCY_PER_WORKER}"
        }
        require(maxCallbackHops >= 0) { "portal worker maxCallbackHops must be non-negative" }
    }

    constructor(
        transport: PortalWorkerTransport,
        dispatcher: PortalWorkerDispatcher,
    ) : this(transport, dispatcher, maxConcurrency = 1, maxCallbackHops = PortalWorkerMachine.DEFAULT_MAX_CALLBACK_HOPS)

    @Volatile
    var state: PortalWorkerState = PortalWorkerState.AwaitingRequest
        private set

    private val sendLock = ReentrantLock()
    private val stateLock = Any()

    fun run() {
        ResourceRetirement.runWithCleanup(
            action = { if (maxConcurrency == 1) serve() else serveMultiplexed() },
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

    private fun serveMultiplexed() {
        val executor = Executors.newThreadPerTaskExecutor(
            Thread
                .ofPlatform()
                .daemon(true)
                .name("portal-worker-dispatch-", 0)
                .inheritInheritableThreadLocals(false)
                .factory(),
        )
        val permits = Semaphore(maxConcurrency, true)
        val fatalFailure = AtomicReference<Throwable?>()
        try {
            serveMultiplexedLoop(executor, permits, fatalFailure)
        } finally {
            executor.shutdown()
            awaitMultiplexedShutdown(executor, forceCancel = fatalFailure.get() != null)
            stopMultiplexed()
        }
        fatalFailure.get()?.let(::raiseWorkerFailure)
    }

    private fun serveMultiplexedLoop(
        executor: ExecutorService,
        permits: Semaphore,
        fatalFailure: AtomicReference<Throwable?>,
    ) {
        var keepServing = true
        while (keepServing && state != PortalWorkerState.Stopped && fatalFailure.get() == null) {
            keepServing = processMultiplexedReceive(transport.receive(), executor, permits, fatalFailure)
        }
    }

    private fun processMultiplexedReceive(
        received: PortalWorkerReceive,
        executor: ExecutorService,
        permits: Semaphore,
        fatalFailure: AtomicReference<Throwable?>,
    ): Boolean =
        when (received) {
            PortalWorkerReceive.Idle -> true
            PortalWorkerReceive.PeerClosed -> false
            is PortalWorkerReceive.Failure -> {
                failMultiplexed(fatalFailure, received.cause)
                false
            }
            is PortalWorkerReceive.Frame -> dispatchMultiplexedFrame(received, executor, permits, fatalFailure)
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture rejection Throwables so received capabilities always close and transport retires cleanly.
    @Suppress("TooGenericExceptionCaught")
    private fun dispatchMultiplexedFrame(
        received: PortalWorkerReceive.Frame,
        executor: ExecutorService,
        permits: Semaphore,
        fatalFailure: AtomicReference<Throwable?>,
    ): Boolean {
        if (received.frame.kind != PortalKind.Request) {
            closeCapabilitiesSafely(received.capabilities, fatalFailure)
            return false
        }
        if (!acquireDispatchPermitOrStop(permits, received.capabilities, fatalFailure)) {
            return false
        }
        return try {
            executor.execute {
                try {
                    handleMultiplexedFrame(received, fatalFailure)
                } finally {
                    permits.release()
                }
            }
            true
        } catch (rejected: Error) {
            permits.release()
            closeCapabilitiesSafely(received.capabilities, fatalFailure)
            failMultiplexed(fatalFailure, rejected)
            throw rejected
        } catch (rejected: Exception) {
            permits.release()
            closeCapabilitiesSafely(received.capabilities, fatalFailure)
            failMultiplexed(fatalFailure, rejected)
            false
        }
    }

    private fun acquireDispatchPermitOrStop(
        permits: Semaphore,
        capabilities: List<Capability.ReadFd>,
        fatalFailure: AtomicReference<Throwable?>,
    ): Boolean {
        while (state != PortalWorkerState.Stopped && fatalFailure.get() == null) {
            try {
                if (permits.tryAcquire(PERMIT_POLL_MS, TimeUnit.MILLISECONDS)) return true
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                closeCapabilitiesSafely(capabilities, fatalFailure)
                failMultiplexed(fatalFailure, interrupted)
                return false
            }
        }
        closeCapabilitiesSafely(capabilities, fatalFailure)
        return false
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Catch any unexpected Throwable in post-dispatch build/send so the worker fails closed instead of hanging the broker.
    @Suppress("TooGenericExceptionCaught")
    private fun handleMultiplexedFrame(
        received: PortalWorkerReceive.Frame,
        fatalFailure: AtomicReference<Throwable?>,
    ) {
        var capabilitiesClosed = false
        val auxScope = PortalAuxiliaryDescriptors.openWorkerScope()
        try {
            if (fatalFailure.get() != null) {
                capabilitiesClosed = true
                closeCapabilitiesSafely(received.capabilities, fatalFailure)
                return
            }
            val outcome =
                FailureBoundary.runCatchingAll(
                    action = {
                        PortalAuxiliaryDescriptors.withScope(auxScope) {
                            DispatchOutcome.Succeeded(
                                dispatcher.dispatch(
                                    received.frame.method,
                                    received.frame.payload.unsafeBytes(),
                                    received.capabilities,
                                ),
                            )
                        }
                    },
                    onFailure = { failure -> DispatchOutcome.Failed(unwrapInvocation(failure)) },
                )
            val capabilityFailure = closeDispatchResources(auxScope, received.capabilities)
            capabilitiesClosed = true
            val replyFrame = buildMultiplexedReply(received.frame, outcome, capabilityFailure, fatalFailure) ?: return
            sendMultiplexedReply(replyFrame, fatalFailure)
        } catch (unexpected: Error) {
            if (!capabilitiesClosed) closeDispatchResourcesSafely(auxScope, received.capabilities, fatalFailure)
            failMultiplexed(fatalFailure, unexpected)
            throw unexpected
        } catch (unexpected: Exception) {
            if (!capabilitiesClosed) closeDispatchResourcesSafely(auxScope, received.capabilities, fatalFailure)
            failMultiplexed(fatalFailure, unexpected)
        }
    }

    private fun buildMultiplexedReply(
        request: PortalFrame,
        outcome: DispatchOutcome,
        capabilityFailure: Throwable?,
        fatalFailure: AtomicReference<Throwable?>,
    ): PortalFrame? =
        when (outcome) {
            is DispatchOutcome.Succeeded -> {
                if (capabilityFailure != null) {
                    failMultiplexed(fatalFailure, capabilityFailure)
                    null
                } else {
                    PortalFrame(PortalKind.Response, request.requestId, request.method, PortalPayload.wrapOwned(outcome.payload), 0)
                }
            }
            is DispatchOutcome.Failed -> {
                buildErrorPayload(outcome.cause, capabilityFailure) { fatal ->
                    failMultiplexed(fatalFailure, fatal)
                    null
                }?.let { encoded ->
                    PortalFrame(PortalKind.Error, request.requestId, request.method, encoded, 0)
                }
            }
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Any reply transport Throwable must escalate as fatal and wake the receive loop via transport.retire().
    @Suppress("TooGenericExceptionCaught")
    private fun sendMultiplexedReply(
        replyFrame: PortalFrame,
        fatalFailure: AtomicReference<Throwable?>,
    ) {
        try {
            sendLock.withLock {
                if (fatalFailure.get() == null) {
                    transport.send(replyFrame)
                }
            }
        } catch (sendFailure: Error) {
            failMultiplexed(fatalFailure, sendFailure)
            throw sendFailure
        } catch (sendFailure: Exception) {
            failMultiplexed(fatalFailure, sendFailure)
        }
    }

    private fun closeDispatchResources(
        auxScope: PortalAuxiliaryDescriptors.WorkerScope,
        capabilities: List<Capability.ReadFd>,
    ): Throwable? {
        val retirement = ResourceRetirement()
        retirement.attempt { auxScope.close() }
        if (capabilities.isNotEmpty()) {
            retirement.attempt { Capability.closeAll(capabilities) }
        }
        return retirement.finishFailure()
    }

    private fun closeDispatchResourcesSafely(
        auxScope: PortalAuxiliaryDescriptors.WorkerScope,
        capabilities: List<Capability.ReadFd>,
        fatalFailure: AtomicReference<Throwable?>,
    ) {
        closeDispatchResources(auxScope, capabilities)?.let { failure ->
            failMultiplexed(fatalFailure, failure)
        }
    }

    private fun closeCapabilitiesOutcome(capabilities: List<Capability.ReadFd>): Throwable? {
        if (capabilities.isEmpty()) return null
        val retirement = ResourceRetirement()
        retirement.attempt { Capability.closeAll(capabilities) }
        return retirement.finishFailure()
    }

    private fun closeCapabilitiesSafely(
        capabilities: List<Capability.ReadFd>,
        fatalFailure: AtomicReference<Throwable?>,
    ) {
        closeCapabilitiesOutcome(capabilities)?.let { failure ->
            failMultiplexed(fatalFailure, failure)
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record transport retirement failure without masking the primary fatal error that triggered worker stop.
    @Suppress("TooGenericExceptionCaught")
    private fun failMultiplexed(
        fatalFailure: AtomicReference<Throwable?>,
        failure: Throwable,
    ) {
        synchronized(stateLock) {
            state = PortalWorkerState.Stopped
            val current = fatalFailure.get()
            fatalFailure.set(if (current == null) failure else CleanupFailures.merge(current, failure))
        }
        try {
            transport.retire()
        } catch (cleanup: Error) {
            synchronized(stateLock) {
                val current = fatalFailure.get()
                fatalFailure.set(if (current == null) cleanup else CleanupFailures.merge(current, cleanup))
            }
            throw cleanup
        } catch (cleanup: Exception) {
            synchronized(stateLock) {
                val current = fatalFailure.get()
                fatalFailure.set(if (current == null) cleanup else CleanupFailures.merge(current, cleanup))
            }
        }
    }

    private fun stopMultiplexed() {
        synchronized(stateLock) {
            state = PortalWorkerState.Stopped
        }
    }

    private fun awaitMultiplexedShutdown(
        executor: ExecutorService,
        forceCancel: Boolean,
    ) {
        var interrupted = false
        try {
            if (forceCancel) {
                val _ = executor.shutdownNow()
            }
            if (!executor.awaitTermination(SHUTDOWN_GRACE_MS, TimeUnit.MILLISECONDS)) {
                val _ = executor.shutdownNow()
                val _ = executor.awaitTermination(SHUTDOWN_GRACE_MS, TimeUnit.MILLISECONDS)
            }
        } catch (_: InterruptedException) {
            interrupted = true
            val _ = executor.shutdownNow()
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    private fun handle(received: PortalWorkerReceive.Frame) {
        val transition = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FrameReceived(received.frame))
        state = transition.state
        val dispatch = transition as? PortalWorkerTransition.Dispatch ?: run {
            Capability.closeAll(received.capabilities)
            return
        }
        val callbackSession = CallbackSession()
        val auxScope = PortalAuxiliaryDescriptors.openWorkerScope()
        val outcome =
            FailureBoundary.runCatchingAll(
                action = {
                    PortalAuxiliaryDescriptors.withScope(auxScope) {
                        PortalCallbackChannel.withCallback({ payload -> invokeCallback(payload, callbackSession) }) {
                            DispatchOutcome.Succeeded(
                                dispatcher.dispatch(
                                    dispatch.request.method,
                                    dispatch.request.payload.unsafeBytes(),
                                    received.capabilities,
                                ),
                            )
                        }
                    }
                },
                onFailure = { failure -> DispatchOutcome.Failed(unwrapInvocation(failure)) },
            )
        val capabilityFailure = closeDispatchResources(auxScope, received.capabilities)
        callbackSession.fatal?.let { fatal ->
            capabilityFailure?.takeIf { it !== fatal }?.let(fatal::addSuppressed)
            if (state != PortalWorkerState.Stopped) {
                state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
            }
            raiseWorkerFailure(fatal)
        }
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

    private class CallbackSession(
        val dispatchThread: Thread = Thread.currentThread(),
        @Volatile var fatal: Throwable? = null,
    )

    private fun invokeCallback(
        payload: ByteArray,
        session: CallbackSession,
    ): ByteArray {
        check(Thread.currentThread() === session.dispatchThread) {
            "portal callbacks must execute on the original dispatch thread"
        }
        session.fatal?.let(::raiseWorkerFailure)
        sendCallbackYield(payload, session)
        return awaitCallbackReply(session)
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record any callback send failure as fatal so guest code cannot swallow a broken worker protocol state.
    @Suppress("TooGenericExceptionCaught")
    private fun sendCallbackYield(
        payload: ByteArray,
        session: CallbackSession,
    ) {
        try {
            val transition = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.CallbackRequested(PortalPayload.wrapOwned(payload), maxCallbackHops))
            state = transition.state
            val send = transition as? PortalWorkerTransition.Send ?: failCallback(
                session,
                PortalCallException((transition as? PortalWorkerTransition.ProtocolViolation)?.reason ?: "callback protocol violation"),
            )
            transport.send(send.frame)
        } catch (sendFailure: Throwable) {
            failCallback(session, sendFailure)
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record any callback receive failure as fatal so guest code cannot swallow a broken worker protocol state.
    @Suppress("TooGenericExceptionCaught")
    private fun awaitCallbackReply(session: CallbackSession): ByteArray {
        while (true) {
            val received =
                try {
                    transport.receive()
                } catch (receiveFailure: Throwable) {
                    failCallback(session, receiveFailure)
                }
            when (received) {
                PortalWorkerReceive.Idle -> state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.IdleTick).state
                PortalWorkerReceive.PeerClosed -> {
                    state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.PeerClosed).state
                    failCallback(session, PortalPeerClosedException())
                }
                is PortalWorkerReceive.Failure -> failCallback(session, received.cause)
                is PortalWorkerReceive.Frame -> return acceptCallbackReplyFrame(received.frame, received.capabilities, session)
            }
        }
    }

    private fun acceptCallbackReplyFrame(
        frame: PortalFrame,
        capabilities: List<Capability.ReadFd>,
        session: CallbackSession,
    ): ByteArray {
        if (capabilities.isNotEmpty()) {
            val cleanupFailure = closeCapabilitiesOutcome(capabilities)
            val failure = PortalCallException("unexpected file descriptors on callback reply")
            cleanupFailure?.takeIf { it !== failure }?.let(failure::addSuppressed)
            failCallback(session, failure)
        }
        val transition = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.CallbackReplyReceived(frame))
        state = transition.state
        if (transition !is PortalWorkerTransition.Await) {
            failCallback(
                session,
                PortalCallException((transition as? PortalWorkerTransition.ProtocolViolation)?.reason ?: "invalid callback reply"),
            )
        }
        return frame.payload.unsafeBytes()
    }

    private fun failCallback(
        session: CallbackSession,
        failure: Throwable,
    ): Nothing {
        if (state != PortalWorkerState.Stopped) {
            state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalFailure).state
        }
        if (session.fatal == null) {
            session.fatal = failure
        }
        raiseWorkerFailure(failure)
    }

    private fun failedDispatchEvent(
        rawFailure: Throwable,
        capabilityFailure: Throwable?,
    ): PortalWorkerEvent.DispatchFailed =
        PortalWorkerEvent.DispatchFailed(
            requireNotNull(
                buildErrorPayload(rawFailure, capabilityFailure) { fatal ->
                    state = PortalWorkerMachine.evaluate(state, PortalWorkerEvent.FatalDispatchFailed).state
                    raiseWorkerFailure(fatal)
                },
            ),
        )

    private fun buildErrorPayload(
        rawFailure: Throwable,
        capabilityFailure: Throwable?,
        onFatal: (Throwable) -> PortalPayload?,
    ): PortalPayload? {
        val declaredFailure = rawFailure as? PortalDeclaredExceptionMapper.DeclaredFailure
        val actualFailure = declaredFailure?.cause ?: rawFailure
        if (actualFailure !is Exception || actualFailure is PortalMalformedPayloadException) {
            capabilityFailure?.takeIf { it !== actualFailure }?.let(actualFailure::addSuppressed)
            return onFatal(actualFailure)
        }
        if (capabilityFailure != null) {
            if (actualFailure !== capabilityFailure) capabilityFailure.addSuppressed(actualFailure)
            return onFatal(capabilityFailure)
        }
        val rawMessage = actualFailure.message ?: actualFailure::class.java.simpleName
        val declaredIndex = declaredFailure?.declaredIndex ?: PortalRemoteFailureCodec.UNDECLARED_INDEX
        val encoded =
            encodeBoundedFailure(
                type = actualFailure::class.java.name,
                message = rawMessage.take(MAX_ERROR_MESSAGE_LENGTH),
                stackSummary = sanitizeStackSummary(actualFailure),
                declaredIndex = declaredIndex,
                maxBytes = transport.maxSendPayloadBytes(),
            )
        return PortalPayload.wrapOwned(encoded)
    }

    private fun encodeBoundedFailure(
        type: String,
        message: String,
        stackSummary: List<String>,
        declaredIndex: Int,
        maxBytes: Int,
    ): ByteArray {
        var encoded = PortalRemoteFailureCodec.encode(PortalRemoteFailure(type, message, stackSummary, declaredIndex))
        var frameCount = stackSummary.size - 1
        while (encoded.size > maxBytes && frameCount >= 0) {
            encoded =
                PortalRemoteFailureCodec.encode(
                    PortalRemoteFailure(type, message, stackSummary.take(frameCount), declaredIndex),
                )
            frameCount--
        }
        var msgLen = message.length
        while (encoded.size > maxBytes && msgLen > 0) {
            msgLen /= 2
            if (msgLen > 0 && Character.isHighSurrogate(message[msgLen - 1])) {
                msgLen--
            }
            encoded =
                PortalRemoteFailureCodec.encode(
                    PortalRemoteFailure(type, message.take(msgLen), emptyList(), declaredIndex),
                )
        }
        return encoded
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
        const val PERMIT_POLL_MS = 50L
        const val SHUTDOWN_GRACE_MS = 1_000L
    }
}

private fun raiseWorkerFailure(failure: Throwable): Nothing = throw failure
