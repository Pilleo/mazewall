// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalCallbackOutcome
import dev.mazewall.portal.wire.PortalCallbackScope
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalReplyBudget
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal const val MAX_CALLBACK_ERROR_PAYLOAD_BYTES: Int = 64 * 1024

/** Effective per-broker callback limits clamped against the broker's transport bounds. */
internal data class ResolvedCallbackBounds(
    val maxCallbacksPerCall: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACKS_PER_CALL,
    val maxCallbackRequestBytes: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_REQUEST_BYTES,
    val maxCallbackResponseBytes: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_RESPONSE_BYTES,
    val maxCallbackDepth: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_DEPTH,
) {
    companion object {
        fun from(limits: PortalRuntimeLimits): ResolvedCallbackBounds {
            val cb = limits.callbackLimits
            return ResolvedCallbackBounds(
                maxCallbacksPerCall = cb.maxCallbacksPerCall,
                maxCallbackRequestBytes = minOf(cb.maxCallbackRequestBytes, limits.maxResponseBytes),
                maxCallbackResponseBytes = minOf(cb.maxCallbackResponseBytes, limits.maxRequestBytes),
                maxCallbackDepth = cb.maxCallbackDepth,
            )
        }
    }
}

/** Assigns a stable identity string per [ProcessBroker] instance for acyclic reentrancy tracking. */
internal object PortalBrokerGroups {
    private val brokerGroupIds: MutableMap<ProcessBroker, String> =
        Collections.synchronizedMap(WeakHashMap<ProcessBroker, String>())
    private val nextBrokerId = AtomicLong(1L)

    fun groupIdFor(broker: ProcessBroker): String =
        synchronized(brokerGroupIds) {
            brokerGroupIds.getOrPut(broker) { "broker-${nextBrokerId.getAndIncrement()}" }
        }
}

internal sealed interface CallbackYieldExecution {
    class Reply(
        val frame: PortalFrame,
    ) : CallbackYieldExecution

    class HostAbort(
        val replyFrame: PortalFrame,
        val hostException: Exception,
    ) : CallbackYieldExecution
}

internal class CallbackWire(
    val replyBudget: PortalReplyBudget.Group,
    val receive: (onHeader: (PortalFrame.ParsedHeader) -> Unit) -> PortalFrame,
    val sendReply: (PortalFrame) -> Unit,
    val isChannelClosed: () -> Boolean,
)

internal data class CallbackExchange<T>(
    val wire: CallbackWire,
    val request: PortalFrame,
    val dispatch: AuxiliaryDispatch,
    val decodeReply: (ByteArray) -> T,
    val deadline: Deadline,
    val replyLease: PortalReplyBudget.ReplyLease?,
    val hooks: CallAttemptHooks,
    val callbackSpec: PortalCallbackSpec,
    val bounds: ResolvedCallbackBounds = ResolvedCallbackBounds(),
    val slot: WorkerSlot? = null,
    val onProtocolViolation: ((WorkerSlot, String) -> Unit)? = null,
)

internal fun <T> exchangeWithCallbacks(
    context: BrokerCallContext,
    slot: WorkerSlot,
    request: PortalFrame,
    dispatch: AuxiliaryDispatch,
    decodeReply: (ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease?,
    hooks: CallAttemptHooks,
    callbackSpec: PortalCallbackSpec,
): BrokerCallOutcome<T> {
    val wire =
        CallbackWire(
            replyBudget = context.policy.replyBytes,
            receive = { onHeader -> slot.channel.receiveReplyOrCallbackYield(deadline, onHeader) },
            sendReply = { frame -> slot.channel.send(frame, deadline) },
            isChannelClosed = slot.channel::isClosedForIo,
        )
    return runCallbackExchange(
        CallbackExchange(
            wire = wire,
            request = request,
            dispatch = dispatch,
            decodeReply = decodeReply,
            deadline = deadline,
            replyLease = replyLease,
            hooks = hooks,
            callbackSpec = callbackSpec,
            bounds = context.callbackBounds,
            slot = slot,
            onProtocolViolation = context.onProtocolViolation,
        ),
    )
}

private sealed interface CallbackExchangeStep<out T> {
    class Continue(
        val pendingHostAbort: Exception?,
    ) : CallbackExchangeStep<Nothing>

    class Completed<T>(
        val outcome: BrokerCallOutcome<T>,
    ) : CallbackExchangeStep<T>
}

internal fun <T> runCallbackExchange(exchange: CallbackExchange<T>): BrokerCallOutcome<T> {
    val activeHopReservation = AtomicReference<PortalReplyBudget.Reservation?>()
    var pendingHostAbort: Exception? = null
    try {
        while (true) {
            val reply = receiveCallbackFrame(exchange, activeHopReservation, pendingHostAbort)
            val reservation = activeHopReservation.getAndSet(null)
            val transition = PortalBrokerCallMachine.evaluate(exchange.hooks.currentState(), PortalBrokerCallEvent.ReplyReceived(reply))
            exchange.hooks.onStateChange(transition.state)
            when (val step = handleCallbackExchangeEffect(exchange, transition.effect, reservation, pendingHostAbort)) {
                is CallbackExchangeStep.Continue -> pendingHostAbort = step.pendingHostAbort
                is CallbackExchangeStep.Completed -> return step.outcome
            }
        }
    } finally {
        activeHopReservation.getAndSet(null)?.retire()
    }
}

private fun <T> receiveCallbackFrame(
    exchange: CallbackExchange<T>,
    activeHopReservation: AtomicReference<PortalReplyBudget.Reservation?>,
    pendingHostAbort: Exception?,
): PortalFrame =
    try {
        exchange.wire.receive { header ->
            reserveBeforeRead(exchange, activeHopReservation, header)
        }
    } catch (malformed: PortalMalformedPayloadException) {
        activeHopReservation.getAndSet(null)?.retire()
        reportProtocolViolation(exchange.slot, exchange.onProtocolViolation, malformed.message ?: "malformed callback frame")
        pendingHostAbort?.let { abort -> if (malformed !== abort) malformed.addSuppressed(abort) }
        throw malformed
    }

private fun <T> handleCallbackExchangeEffect(
    exchange: CallbackExchange<T>,
    effect: PortalBrokerCallEffect,
    reservation: PortalReplyBudget.Reservation?,
    pendingHostAbort: Exception?,
): CallbackExchangeStep<T> =
    when (effect) {
        is PortalBrokerCallEffect.ServiceCallback ->
            CallbackExchangeStep.Continue(serviceSequentialCallbackEffect(exchange, effect, reservation, pendingHostAbort))
        is PortalBrokerCallEffect.ValidatePayload -> {
            reservation?.retire()
            CallbackExchangeStep.Completed(finishCallbackWithPayload(exchange, effect.payload.unsafeBytes()))
        }
        is PortalBrokerCallEffect.RemoteError -> {
            reservation?.retire()
            val failure = decodeRemoteErrorOrViolation(effect.payload.unsafeBytes(), exchange.slot, exchange.onProtocolViolation)
            exchange.dispatch.beforeReleaseOnRemoteError?.invoke()
            exchange.hooks.releaseWorker()
            raiseBrokerFailure(PortalRemoteCallException(failure.type, failure.message, failure.stackSummary, failure.declaredIndex))
        }
        is PortalBrokerCallEffect.CallbackAbortAcknowledged -> {
            reservation?.retire()
            val hostException = checkNotNull(pendingHostAbort) { "missing pending host callback exception on abort ack" }
            validateHostAbortAck(effect.payload.unsafeBytes(), hostException, exchange.slot, exchange.onProtocolViolation)
            exchange.dispatch.beforeReleaseOnRemoteError?.invoke()
            exchange.hooks.releaseWorker()
            raiseBrokerFailure(wrapHostCallbackException(hostException))
        }
        is PortalBrokerCallEffect.ProtocolViolation -> {
            reservation?.retire()
            protocolViolationWithHostAbort(effect.reason, pendingHostAbort, exchange.slot, exchange.onProtocolViolation)
        }
        PortalBrokerCallEffect.ReleaseWorker,
        is PortalBrokerCallEffect.RecycleWorker,
        is PortalBrokerCallEffect.PostTerminalObservation,
        PortalBrokerCallEffect.AwaitReply,
        -> {
            reservation?.retire()
            raiseBrokerFailure(PortalCallException(unexpectedEffectMessage(effect)))
        }
    }

private fun <T> serviceSequentialCallbackEffect(
    exchange: CallbackExchange<T>,
    effect: PortalBrokerCallEffect.ServiceCallback,
    reservation: PortalReplyBudget.Reservation?,
    pendingHostAbort: Exception?,
): Exception? {
    val executed =
        executeCallbackYield(
            request = exchange.request,
            hop = effect.hop,
            payloadBytes = effect.payload.unsafeBytes(),
            hopReservation = reservation,
            callbackSpec = exchange.callbackSpec,
            bounds = exchange.bounds,
            deadline = exchange.deadline,
            slot = exchange.slot,
            onProtocolViolation = exchange.onProtocolViolation,
        )
    return when (executed) {
        is CallbackYieldExecution.Reply -> {
            exchange.wire.sendReply(executed.frame)
            pendingHostAbort
        }
        is CallbackYieldExecution.HostAbort -> {
            val abortTransition =
                PortalBrokerCallMachine.evaluate(
                    exchange.hooks.currentState(),
                    PortalBrokerCallEvent.CallbackHostAborted,
                )
            exchange.hooks.onStateChange(abortTransition.state)
            exchange.wire.sendReply(executed.replyFrame)
            executed.hostException
        }
    }
}

private fun <T> reserveBeforeRead(
    exchange: CallbackExchange<T>,
    activeHopReservation: AtomicReference<PortalReplyBudget.Reservation?>,
    header: PortalFrame.ParsedHeader,
) {
    if (header.requestId != exchange.request.requestId) {
        failCallbackHeader("request id mismatch")
    }
    if (header.method != exchange.request.method) {
        failCallbackHeader("method mismatch")
    }
    if (header.fdCount != 0) {
        failCallbackHeader("worker→broker FDs are forbidden")
    }
    val currentState = exchange.hooks.currentState()
    when (header.kind) {
        PortalKind.CallbackYield -> reserveCallbackYieldHeader(exchange, currentState, activeHopReservation, header)
        PortalKind.Response -> {
            if (currentState is PortalBrokerCallState.AwaitingCallbackAbortAck) {
                failCallbackHeader("forged response after host callback abort")
            }
            exchange.replyLease?.acquire(header.payloadLen) { exchange.wire.isChannelClosed() }
        }
        PortalKind.Error -> {
            if (header.payloadLen > MAX_CALLBACK_ERROR_PAYLOAD_BYTES) {
                failCallbackHeader("portal error payload exceeds maximum encoded size: ${header.payloadLen}")
            }
        }
        PortalKind.Request,
        PortalKind.CallbackReply,
        -> failCallbackHeader("unexpected frame kind ${header.kind} during callback exchange")
    }
}

private fun <T> reserveCallbackYieldHeader(
    exchange: CallbackExchange<T>,
    currentState: PortalBrokerCallState,
    activeHopReservation: AtomicReference<PortalReplyBudget.Reservation?>,
    header: PortalFrame.ParsedHeader,
) {
    if (currentState is PortalBrokerCallState.AwaitingCallbackAbortAck) {
        failCallbackHeader("unexpected callback yield after host callback abort")
    }
    val awaiting = currentState as? PortalBrokerCallState.AwaitingReply
    if (awaiting == null || awaiting.callbackHops >= awaiting.maxCallbackHops) {
        val limit = awaiting?.maxCallbackHops ?: exchange.bounds.maxCallbacksPerCall
        failCallbackHeader("callback hop limit exceeded ($limit)")
    }
    if (header.payloadLen > exchange.bounds.maxCallbackRequestBytes) {
        failCallbackHeader(
            "callback request payload (${header.payloadLen} bytes) exceeds maxCallbackRequestBytes (${exchange.bounds.maxCallbackRequestBytes})",
        )
    }
    if (exchange.deadline.remainingNanos() <= 0L) {
        throw PortalTimeoutException("portal callback deadline exceeded", PortalInvocationEvidence.UNKNOWN_COMPLETION)
    }
    val reservation =
        exchange.wire.replyBudget.acquire(
            payloadBytes = header.payloadLen,
            profile = exchange.callbackSpec.argumentBudgetProfile,
            deadline = exchange.deadline,
            evidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
            aborted = exchange.wire.isChannelClosed,
        )
    val previous = activeHopReservation.getAndSet(reservation)
    previous?.retire()
}

private fun failCallbackHeader(reason: String): Nothing = throw PortalMalformedPayloadException(reason)

/**
 * Executes one untrusted `CallbackYield` frame in two strictly separated phases (C-1 / C-4 / C-5):
 * 1. Decodes arguments + verifies `callbackSeq == hop` + calls `reader.requireExhausted()` while
 *    [hopReservation]'s meter is bound, then **IMMEDIATELY retires [hopReservation] BEFORE invoking
 *    user callback code** (zero O(N) budget accumulation and zero multiplexed reader starvation).
 * 2. Runs the user callback inside [PortalCallbackScope.withWorkerCallback], [PortalCallDeadline],
 *    and [PortalProtocolViolationContext], mapping undeclared exceptions and response-size overflow
 *    to 0-byte `HOST_ABORT` and any `PortalProtocolViolation.report(...)` to immediate `PROTOCOL_VIOLATION`.
 */
@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Map callback decode/user errors to PROTOCOL_VIOLATION or HOST_ABORT; rethrow Errors.
internal fun executeCallbackYield(
    request: PortalFrame,
    hop: Int,
    payloadBytes: ByteArray,
    hopReservation: PortalReplyBudget.Reservation?,
    callbackSpec: PortalCallbackSpec,
    bounds: ResolvedCallbackBounds,
    deadline: Deadline,
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
): CallbackYieldExecution {
    val frame = createViolationFrame(slot, onProtocolViolation)
    val invokeThunk =
        when (
            val decoded =
                decodeCallbackArguments(
                    request = request,
                    hop = hop,
                    payloadBytes = payloadBytes,
                    hopReservation = hopReservation,
                    callbackSpec = callbackSpec,
                    bounds = bounds,
                    frame = frame,
                    slot = slot,
                    onProtocolViolation = onProtocolViolation,
                )
        ) {
            is CallbackDecodeStep.Ready -> decoded.thunk
            is CallbackDecodeStep.HostAbort -> return decoded.abort
        }
    checkCallbackBoundaryHealth(frame, deadline)
    val outcome =
        try {
            val runUser: () -> PortalCallbackOutcome = {
                PortalCallbackScope.withWorkerCallback {
                    PortalCallDeadline.withDeadline(deadline) {
                        invokeThunk()
                    }
                }
            }
            if (frame != null) PortalProtocolViolationContext.withFrame(frame, runUser) else runUser()
        } catch (fatal: Error) {
            throw fatal
        } catch (hostFailure: Exception) {
            checkCallbackBoundaryHealth(frame, deadline, hostFailure)
            return CallbackYieldExecution.HostAbort(hostAbortReplyFrame(request, hop), hostFailure)
        }
    checkCallbackBoundaryHealth(frame, deadline)
    return encodeCallbackOutcomeFrame(request, hop, outcome, bounds.maxCallbackResponseBytes)
}

private fun checkCallbackBoundaryHealth(
    frame: PortalProtocolViolationContext.ActiveFrame?,
    deadline: Deadline,
    cause: Exception? = null,
) {
    frame?.reportedReason?.get()?.let { reported ->
        throw PortalMalformedPayloadException(reported, cause = cause)
    }
    if (deadline.remainingNanos() <= 0L) {
        throw PortalTimeoutException("portal callback deadline exceeded", PortalInvocationEvidence.UNKNOWN_COMPLETION, cause)
    }
}

private sealed interface CallbackDecodeStep {
    class Ready(
        val thunk: () -> PortalCallbackOutcome,
    ) : CallbackDecodeStep

    class HostAbort(
        val abort: CallbackYieldExecution.HostAbort,
    ) : CallbackDecodeStep
}

// SUPPRESSION-RATIONALE: [host-boundary] Separate untrusted wire/decode violations (PROTOCOL_VIOLATION) from host DTO/adapter failures (HOST_ABORT) while retiring per-hop budget in finally.
@Suppress("TooGenericExceptionCaught")
private fun decodeCallbackArguments(
    request: PortalFrame,
    hop: Int,
    payloadBytes: ByteArray,
    hopReservation: PortalReplyBudget.Reservation?,
    callbackSpec: PortalCallbackSpec,
    bounds: ResolvedCallbackBounds,
    frame: PortalProtocolViolationContext.ActiveFrame?,
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
): CallbackDecodeStep =
    try {
        CallbackDecodeStep.Ready(runCallbackDecode(payloadBytes, hop, hopReservation, callbackSpec, bounds, frame))
    } catch (fatal: Error) {
        throw fatal
    } catch (failure: Exception) {
        handleCallbackDecodeFailure(request, hop, failure, frame, slot, onProtocolViolation)
    } finally {
        // C-1: Retire per-hop PortalReplyBudget.Reservation BEFORE invoking user callback code!
        hopReservation?.retire()
    }

private fun runCallbackDecode(
    payloadBytes: ByteArray,
    hop: Int,
    hopReservation: PortalReplyBudget.Reservation?,
    callbackSpec: PortalCallbackSpec,
    bounds: ResolvedCallbackBounds,
    frame: PortalProtocolViolationContext.ActiveFrame?,
): () -> PortalCallbackOutcome {
    val decodeUnderMeter: () -> (() -> PortalCallbackOutcome) = {
        val reader = PortalCodec.Reader(payloadBytes, "portal.callback")
        val callbackSeq = reader.varint()
        if (callbackSeq != hop) {
            throw PortalMalformedPayloadException("callback sequence mismatch: expected $hop, got $callbackSeq")
        }
        val maxReturnBytes = maxOf(0, bounds.maxCallbackResponseBytes - PortalCallbackWire.replyHeaderBytes(hop))
        callbackSpec.dispatcher.decode(reader, maxReturnBytes)
    }
    val decodeUnderFrame: () -> (() -> PortalCallbackOutcome) = {
        if (hopReservation != null) {
            PortalReplyBudget.runWithMeter(hopReservation.meter, decodeUnderMeter)
        } else {
            decodeUnderMeter()
        }
    }
    return if (frame != null) PortalProtocolViolationContext.withFrame(frame, decodeUnderFrame) else decodeUnderFrame()
}

private fun handleCallbackDecodeFailure(
    request: PortalFrame,
    hop: Int,
    failure: Exception,
    frame: PortalProtocolViolationContext.ActiveFrame?,
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
): CallbackDecodeStep {
    frame?.reportedReason?.get()?.let { reported ->
        raiseBrokerFailure(PortalMalformedPayloadException(reported, cause = failure))
    }
    if (failure is PortalMalformedPayloadException) {
        reportProtocolViolation(slot, onProtocolViolation, failure.message ?: "malformed callback arguments")
        raiseBrokerFailure(failure)
    }
    if (failure is PortalCallException) {
        if (!failure.isHostBudgetDenial) {
            reportProtocolViolation(slot, onProtocolViolation, failure.message ?: "callback decode protocol failure")
        }
        raiseBrokerFailure(failure)
    }
    return CallbackDecodeStep.HostAbort(CallbackYieldExecution.HostAbort(hostAbortReplyFrame(request, hop), failure))
}

private fun encodeCallbackOutcomeFrame(
    request: PortalFrame,
    hop: Int,
    outcome: PortalCallbackOutcome,
    maxResponseBytes: Int,
): CallbackYieldExecution {
    val replyBytes =
        try {
            when (outcome) {
                is PortalCallbackOutcome.Ok ->
                    PortalCallbackWire.encodeOkReply(hop, outcome.payload, maxResponseBytes)
                is PortalCallbackOutcome.DeclaredError ->
                    PortalCallbackWire.encodeDeclaredErrorReply(hop, outcome.declaredIndex, outcome.message, maxResponseBytes)
            }
        } catch (overflow: PortalCallException) {
            return CallbackYieldExecution.HostAbort(hostAbortReplyFrame(request, hop), overflow)
        }
    return CallbackYieldExecution.Reply(
        PortalFrame(
            PortalKind.CallbackReply,
            request.requestId,
            request.method,
            PortalPayload.wrapOwned(replyBytes),
            0,
        ),
    )
}

internal fun hostAbortReplyFrame(
    request: PortalFrame,
    hop: Int,
): PortalFrame =
    PortalFrame(
        PortalKind.CallbackReply,
        request.requestId,
        request.method,
        PortalPayload.wrapOwned(PortalCallbackWire.encodeHostAbortReply(hop)),
        0,
    )

internal fun validateHostAbortAck(
    payloadBytes: ByteArray,
    hostException: Exception,
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
) {
    val decoded =
        try {
            PortalRemoteFailureCodec.decode(payloadBytes)
        } catch (invalid: IllegalArgumentException) {
            reportProtocolViolation(slot, onProtocolViolation, "invalid error payload after host callback abort")
            val malformed = PortalMalformedPayloadException("invalid error payload after host callback abort", cause = invalid)
            if (malformed !== hostException) malformed.addSuppressed(hostException)
            throw malformed
        }
    if (decoded.type != PortalCallbackWire.HOST_ABORT_ACK_TYPE) {
        protocolViolationWithHostAbort(
            "malicious worker forged non-abort error '${decoded.type}' after host callback abort",
            hostException,
            slot,
            onProtocolViolation,
        )
    }
}

internal fun wrapHostCallbackException(hostException: Exception): Exception =
    if (hostException is PortalCallException) {
        PortalCallException(
            "portal callback failed: ${hostException.message ?: "callback call exception"}",
            PortalInvocationEvidence.UNKNOWN_COMPLETION,
            hostException,
        )
    } else {
        hostException
    }

internal fun protocolViolationWithHostAbort(
    reason: String,
    hostAbort: Exception?,
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
): Nothing {
    reportProtocolViolation(slot, onProtocolViolation, reason)
    val malformed = PortalMalformedPayloadException(reason)
    if (hostAbort != null && malformed !== hostAbort) {
        malformed.addSuppressed(hostAbort)
    }
    throw malformed
}

internal fun reportProtocolViolation(
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
    reason: String,
) {
    if (slot != null && onProtocolViolation != null) {
        onProtocolViolation(slot, reason)
    }
}

internal fun decodeRemoteErrorOrViolation(
    payload: ByteArray,
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
): dev.mazewall.portal.spi.PortalRemoteFailure =
    try {
        PortalRemoteFailureCodec.decode(payload)
    } catch (invalid: IllegalArgumentException) {
        reportProtocolViolation(slot, onProtocolViolation, "portal worker returned an invalid error payload")
        throw PortalMalformedPayloadException("portal worker returned an invalid error payload", cause = invalid)
    }

private fun createViolationFrame(
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
): PortalProtocolViolationContext.ActiveFrame? =
    if (slot != null && onProtocolViolation != null) {
        PortalProtocolViolationContext.ActiveFrame(slot, slot.workerEpoch) { reason ->
            onProtocolViolation(slot, reason)
        }
    } else {
        null
    }

private fun <T> finishCallbackWithPayload(
    exchange: CallbackExchange<T>,
    payloadBytes: ByteArray,
): BrokerCallOutcome<T> =
    validateCheckedOutReply(
        payloadBytes = payloadBytes,
        decodeReply = exchange.decodeReply,
        replyLease = exchange.replyLease,
        currentState = exchange.hooks.currentState,
        onStateChange = exchange.hooks.onStateChange,
        releaseWorker = exchange.hooks.releaseWorker,
        slot = exchange.slot,
        onProtocolViolation = exchange.onProtocolViolation,
    )
