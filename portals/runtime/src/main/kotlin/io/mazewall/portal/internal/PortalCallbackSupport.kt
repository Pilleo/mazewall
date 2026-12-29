package io.mazewall.portal.internal

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalRemoteCallException
import io.mazewall.portal.PortalTimeoutException
import io.mazewall.portal.ProcessBroker
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.ReplyBudgetProfile
import java.util.Collections
import java.util.Optional
import java.util.WeakHashMap
import java.util.concurrent.atomic.AtomicLong

private const val MAX_CALLBACK_ERROR_PAYLOAD_BYTES = 64 * 1024

/** Caller-thread handler invoked for each `PortalKind.CallbackYield` frame during one RPC. */
internal data class PortalCallbackHandler(
    val maxCallbackHops: Int = PortalBrokerCallMachine.DEFAULT_MAX_CALLBACK_HOPS,
    val handle: (ByteArray) -> ByteArray,
) {
    init {
        require(maxCallbackHops >= 0) { "maxCallbackHops must be non-negative: $maxCallbackHops" }
    }
}

/**
 * Tracks active callback handlers and active portal groups via `ScopedValue` so
 * same-group (and cyclic cross-group) re-entrancy fails immediately with
 * [PortalInvocationEvidence.NOT_STARTED] instead of self-deadlocking.
 */
internal object PortalCallbackContext {
    private val activeGroups: ScopedValue<Set<String>> = ScopedValue.newInstance()
    private val activeHandler: ScopedValue<Optional<PortalCallbackHandler>> = ScopedValue.newInstance()
    private val brokerGroupIds: MutableMap<ProcessBroker, String> =
        Collections.synchronizedMap(WeakHashMap<ProcessBroker, String>())
    private val nextBrokerId = AtomicLong(1L)

    fun groupIdFor(broker: ProcessBroker): String =
        synchronized(brokerGroupIds) {
            brokerGroupIds.getOrPut(broker) { "broker-${nextBrokerId.getAndIncrement()}" }
        }

    fun currentHandlerOrNull(): PortalCallbackHandler? = if (activeHandler.isBound) activeHandler.get().orElse(null) else null

    fun requireNotReentering(groupId: String) {
        val active = if (activeGroups.isBound) activeGroups.get() else emptySet()
        if (groupId in active) {
            throw PortalCallException(
                "re-entrant call into active portal group '$groupId' is forbidden inside callback",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
    }

    fun <T> withActiveGroup(
        groupId: String,
        action: () -> T,
    ): T {
        requireNotReentering(groupId)
        val next = Collections.unmodifiableSet(if (activeGroups.isBound) activeGroups.get() + groupId else setOf(groupId))
        return ScopedValue.where(activeGroups, next).call<T, Throwable>(action)
    }

    fun <T> withCallbackHandler(
        handler: PortalCallbackHandler,
        action: () -> T,
    ): T = ScopedValue.where(activeHandler, Optional.of(handler)).call<T, Throwable>(action)

    fun <T> withoutHandler(action: () -> T): T = ScopedValue.where(activeHandler, Optional.empty<PortalCallbackHandler>()).call<T, Throwable>(action)
}

internal class CallbackWire(
    val replyBudget: PortalReplyBudget.Group,
    val receive: (onHeader: (PortalFrame.ParsedHeader) -> Unit) -> PortalFrame,
    val sendReply: (PortalFrame) -> Unit,
    val isChannelClosed: () -> Boolean,
)

internal class CallbackExchange<T>(
    val wire: CallbackWire,
    val request: PortalFrame,
    val dispatch: AuxiliaryDispatch,
    val decodeReply: (ByteArray) -> T,
    val deadline: Deadline,
    val replyLease: PortalReplyBudget.ReplyLease?,
    val hooks: CallAttemptHooks,
    val callbackHandler: PortalCallbackHandler,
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
    callbackHandler: PortalCallbackHandler,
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
            callbackHandler = callbackHandler,
            slot = slot,
            onProtocolViolation = context.onProtocolViolation,
        ),
    )
}

internal fun <T> runCallbackExchange(exchange: CallbackExchange<T>): BrokerCallOutcome<T> {
    val reservations = ArrayList<PortalReplyBudget.Reservation>()
    return ResourceRetirement.runWithCleanup(
        action = { loopCallbackExchange(exchange, reservations) },
        cleanup = {
            for (reservation in reservations) {
                attempt { reservation.retire() }
            }
        },
    )
}

private fun <T> loopCallbackExchange(
    exchange: CallbackExchange<T>,
    reservations: MutableList<PortalReplyBudget.Reservation>,
): BrokerCallOutcome<T> {
    while (true) {
        val reply =
            exchange.wire.receive { header ->
                reserveBeforeRead(exchange, reservations, header)
            }
        val transition = PortalBrokerCallMachine.evaluate(exchange.hooks.currentState(), PortalBrokerCallEvent.ReplyReceived(reply))
        exchange.hooks.onStateChange(transition.state)
        when (val effect = transition.effect) {
            is PortalBrokerCallEffect.ServiceCallback ->
                serviceCallbackYield(exchange, effect.payload)
            is PortalBrokerCallEffect.ValidatePayload ->
                return finishCallbackWithPayload(exchange, effect.payload.unsafeBytes())
            is PortalBrokerCallEffect.RemoteError -> {
                val failure = decodeRemoteErrorPayload(effect.payload.unsafeBytes())
                exchange.dispatch.beforeReleaseOnRemoteError?.invoke()
                exchange.hooks.releaseWorker()
                throw PortalRemoteCallException(failure.type, failure.message, failure.stackSummary, failure.declaredIndex)
            }
            PortalBrokerCallEffect.ReleaseWorker,
            is PortalBrokerCallEffect.RecycleWorker,
            is PortalBrokerCallEffect.ProtocolViolation,
            is PortalBrokerCallEffect.PostTerminalObservation,
            PortalBrokerCallEffect.AwaitReply,
            -> throw PortalCallException(unexpectedEffectMessage(effect))
        }
    }
}

private fun <T> reserveBeforeRead(
    exchange: CallbackExchange<T>,
    reservations: MutableList<PortalReplyBudget.Reservation>,
    header: PortalFrame.ParsedHeader,
) {
    when (header.kind) {
        PortalKind.CallbackYield -> {
            if (exchange.deadline.remainingNanos() <= 0L) {
                throw PortalTimeoutException("portal callback deadline exceeded", PortalInvocationEvidence.UNKNOWN_COMPLETION)
            }
            val reservation =
                exchange.wire.replyBudget.acquire(
                    payloadBytes = header.payloadLen,
                    profile = ReplyBudgetProfile.STRUCTURED,
                    deadline = exchange.deadline,
                    evidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
                    aborted = exchange.wire.isChannelClosed,
                )
            reservations.add(reservation)
        }
        PortalKind.Response -> {
            exchange.replyLease?.acquire(header.payloadLen) { exchange.wire.isChannelClosed() }
        }
        PortalKind.Error -> {
            require(header.payloadLen <= MAX_CALLBACK_ERROR_PAYLOAD_BYTES) {
                "portal error payload exceeds maximum encoded size: ${header.payloadLen}"
            }
        }
        PortalKind.Request,
        PortalKind.CallbackReply,
        -> throw PortalCallException(
            "unexpected frame kind ${header.kind} during callback exchange",
            PortalInvocationEvidence.UNKNOWN_COMPLETION,
        )
    }
}

private fun <T> serviceCallbackYield(
    exchange: CallbackExchange<T>,
    payload: PortalPayload,
) {
    val violationSlot = exchange.slot
    val violationHook = exchange.onProtocolViolation
    val frame =
        if (violationSlot != null && violationHook != null) {
            PortalProtocolViolationContext.ActiveFrame(violationSlot, violationSlot.workerEpoch) { reason ->
                violationHook(violationSlot, reason)
            }
        } else {
            null
        }
    val replyBytes =
        try {
            PortalCallbackContext.withoutHandler {
                val invoke: () -> ByteArray = { exchange.callbackHandler.handle(payload.unsafeBytes()) }
                if (frame != null) PortalProtocolViolationContext.withFrame(frame, invoke) else invoke()
            }
        } catch (failure: PortalCallException) {
            throwCallbackFailure(frame, failure)
        }
    frame?.reportedReason?.get()?.let { reported ->
        throw PortalMalformedPayloadException(reported)
    }
    val replyFrame =
        PortalFrame(
            PortalKind.CallbackReply,
            exchange.request.requestId,
            exchange.request.method,
            PortalPayload.wrapOwned(replyBytes),
            0,
        )
    exchange.wire.sendReply(replyFrame)
}

private fun throwCallbackFailure(
    frame: PortalProtocolViolationContext.ActiveFrame?,
    failure: PortalCallException,
): Nothing {
    frame?.reportedReason?.get()?.let { reported ->
        throw PortalMalformedPayloadException(reported, cause = failure)
    }
    throw PortalCallException(
        "portal callback failed: ${failure.message ?: "callback call exception"}",
        PortalInvocationEvidence.UNKNOWN_COMPLETION,
        failure,
    )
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
