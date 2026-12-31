// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal.internal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.PortalWorkerCrashReport
import dev.mazewall.portal.SlotRetirementReason
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalReplyBudget
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal enum class MuxCallbackPhase {
    AWAITING_FRAME,
    SERVICING_CALLBACK,
    AWAITING_ABORT_ACK,
    FINISHED,
}

internal sealed interface MuxDelivery {
    class Callback(
        val frame: PortalFrame,
        val hop: Int,
        val reservation: PortalReplyBudget.Reservation?,
    ) : MuxDelivery

    class Terminal(
        val frame: PortalFrame,
    ) : MuxDelivery

    class Aborted(
        val failure: Throwable,
    ) : MuxDelivery
}

/**
 * Per-RPC correlation & capacity-1 delivery handoff between the single virtual `portal-mux-reader`
 * thread and the waiting caller thread.
 *
 * The reader thread never invokes user callbacks and never acquires `sendLock`: it validates
 * framing, acquires per-hop `PortalReplyBudget.Reservation` before reading payload bytes, hands
 * off `MuxDelivery.Callback`, and immediately resumes reading for sibling calls. The caller thread
 * decodes arguments under the meter, retires the reservation **before** invoking user code (C-1),
 * flips `phase` strictly **before** sending `CallbackReply`, and loops until a terminal frame arrives.
 */
internal class InFlightCall(
    val request: PortalFrame,
    private val replyLease: PortalReplyBudget.ReplyLease?,
    val deadline: Deadline,
    val callbackSpec: PortalCallbackSpec? = null,
    val callbackBounds: ResolvedCallbackBounds = ResolvedCallbackBounds(),
    private val replyBudget: PortalReplyBudget.Group? = null,
) {
    private sealed interface DeliverySlot {
        data object Empty : DeliverySlot

        class Ready(
            val delivery: MuxDelivery,
        ) : DeliverySlot
    }

    private class CallMuxState(
        var phase: MuxCallbackPhase = MuxCallbackPhase.AWAITING_FRAME,
        var callbackHops: Int = 0,
        var deliverySlot: DeliverySlot = DeliverySlot.Empty,
        var callerFinished: Boolean = false,
        var aborted: Boolean = false,
    )

    private val lock = ReentrantLock()
    private val delivered = lock.newCondition()
    private val state = CallMuxState()

    val callbacksEnabled: Boolean
        get() = callbackSpec != null && callbackBounds.maxCallbacksPerCall > 0

    fun currentPhase(): MuxCallbackPhase = lock.withLock { state.phase }

    fun validateAndAcquireCallbackReservation(
        payloadLen: Int,
        channelClosed: () -> Boolean,
    ): PortalReplyBudget.Reservation? {
        val spec = callbackSpec ?: raiseBrokerFailure(PortalMalformedPayloadException("unexpected CallbackYield on non-callback multiplexed call"))
        if (callbackBounds.maxCallbacksPerCall <= 0) {
            raiseBrokerFailure(PortalMalformedPayloadException("callback hop limit exceeded (0)"))
        }
        lock.withLock {
            checkCallbackReservationStateLocked(payloadLen)
        }
        if (deadline.remainingNanos() <= 0L) {
            raiseBrokerFailure(PortalTimeoutException("portal callback deadline exceeded", PortalInvocationEvidence.UNKNOWN_COMPLETION))
        }
        val budget = replyBudget ?: return null
        val reservation =
            budget.acquire(
                payloadBytes = payloadLen,
                profile = spec.argumentBudgetProfile,
                deadline = deadline,
                evidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
                aborted = { channelClosed() || isAborted() },
            )
        val finishedDuringAcquire = lock.withLock { state.callerFinished }
        if (finishedDuringAcquire) {
            reservation.retire()
            raiseBrokerFailure(PortalCallException("portal call already finished before callback header", PortalInvocationEvidence.UNKNOWN_COMPLETION))
        }
        return reservation
    }

    private fun checkCallbackReservationStateLocked(payloadLen: Int) {
        val rejection: Exception? =
            when {
                state.callerFinished || state.phase == MuxCallbackPhase.FINISHED ->
                    PortalCallException("portal call already finished before callback header", PortalInvocationEvidence.UNKNOWN_COMPLETION)
                state.phase == MuxCallbackPhase.SERVICING_CALLBACK ->
                    PortalMalformedPayloadException("unexpected concurrent CallbackYield while servicing callback")
                state.phase == MuxCallbackPhase.AWAITING_ABORT_ACK ->
                    PortalMalformedPayloadException("unexpected callback yield after host callback abort")
                state.callbackHops >= callbackBounds.maxCallbacksPerCall ->
                    PortalMalformedPayloadException("callback hop limit exceeded (${callbackBounds.maxCallbacksPerCall})")
                payloadLen > callbackBounds.maxCallbackRequestBytes ->
                    PortalMalformedPayloadException(
                        "callback request payload ($payloadLen bytes) exceeds maxCallbackRequestBytes (${callbackBounds.maxCallbackRequestBytes})",
                    )
                else -> null
            }
        if (rejection != null) throw rejection
    }

    fun acquireReplyLease(
        payloadLen: Int,
        channelClosed: () -> Boolean,
    ) {
        val lease = replyLease ?: return
        lock.withLock {
            if (state.callerFinished) {
                throw PortalCallException(
                    "portal call already finished before reply header",
                    PortalInvocationEvidence.UNKNOWN_COMPLETION,
                )
            }
        }
        var acquired = false
        var retiredForFinishedCaller = false
        try {
            lease.acquire(payloadLen) { channelClosed() || isAborted() }
            acquired = true
        } finally {
            val mustRetire = lock.withLock { acquired && state.callerFinished }
            if (mustRetire) {
                lease.retire()
                retiredForFinishedCaller = true
            }
        }
        if (retiredForFinishedCaller) {
            throw PortalCallException(
                "portal call already finished before reply header",
                PortalInvocationEvidence.UNKNOWN_COMPLETION,
            )
        }
    }

    fun deliverCallback(
        frame: PortalFrame,
        reservation: PortalReplyBudget.Reservation?,
    ) {
        var unclaimed: PortalReplyBudget.Reservation? = null
        lock.withLock {
            if (state.callerFinished || state.phase == MuxCallbackPhase.FINISHED) {
                unclaimed = reservation
            } else {
                val nextHop = state.callbackHops + 1
                state.callbackHops = nextHop
                state.phase = MuxCallbackPhase.SERVICING_CALLBACK
                state.deliverySlot = DeliverySlot.Ready(MuxDelivery.Callback(frame, nextHop, reservation))
                delivered.signalAll()
            }
        }
        unclaimed?.retire()
    }

    fun resumeAwaitingFrame() {
        lock.withLock {
            if (state.phase == MuxCallbackPhase.SERVICING_CALLBACK) {
                state.phase = MuxCallbackPhase.AWAITING_FRAME
            }
        }
    }

    fun enterAwaitingAbortAck() {
        lock.withLock {
            if (state.phase == MuxCallbackPhase.SERVICING_CALLBACK) {
                state.phase = MuxCallbackPhase.AWAITING_ABORT_ACK
            }
        }
    }

    fun completeReply(reply: PortalFrame) {
        lock.withLock {
            val current = state.deliverySlot
            if (current !is DeliverySlot.Ready || current.delivery !is MuxDelivery.Aborted) {
                state.phase = MuxCallbackPhase.FINISHED
                state.deliverySlot = DeliverySlot.Ready(MuxDelivery.Terminal(reply))
                delivered.signalAll()
            }
        }
    }

    fun abort(
        cause: Throwable,
        crash: PortalWorkerCrashReport?,
    ) {
        var unclaimed: PortalReplyBudget.Reservation? = null
        val failure = buildAbortedFailure(cause, crash)
        lock.withLock {
            state.aborted = true
            state.phase = MuxCallbackPhase.FINISHED
            val prev = (state.deliverySlot as? DeliverySlot.Ready)?.delivery
            if (prev is MuxDelivery.Callback) {
                unclaimed = prev.reservation
            }
            if (prev !is MuxDelivery.Aborted) {
                state.deliverySlot = DeliverySlot.Ready(MuxDelivery.Aborted(failure))
                delivered.signalAll()
            }
        }
        unclaimed?.retire()
        replyLease?.wakeWaiters()
        replyBudget?.wakeWaiters()
    }

    fun markCallerFinished() {
        var unclaimed: PortalReplyBudget.Reservation? = null
        lock.withLock {
            state.aborted = true
            state.callerFinished = true
            state.phase = MuxCallbackPhase.FINISHED
            val prev = (state.deliverySlot as? DeliverySlot.Ready)?.delivery
            if (prev is MuxDelivery.Callback) {
                unclaimed = prev.reservation
                state.deliverySlot = DeliverySlot.Empty
            }
            delivered.signalAll()
        }
        unclaimed?.retire()
        replyLease?.wakeWaiters()
        replyBudget?.wakeWaiters()
    }

    fun awaitDelivery(deadline: Deadline): MuxDelivery {
        lock.withLock {
            while (true) {
                val slot = state.deliverySlot
                if (slot is DeliverySlot.Ready) {
                    state.deliverySlot = DeliverySlot.Empty
                    return slot.delivery
                }
                val remainingNanos = deadline.remainingNanos()
                if (remainingNanos <= 0L) {
                    throw PortalReadTimeoutException()
                }
                val sliceNanos = minOf(remainingNanos, TimeUnit.MILLISECONDS.toNanos(BROKER_POLL_SLICE_MS.toLong()))
                val _ = delivered.awaitNanos(sliceNanos)
            }
        }
    }

    private fun isAborted(): Boolean = lock.withLock { state.aborted }

    private fun buildAbortedFailure(
        cause: Throwable,
        crash: PortalWorkerCrashReport?,
    ): Throwable {
        if (cause is PortalMalformedPayloadException) {
            crash?.let(cause::attachWorkerCrash)
            return cause
        }
        if (cause is PortalCallException) {
            crash?.let(cause::attachWorkerCrash)
            return cause
        }
        val message = cause.message ?: "portal multiplexed RPC failed"
        return PortalCallException(message, PortalInvocationEvidence.UNKNOWN_COMPLETION, cause, crash)
    }
}

internal data class MuxCallbackLoopSpec<T>(
    val context: BrokerCallContext,
    val slot: WorkerSlot,
    val mux: SlotMultiplexer,
    val call: InFlightCall,
    val dispatch: AuxiliaryDispatch,
    val decodeReply: (ByteArray) -> T,
    val replyLease: PortalReplyBudget.ReplyLease?,
    val deadline: Deadline,
    val currentState: () -> PortalBrokerCallState,
    val onStateChange: (PortalBrokerCallState) -> Unit,
    val onHealthyOutcome: () -> Unit,
)

internal fun <T> runMultiplexedCallbackExchange(spec: MuxCallbackLoopSpec<T>): BrokerCallOutcome<T> {
    val onMuxViolation: (WorkerSlot, String) -> Unit = { violatedSlot, reason ->
        spec.context.onProtocolViolation(violatedSlot, reason)
        violatedSlot.crash.retirementReason = SlotRetirementReason.PROTOCOL_VIOLATION
        spec.mux.fail(PortalMalformedPayloadException(reason))
    }
    var pendingHostAbort: Exception? = null
    while (true) {
        when (val delivery = spec.call.awaitDelivery(spec.deadline)) {
            is MuxDelivery.Aborted -> {
                val failure = delivery.failure
                if (pendingHostAbort != null && failure is PortalMalformedPayloadException && failure !== pendingHostAbort) {
                    failure.addSuppressed(pendingHostAbort)
                }
                raiseBrokerFailure(failure)
            }
            is MuxDelivery.Callback -> {
                val hostAbort =
                    serviceMultiplexedCallbackDelivery(
                        spec = spec,
                        delivery = delivery,
                        pendingHostAbort = pendingHostAbort,
                        onMuxViolation = onMuxViolation,
                    )
                if (hostAbort != null) {
                    pendingHostAbort = hostAbort
                }
            }
            is MuxDelivery.Terminal ->
                return handleMultiplexedTerminalFrame(spec, delivery.frame, pendingHostAbort, onMuxViolation)
        }
    }
}

private fun <T> serviceMultiplexedCallbackDelivery(
    spec: MuxCallbackLoopSpec<T>,
    delivery: MuxDelivery.Callback,
    pendingHostAbort: Exception?,
    onMuxViolation: (WorkerSlot, String) -> Unit,
): Exception? {
    val callbackSpec = spec.call.callbackSpec
    if (callbackSpec == null) {
        delivery.reservation?.retire()
        protocolViolationWithHostAbort("unexpected CallbackYield on non-callback call", pendingHostAbort, spec.slot, onMuxViolation)
    }
    val transition = PortalBrokerCallMachine.evaluate(spec.currentState(), PortalBrokerCallEvent.ReplyReceived(delivery.frame))
    spec.onStateChange(transition.state)
    val service =
        when (val effect = transition.effect) {
            is PortalBrokerCallEffect.ServiceCallback -> effect
            is PortalBrokerCallEffect.ProtocolViolation -> {
                delivery.reservation?.retire()
                protocolViolationWithHostAbort(effect.reason, pendingHostAbort, spec.slot, onMuxViolation)
            }
            PortalBrokerCallEffect.ReleaseWorker,
            is PortalBrokerCallEffect.ValidatePayload,
            is PortalBrokerCallEffect.RemoteError,
            is PortalBrokerCallEffect.CallbackAbortAcknowledged,
            is PortalBrokerCallEffect.RecycleWorker,
            is PortalBrokerCallEffect.PostTerminalObservation,
            PortalBrokerCallEffect.AwaitReply,
            -> {
                delivery.reservation?.retire()
                throw PortalCallException(unexpectedEffectMessage(effect))
            }
        }
    val executed =
        executeCallbackYield(
            request = spec.call.request,
            hop = service.hop,
            payloadBytes = service.payload.unsafeBytes(),
            hopReservation = delivery.reservation,
            callbackSpec = callbackSpec,
            bounds = spec.call.callbackBounds,
            deadline = spec.deadline,
            slot = spec.slot,
            onProtocolViolation = onMuxViolation,
        )
    return when (executed) {
        is CallbackYieldExecution.Reply -> {
            // Flip phase strictly BEFORE sending CallbackReply so worker's next frame never races.
            spec.call.resumeAwaitingFrame()
            spec.slot.channel.send(executed.frame, spec.deadline)
            null
        }
        is CallbackYieldExecution.HostAbort -> {
            val abortTransition =
                PortalBrokerCallMachine.evaluate(spec.currentState(), PortalBrokerCallEvent.CallbackHostAborted)
            spec.onStateChange(abortTransition.state)
            spec.call.enterAwaitingAbortAck()
            spec.slot.channel.send(executed.replyFrame, spec.deadline)
            executed.hostException
        }
    }
}

private fun <T> handleMultiplexedTerminalFrame(
    spec: MuxCallbackLoopSpec<T>,
    reply: PortalFrame,
    pendingHostAbort: Exception?,
    onMuxViolation: (WorkerSlot, String) -> Unit,
): BrokerCallOutcome<T> {
    val transition = PortalBrokerCallMachine.evaluate(spec.currentState(), PortalBrokerCallEvent.ReplyReceived(reply))
    spec.onStateChange(transition.state)
    return when (val effect = transition.effect) {
        is PortalBrokerCallEffect.ValidatePayload ->
            validateCheckedOutReply(
                payloadBytes = effect.payload.unsafeBytes(),
                decodeReply = spec.decodeReply,
                replyLease = spec.replyLease,
                currentState = spec.currentState,
                onStateChange = spec.onStateChange,
                releaseWorker = spec.onHealthyOutcome,
                slot = spec.slot,
                onProtocolViolation = onMuxViolation,
            )
        is PortalBrokerCallEffect.RemoteError -> {
            val failure = decodeRemoteErrorOrViolation(effect.payload.unsafeBytes(), spec.slot, onMuxViolation)
            spec.dispatch.beforeReleaseOnRemoteError?.invoke()
            spec.onHealthyOutcome()
            raiseBrokerFailure(PortalRemoteCallException(failure.type, failure.message, failure.stackSummary, failure.declaredIndex))
        }
        is PortalBrokerCallEffect.CallbackAbortAcknowledged -> {
            val hostException = checkNotNull(pendingHostAbort) { "missing pending host callback exception on mux abort ack" }
            validateHostAbortAck(effect.payload.unsafeBytes(), hostException, spec.slot, onMuxViolation)
            spec.dispatch.beforeReleaseOnRemoteError?.invoke()
            spec.onHealthyOutcome()
            raiseBrokerFailure(wrapHostCallbackException(hostException))
        }
        is PortalBrokerCallEffect.ProtocolViolation ->
            protocolViolationWithHostAbort(effect.reason, pendingHostAbort, spec.slot, onMuxViolation)
        is PortalBrokerCallEffect.ServiceCallback,
        PortalBrokerCallEffect.ReleaseWorker,
        is PortalBrokerCallEffect.RecycleWorker,
        is PortalBrokerCallEffect.PostTerminalObservation,
        PortalBrokerCallEffect.AwaitReply,
        -> raiseBrokerFailure(PortalCallException(unexpectedEffectMessage(effect)))
    }
}
