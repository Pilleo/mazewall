package io.mazewall.portal.internal
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalInvocationTiming
import io.mazewall.portal.PortalRemoteCallException
import io.mazewall.portal.ProcessBroker
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalGrantTransfer
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalReadTimeoutException
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import java.util.concurrent.atomic.AtomicInteger

internal sealed interface BrokerCallOutcome<out T> {
    fun valueOrThrow(): T =
        when (this) {
            is Value -> value
            is HostFailure -> raiseBrokerFailure(failure)
        }

    data class Value<out T>(
        val value: T,
    ) : BrokerCallOutcome<T>

    data class HostFailure(
        val failure: Exception,
    ) : BrokerCallOutcome<Nothing>
}

internal class BrokerCallContext(
    val broker: ProcessBroker,
    val policy: PortalBrokerPolicy,
    val nextId: AtomicInteger,
    val checkoutWorker: (Deadline) -> WorkerSlot,
    val returnToPoolOrDestroy: (WorkerSlot) -> Unit,
    val scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
    val destroySlotNow: (WorkerSlot) -> Boolean,
    val recordTiming: (PortalInvocationTiming) -> Unit,
)

@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Checked-out RPC synchronously destroys worker on Error and wraps transport Exceptions in PortalCallException.
internal fun <T> callAdmittedFlow(
    context: BrokerCallContext,
    method: PortalMethod,
    payload: ByteArray,
    fds: List<Capability.ReadFd>,
    decodeReply: (ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease? = null,
): T {
    PortalGrantTransfer.verify(context.policy.grantIssuer, method, fds)
    val admittedAt = System.nanoTime()
    val slot = context.checkoutWorker(deadline)
    ensureAuditCoverage(context.policy, slot, context.returnToPoolOrDestroy, context.scheduleRecycle)
    val dispatchedAt = System.nanoTime()
    var returnedToPool = false
    var callState: PortalBrokerCallState = PortalBrokerCallState.Idle
    val outcome = try {
        executeCheckedOutRpc(
            context = context,
            slot = slot,
            method = method,
            payload = payload,
            fds = fds,
            decodeReply = decodeReply,
            deadline = deadline,
            replyLease = replyLease,
            hooks =
                CallAttemptHooks(
                    currentState = { callState },
                    onStateChange = { callState = it },
                    releaseWorker = {
                        context.returnToPoolOrDestroy(slot)
                        returnedToPool = true
                    },
                ),
        )
    } catch (e: PortalCallException) {
        retireUnreturnedSlot(returnedToPool, slot, e, context.scheduleRecycle)
        raiseBrokerFailure(e)
    } catch (interrupted: InterruptedException) {
        handleInterruptedCall(
            onCleanup = { retireUnreturnedSlot(returnedToPool, slot, interrupted, context.scheduleRecycle) },
            interrupted = interrupted,
        )
    } catch (expectedRpcFailure: Exception) {
        val transportFailure = PortalBrokerCallMachine.evaluate(callState, PortalBrokerCallEvent.TransportFailed)
        check(transportFailure.state == PortalBrokerCallState.Failed)
        retireUnreturnedSlot(returnedToPool, slot, expectedRpcFailure, context.scheduleRecycle)
        throw PortalCallException("portal RPC failed", cause = expectedRpcFailure)
    } catch (fatal: Error) {
        retireFatalUnreturnedSlot(returnedToPool, slot, fatal, context.destroySlotNow, context.scheduleRecycle)
    } finally {
        context.recordTiming(
            PortalInvocationTiming(
                queueWait = java.time.Duration.ofNanos(dispatchedAt - admittedAt),
                workerExecution = java.time.Duration.ofNanos(System.nanoTime() - dispatchedAt),
            ),
        )
    }
    return outcome.valueOrThrow()
}

private fun ensureAuditCoverage(
    policy: PortalBrokerPolicy,
    slot: WorkerSlot,
    returnToPoolOrDestroy: (WorkerSlot) -> Unit,
    scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
) {
    try {
        policy.audit?.requireCoverage(slot.direct?.audit?.workerInstanceId)
    } catch (unavailable: PortalCallException) {
        if (slot.process.isAlive) returnToPoolOrDestroy(slot) else scheduleRecycle(slot, RecycleReason.WORKER_FAILURE)
        raiseBrokerFailure(unavailable)
    }
}

private class CallAttemptHooks(
    val currentState: () -> PortalBrokerCallState,
    val onStateChange: (PortalBrokerCallState) -> Unit,
    val releaseWorker: () -> Unit,
)

private fun <T> executeCheckedOutRpc(
    context: BrokerCallContext,
    slot: WorkerSlot,
    method: PortalMethod,
    payload: ByteArray,
    fds: List<Capability.ReadFd>,
    decodeReply: (ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease?,
    hooks: CallAttemptHooks,
): BrokerCallOutcome<T> {
    val request = PortalFrame(PortalKind.Request, context.nextId.getAndIncrement(), method, PortalPayload(payload), fds.size)
    PortalInvocationRetirement.dispatched(context.broker)
    hooks.onStateChange(PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(request)).state)
    slot.channel.sendCapabilities(request, fds, deadline)
    val reply = slot.channel.receiveReply(deadline) { header ->
        replyLease?.acquire(header.payloadLen) { slot.channel.isClosedForIo() }
    }
    val transition = PortalBrokerCallMachine.evaluate(hooks.currentState(), PortalBrokerCallEvent.ReplyReceived(reply))
    hooks.onStateChange(transition.state)
    return dispatchBrokerCallEffect(
        transition.effect,
        onValidatePayload = { payloadBytes ->
            validateCheckedOutReply(
                payloadBytes = payloadBytes,
                decodeReply = decodeReply,
                replyLease = replyLease,
                currentState = hooks.currentState,
                onStateChange = hooks.onStateChange,
                releaseWorker = hooks.releaseWorker,
            )
        },
        onRemoteError = { failure ->
            hooks.releaseWorker()
            throw PortalRemoteCallException(failure.type, failure.message)
        },
    )
}

private fun retireUnreturnedSlot(
    returnedToPool: Boolean,
    slot: WorkerSlot,
    cause: Throwable,
    scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
) {
    if (returnedToPool) return
    PortalInvocationRetirement.retain(slot.retired, cause)
    scheduleRecycle(slot, recycleReasonFor(slot.process.isAlive, cause))
}

internal fun recycleReasonFor(
    processAlive: Boolean,
    cause: Throwable,
): RecycleReason =
    if (processAlive && cause is PortalReadTimeoutException) {
        RecycleReason.CALLER_TIMEOUT
    } else {
        RecycleReason.WORKER_FAILURE
    }

private fun retireFatalUnreturnedSlot(
    returnedToPool: Boolean,
    slot: WorkerSlot,
    fatal: Error,
    destroySlotNow: (WorkerSlot) -> Boolean,
    scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
): Nothing {
    if (returnedToPool) raiseBrokerFailure(fatal)
    PortalInvocationRetirement.retain(slot.retired, fatal)
    val retirement = io.mazewall.platform.fd
        .ResourceRetirement()
    retirement.record(fatal)
    retirement.attempt { val _ = destroySlotNow(slot) }
    retirement.attempt { scheduleRecycle(slot, RecycleReason.WORKER_FAILURE) }
    retirement.finish()
    raiseBrokerFailure(fatal)
}

@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Isolate host decodeReply Exceptions so healthy workers return to pool while protocol/fatal failures retire them.
private fun <T> validateCheckedOutReply(
    payloadBytes: ByteArray,
    decodeReply: (ByteArray) -> T,
    replyLease: PortalReplyBudget.ReplyLease?,
    currentState: () -> PortalBrokerCallState,
    onStateChange: (PortalBrokerCallState) -> Unit,
    releaseWorker: () -> Unit,
): BrokerCallOutcome<T> {
    val outcome = try {
        val value = replyLease?.runWithMeter { decodeReply(payloadBytes) } ?: decodeReply(payloadBytes)
        BrokerCallOutcome.Value(value)
    } catch (protocolFailure: PortalCallException) {
        failReplyValidation(currentState(), protocolFailure.message ?: "malformed portal reply", protocolFailure, onStateChange)
    } catch (interrupted: InterruptedException) {
        failReplyValidation(currentState(), "portal reply validation interrupted", interrupted, onStateChange)
    } catch (hostFailure: Exception) {
        BrokerCallOutcome.HostFailure(hostFailure)
    }
    if (Thread.currentThread().isInterrupted) {
        val interrupted = InterruptedException("portal reply validation interrupted")
        failReplyValidation(currentState(), "portal reply validation interrupted", interrupted, onStateChange)
    }
    val validated = PortalBrokerCallMachine.evaluate(currentState(), PortalBrokerCallEvent.ReplyValidated)
    check(validated.state == PortalBrokerCallState.Completed && validated.effect == PortalBrokerCallEffect.ReleaseWorker)
    releaseWorker()
    onStateChange(validated.state)
    return outcome
}

private fun failReplyValidation(
    currentState: PortalBrokerCallState,
    reason: String,
    failure: Throwable,
    onStateChange: (PortalBrokerCallState) -> Unit,
): Nothing {
    val failed = PortalBrokerCallMachine.evaluate(
        currentState,
        PortalBrokerCallEvent.ReplyValidationFailed(reason),
    )
    onStateChange(failed.state)
    raiseBrokerFailure(failure)
}

private fun <T> dispatchBrokerCallEffect(
    effect: PortalBrokerCallEffect,
    onValidatePayload: (ByteArray) -> BrokerCallOutcome<T>,
    onRemoteError: (PortalRemoteFailure) -> Nothing,
): BrokerCallOutcome<T> =
    when (effect) {
        is PortalBrokerCallEffect.ValidatePayload -> onValidatePayload(effect.payload.copyToByteArray())
        is PortalBrokerCallEffect.RemoteError -> onRemoteError(decodeRemoteError(effect.payload.copyToByteArray()))
        PortalBrokerCallEffect.ReleaseWorker,
        is PortalBrokerCallEffect.RecycleWorker,
        is PortalBrokerCallEffect.ProtocolViolation,
        is PortalBrokerCallEffect.PostTerminalObservation,
        PortalBrokerCallEffect.AwaitReply,
        -> throw PortalCallException(unexpectedEffectMessage(effect))
    }

private fun decodeRemoteError(payload: ByteArray): PortalRemoteFailure =
    try {
        PortalRemoteFailureCodec.decode(payload)
    } catch (invalid: IllegalArgumentException) {
        throw PortalCallException("portal worker returned an invalid error payload", PortalInvocationEvidence.COMPLETED, invalid)
    }

private fun unexpectedEffectMessage(effect: PortalBrokerCallEffect): String =
    when (effect) {
        PortalBrokerCallEffect.ReleaseWorker -> "portal RPC produced unexpected release effect"
        is PortalBrokerCallEffect.RecycleWorker -> effect.reason
        is PortalBrokerCallEffect.ProtocolViolation -> effect.reason
        is PortalBrokerCallEffect.PostTerminalObservation -> "portal RPC observed ${effect.event} after ${effect.state}"
        PortalBrokerCallEffect.AwaitReply -> "portal RPC produced no terminal result"
        is PortalBrokerCallEffect.ValidatePayload,
        is PortalBrokerCallEffect.RemoteError,
        -> error("handled effect $effect")
    }

private fun handleInterruptedCall(
    onCleanup: () -> Unit,
    interrupted: InterruptedException,
): Nothing {
    Thread.currentThread().interrupt()
    val failure = PortalCallException("portal RPC interrupted", cause = interrupted)
    try {
        onCleanup()
    } finally {
        Thread.currentThread().interrupt()
    }
    throw failure
}
