package dev.mazewall.portal.internal
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalInvocationTiming
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalStateLostException
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.PortalWorkerCrashReport
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.SlotRetirementReason
import dev.mazewall.portal.spi.PortalAdmissionTimeoutException
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalGrantTransfer
import dev.mazewall.portal.spi.PortalIncompleteFrameException
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalCallbackScope
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import java.io.EOFException
import java.io.IOException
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

internal sealed interface SlotTarget {
    data object Any : SlotTarget

    data class Pinned(
        val workerEpoch: Int,
        val expectedTenant: String?,
        val isHandleRelease: Boolean = false,
    ) : SlotTarget
}

internal data class BrokerHandleCallHooks(
    val checkoutPinnedSlot: (Int, String?, Deadline) -> WorkerSlot,
    val releaseAfterHandleRelease: (WorkerSlot) -> Unit,
    val lookupPinnedSlot: (Int) -> WorkerSlot?,
    val isEpochLive: (Int) -> Boolean,
    val tenantOfSlot: (WorkerSlot) -> String?,
    val isTenantLeasePolicy: Boolean,
    val onMultiplexedPermitReleased: (WorkerSlot) -> Unit,
)

internal data class BrokerCallContext(
    val broker: ProcessBroker,
    val policy: PortalBrokerPolicy,
    val nextId: AtomicInteger,
    val checkoutWorker: (Deadline) -> WorkerSlot,
    val returnToPoolOrDestroy: (WorkerSlot) -> Unit,
    val scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
    val destroySlotNow: (WorkerSlot) -> Boolean,
    val captureCrashReportNow: (WorkerSlot) -> Unit,
    val recordTiming: (PortalInvocationTiming) -> Unit,
    val multiplexedPool: MultiplexedPool? = null,
    val releaseAfterCall: (WorkerSlot) -> Unit = returnToPoolOrDestroy,
    val isolationGroup: String = "default",
    val onProtocolViolation: (WorkerSlot, String) -> Unit = ::markSlotProtocolViolation,
    val callbackBounds: ResolvedCallbackBounds = ResolvedCallbackBounds(),
    val handleHooks: BrokerHandleCallHooks? = null,
) {
    fun withReleaseAfterCall(release: (WorkerSlot) -> Unit): BrokerCallContext = copy(releaseAfterCall = release)

    fun withIsolationGroup(group: String): BrokerCallContext = copy(isolationGroup = group)

    fun withProtocolViolationHandler(handler: (WorkerSlot, String) -> Unit): BrokerCallContext = copy(onProtocolViolation = handler)

    fun withCallbackBounds(bounds: ResolvedCallbackBounds): BrokerCallContext = copy(callbackBounds = bounds)

    fun withHandleHooks(hooks: BrokerHandleCallHooks): BrokerCallContext = copy(handleHooks = hooks)
}

@OptIn(MazewallExperimental::class)
internal fun markSlotProtocolViolation(
    slot: WorkerSlot,
    reason: String,
) {
    slot.crash.retirementReason = SlotRetirementReason.PROTOCOL_VIOLATION
    slot.crash.failureReason = reason.take(MAX_CRASH_REASON_CHARS)
}

@OptIn(MazewallExperimental::class)
internal class AuxiliaryDispatch(
    val blobs: List<PortalBlob> = emptyList(),
    val fds: List<FileDescriptor<*, FdState.Open, FdOwnership>> = emptyList(),
    val onDispatched: (() -> Unit)? = null,
    val beforeReleaseOnRemoteError: (() -> Unit)? = null,
    val bindAbort: ((() -> Unit) -> Unit)? = null,
    val holdPermitThroughReplyValidation: Boolean = true,
    val slotTarget: SlotTarget = SlotTarget.Any,
) {
    val totalFds: Int get() = blobs.size + fds.size

    fun withSlotTarget(target: SlotTarget): AuxiliaryDispatch =
        if (slotTarget == target) {
            this
        } else {
            AuxiliaryDispatch(blobs, fds, onDispatched, beforeReleaseOnRemoteError, bindAbort, holdPermitThroughReplyValidation, target)
        }
}

@OptIn(MazewallExperimental::class)
internal fun <T> callAdmittedFlow(
    context: BrokerCallContext,
    method: PortalMethod,
    payload: ByteArray,
    fds: List<Capability.ReadFd>,
    decodeReply: (ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease? = null,
    auxiliary: List<PortalBlob> = emptyList(),
    auxiliaryFds: List<FileDescriptor<*, FdState.Open, FdOwnership>> = emptyList(),
    onDispatched: (() -> Unit)? = null,
): T =
    callAdmittedWithDispatch(
        context,
        method,
        payload,
        fds,
        decodeReply,
        deadline,
        replyLease,
        AuxiliaryDispatch(auxiliary, auxiliaryFds, onDispatched),
    )

@OptIn(MazewallExperimental::class)
private inline fun <T> withRpcJfrEvent(
    groupId: String,
    methodWire: Int,
    block: () -> T,
): T {
    val jfrToken = PortalJfrBridge.sink.beginRpc()
    var jfrStatus = "ERROR"
    return try {
        val result = block()
        jfrStatus = "OK"
        result
    } finally {
        PortalJfrBridge.sink.endRpc(jfrToken, groupId, methodWire, jfrStatus)
    }
}

private class AdmittedCallSpec<T>(
    val context: BrokerCallContext,
    val method: PortalMethod,
    val payload: ByteArray,
    val fds: List<Capability.ReadFd>,
    val decodeReply: (WorkerSlot, ByteArray) -> T,
    val deadline: Deadline,
    val replyLease: PortalReplyBudget.ReplyLease?,
    val dispatch: AuxiliaryDispatch,
    val callbackSpec: PortalCallbackSpec?,
) {
    val slotTarget: SlotTarget get() = dispatch.slotTarget
    val isHandleRelease: Boolean get() = (slotTarget as? SlotTarget.Pinned)?.isHandleRelease == true
}

@OptIn(MazewallExperimental::class)
internal fun <T> callAdmittedWithDispatch(
    context: BrokerCallContext,
    method: PortalMethod,
    payload: ByteArray,
    fds: List<Capability.ReadFd>,
    decodeReply: (ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease? = null,
    dispatch: AuxiliaryDispatch = AuxiliaryDispatch(),
    callbackSpec: PortalCallbackSpec? = null,
): T =
    runAdmittedCall(
        AdmittedCallSpec(
            context = context,
            method = method,
            payload = payload,
            fds = fds,
            decodeReply = { _, bytes -> decodeReply(bytes) },
            deadline = deadline,
            replyLease = replyLease,
            dispatch = dispatch,
            callbackSpec = callbackSpec,
        ),
    )

@OptIn(MazewallExperimental::class)
internal fun <T> callAdmittedWithSlot(
    context: BrokerCallContext,
    method: PortalMethod,
    payload: ByteArray,
    fds: List<Capability.ReadFd>,
    decodeReply: (WorkerSlot, ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease? = null,
    dispatch: AuxiliaryDispatch = AuxiliaryDispatch(),
    slotTarget: SlotTarget = SlotTarget.Any,
): T =
    runAdmittedCall(
        AdmittedCallSpec(
            context = context,
            method = method,
            payload = payload,
            fds = fds,
            decodeReply = decodeReply,
            deadline = deadline,
            replyLease = replyLease,
            dispatch = dispatch.withSlotTarget(slotTarget),
            callbackSpec = null,
        ),
    )

@OptIn(MazewallExperimental::class)
@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Checked-out RPC synchronously destroys worker on Error and wraps transport Exceptions in PortalCallException.
private fun <T> runAdmittedCall(spec: AdmittedCallSpec<T>): T {
    val context = spec.context
    val groupId = PortalBrokerGroups.groupIdFor(context.broker)
    val maxDepth = context.callbackBounds.maxCallbackDepth
    if (!spec.isHandleRelease) {
        PortalCallbackScope.checkCallEntry(groupId, maxDepth)
    } else {
        require(spec.fds.isEmpty()) { "HANDLE_RELEASE must not carry capability FDs" }
    }
    val muxPool = context.multiplexedPool
    if (muxPool != null) {
        return withRpcJfrEvent(context.isolationGroup, spec.method.wire) {
            PortalCallbackScope.withActivePortalCall(groupId, maxDepth) {
                callMultiplexedFlow(
                    context = context,
                    muxPool = muxPool,
                    method = spec.method,
                    payload = spec.payload,
                    fds = spec.fds,
                    decodeReply = spec.decodeReply,
                    deadline = spec.deadline,
                    replyLease = spec.replyLease,
                    dispatch = spec.dispatch,
                    callbackSpec = spec.callbackSpec,
                )
            }
        }
    }
    if (!spec.isHandleRelease) {
        PortalGrantTransfer.verify(context.policy.grantIssuer, spec.method, spec.fds)
    }
    return withRpcJfrEvent(context.isolationGroup, spec.method.wire) {
        val admittedAt = System.nanoTime()
        val slot = checkoutSequentialSlot(context, spec.slotTarget, spec.deadline)
        ensureAuditCoverage(context.policy, slot, context.returnToPoolOrDestroy, context.scheduleRecycle)
        val dispatchedAt = System.nanoTime()
        var returnedToPool = false
        var callState: PortalBrokerCallState = PortalBrokerCallState.Idle
        val releaseSlot = releaseHandlerFor(context, spec.slotTarget)
        val outcome = try {
            PortalCallbackScope.withActivePortalCall(groupId, maxDepth) {
                executeCheckedOutRpc(
                    context = context,
                    slot = slot,
                    method = spec.method,
                    payload = spec.payload,
                    fds = spec.fds,
                    dispatch = spec.dispatch,
                    decodeReply = { bytes -> spec.decodeReply(slot, bytes) },
                    deadline = spec.deadline,
                    replyLease = spec.replyLease,
                    hooks =
                        CallAttemptHooks(
                            currentState = { callState },
                            onStateChange = { callState = it },
                            releaseWorker = {
                                releaseSlot(slot)
                                returnedToPool = true
                            },
                            callbackSpec = spec.callbackSpec,
                        ),
                )
            }
        } catch (e: PortalCallException) {
            retireUnreturnedSlot(returnedToPool, slot, e, context.captureCrashReportNow, context.scheduleRecycle)?.let(e::attachWorkerCrash)
            raiseBrokerFailure(e)
        } catch (interrupted: InterruptedException) {
            handleInterruptedCall(
                onCleanup = { val _ = retireUnreturnedSlot(returnedToPool, slot, interrupted, context.captureCrashReportNow, context.scheduleRecycle) },
                interrupted = interrupted,
            )
        } catch (expectedRpcFailure: Exception) {
            if (returnedToPool) throw expectedRpcFailure
            handleRpcTransportException(callState, returnedToPool, slot, expectedRpcFailure, context)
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
        outcome.valueOrThrow()
    }
}

private fun checkoutSequentialSlot(
    context: BrokerCallContext,
    target: SlotTarget,
    deadline: Deadline,
): WorkerSlot =
    when (target) {
        SlotTarget.Any -> context.checkoutWorker(deadline)
        is SlotTarget.Pinned -> {
            val hooks =
                context.handleHooks
                    ?: throw PortalStateLostException(
                        group = context.isolationGroup,
                        reason = "pinned portal worker epoch ${target.workerEpoch} is unavailable",
                        workerEpoch = target.workerEpoch,
                        cause = null,
                    )
            hooks.checkoutPinnedSlot(target.workerEpoch, target.expectedTenant, deadline)
        }
    }

private fun releaseHandlerFor(
    context: BrokerCallContext,
    target: SlotTarget,
): (WorkerSlot) -> Unit =
    when (target) {
        SlotTarget.Any -> context.releaseAfterCall
        is SlotTarget.Pinned ->
            if (target.isHandleRelease) {
                context.handleHooks?.releaseAfterHandleRelease ?: context.returnToPoolOrDestroy
            } else {
                context.releaseAfterCall
            }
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

internal class CallAttemptHooks(
    val currentState: () -> PortalBrokerCallState,
    val onStateChange: (PortalBrokerCallState) -> Unit,
    val releaseWorker: () -> Unit,
    val callbackSpec: PortalCallbackSpec? = null,
)

@OptIn(MazewallExperimental::class)
private fun <T> executeCheckedOutRpc(
    context: BrokerCallContext,
    slot: WorkerSlot,
    method: PortalMethod,
    payload: ByteArray,
    fds: List<Capability.ReadFd>,
    dispatch: AuxiliaryDispatch,
    decodeReply: (ByteArray) -> T,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease?,
    hooks: CallAttemptHooks,
): BrokerCallOutcome<T> {
    val callbackSpec = hooks.callbackSpec
    val totalFds = fds.size + dispatch.totalFds
    val maxCallbackHops = if (callbackSpec != null) context.callbackBounds.maxCallbacksPerCall else 0
    val request = PortalFrame(PortalKind.Request, context.nextId.getAndIncrement(), method, PortalPayload.wrapOwned(payload), totalFds)
    PortalInvocationRetirement.dispatched(context.broker)
    hooks.onStateChange(PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(request, maxCallbackHops)).state)
    dispatch.bindAbort?.invoke(slot.channel::abortForProtocolFailure)
    slot.channel.sendFrameWithAuxiliary(request, fds, dispatch.blobs, deadline, dispatch.fds)
    dispatch.onDispatched?.invoke()
    if (callbackSpec != null && maxCallbackHops > 0) {
        return exchangeWithCallbacks(context, slot, request, dispatch, decodeReply, deadline, replyLease, hooks, callbackSpec)
    }
    val reply = receiveNonCallbackReply(context, slot, deadline, replyLease)
    val transition = PortalBrokerCallMachine.evaluate(hooks.currentState(), PortalBrokerCallEvent.ReplyReceived(reply))
    hooks.onStateChange(transition.state)
    return dispatchBrokerCallEffect(
        transition.effect,
        onValidatePayload = { payloadBytes ->
            validateCheckedOutReply(
                slot = slot,
                payloadBytes = payloadBytes,
                decodeReply = decodeReply,
                replyLease = replyLease,
                onProtocolViolation = context.onProtocolViolation,
                currentState = hooks.currentState,
                onStateChange = hooks.onStateChange,
                releaseWorker = hooks.releaseWorker,
            )
        },
        onRemoteError = { failure ->
            dispatch.beforeReleaseOnRemoteError?.invoke()
            hooks.releaseWorker()
            throw PortalRemoteCallException(failure.type, failure.message, failure.stackSummary, failure.declaredIndex)
        },
        onProtocolViolation = { reason ->
            context.onProtocolViolation(slot, reason)
            throw PortalMalformedPayloadException(reason)
        },
    )
}

private fun receiveNonCallbackReply(
    context: BrokerCallContext,
    slot: WorkerSlot,
    deadline: Deadline,
    replyLease: PortalReplyBudget.ReplyLease?,
): PortalFrame =
    try {
        slot.channel.receiveReply(deadline) { header ->
            if (header.kind == PortalKind.Error && header.payloadLen > MAX_CALLBACK_ERROR_PAYLOAD_BYTES) {
                throw PortalMalformedPayloadException("portal error payload exceeds maximum encoded size: ${header.payloadLen}")
            }
            if (header.kind == PortalKind.Response) {
                replyLease?.acquire(header.payloadLen) { slot.channel.isClosedForIo() }
            }
        }
    } catch (malformed: PortalMalformedPayloadException) {
        context.onProtocolViolation(slot, malformed.message ?: "malformed portal reply")
        throw malformed
    }

@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve primary RPC failure while capturing crash diagnostics before async retirement.
private fun retireUnreturnedSlot(
    returnedToPool: Boolean,
    slot: WorkerSlot,
    cause: Throwable,
    captureCrashReportNow: (WorkerSlot) -> Unit,
    scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
): PortalWorkerCrashReport? {
    if (returnedToPool) return null
    PortalInvocationRetirement.retain(slot.retired, cause)
    val reason = recycleReasonFor(slot.process.isAlive, cause)
    if (reason == RecycleReason.WORKER_FAILURE) {
        if (slot.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION) {
            recordWorkerFailureMetadata(slot, cause)
        }
        captureCrashAndScheduleRecycle(slot, reason, cause, captureCrashReportNow, scheduleRecycle)
    } else {
        if (slot.crash.retirementReason != SlotRetirementReason.WORKER_FAILURE &&
            slot.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION
        ) {
            slot.crash.retirementReason = SlotRetirementReason.CALLER_TIMEOUT
        }
        scheduleRecycle(slot, reason)
    }
    return slot.crash.report.get()
}

internal fun recordWorkerFailureMetadata(
    slot: WorkerSlot,
    cause: Throwable,
) {
    slot.crash.retirementReason = SlotRetirementReason.WORKER_FAILURE
    slot.crash.awaitGracefulExit = isPeerDeathTransportFailure(cause)
    if (slot.crash.failureReason == null) {
        slot.crash.failureReason = (cause.message ?: cause.javaClass.simpleName).take(MAX_CRASH_REASON_CHARS)
    }
}

@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Guarantee scheduleRecycle runs even if crash capture throws Error, suppressing secondary failures onto the Error.
internal fun captureCrashAndScheduleRecycle(
    slot: WorkerSlot,
    reason: RecycleReason,
    cause: Throwable,
    captureCrashReportNow: (WorkerSlot) -> Unit,
    scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
) {
    var captureError: Error? = null
    try {
        captureCrashReportNow(slot)
    } catch (captureFailure: Exception) {
        if (captureFailure !== cause) cause.addSuppressed(captureFailure)
    } catch (fatal: Error) {
        captureError = fatal
        throw fatal
    } finally {
        scheduleRecyclePreservingError(slot, reason, captureError, scheduleRecycle)
    }
    captureError?.let { throw it }
}

@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Attach any secondary recycle failure onto the unwinding capture Error without masking it.
private fun scheduleRecyclePreservingError(
    slot: WorkerSlot,
    reason: RecycleReason,
    captureError: Error?,
    scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
) {
    if (captureError == null) {
        scheduleRecycle(slot, reason)
        return
    }
    try {
        scheduleRecycle(slot, reason)
    } catch (secondary: Error) {
        if (secondary !== captureError) captureError.addSuppressed(secondary)
        throw captureError
    } catch (secondary: Exception) {
        captureError.addSuppressed(secondary)
    }
}

internal const val MAX_CRASH_REASON_CHARS = 512

internal fun isPeerDeathTransportFailure(cause: Throwable): Boolean =
    cause is PortalPeerClosedException ||
        cause is EOFException ||
        (cause is IOException && cause !is PortalReadTimeoutException && cause !is PortalAdmissionTimeoutException && cause !is PortalIncompleteFrameException)

internal fun isHostReplyBudgetDenial(cause: Throwable): Boolean = cause is PortalCallException && cause.isHostBudgetDenial

internal fun recycleReasonFor(
    processAlive: Boolean,
    cause: Throwable,
): RecycleReason =
    if (processAlive &&
        (
            cause is PortalReadTimeoutException ||
                cause is PortalAdmissionTimeoutException ||
                cause is PortalTimeoutException ||
                isHostReplyBudgetDenial(cause)
        )
    ) {
        RecycleReason.CALLER_TIMEOUT
    } else {
        RecycleReason.WORKER_FAILURE
    }

private fun handleRpcTransportException(
    callState: PortalBrokerCallState,
    returnedToPool: Boolean,
    slot: WorkerSlot,
    cause: Exception,
    context: BrokerCallContext,
): Nothing {
    val transportFailure = PortalBrokerCallMachine.evaluate(callState, PortalBrokerCallEvent.TransportFailed)
    check(transportFailure.state == PortalBrokerCallState.Failed)
    val crash = retireUnreturnedSlot(returnedToPool, slot, cause, context.captureCrashReportNow, context.scheduleRecycle)
    throw buildRpcTransportException(cause, crash)
}

internal fun buildRpcTransportException(
    cause: Throwable,
    crash: PortalWorkerCrashReport?,
): PortalCallException =
    when (cause) {
        is PortalReadTimeoutException ->
            PortalTimeoutException(
                message = "portal RPC timed out waiting for worker reply",
                evidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
                cause = cause,
            ).also { timeout -> crash?.let(timeout::attachWorkerCrash) }
        is PortalAdmissionTimeoutException ->
            PortalTimeoutException(
                message = "portal RPC timed out waiting for channel admission",
                evidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
                cause = cause,
            ).also { timeout -> crash?.let(timeout::attachWorkerCrash) }
        is PortalIncompleteFrameException ->
            PortalTimeoutException(
                message = "portal RPC timed out before completing frame",
                evidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
                cause = cause,
            ).also { timeout -> crash?.let(timeout::attachWorkerCrash) }
        else ->
            PortalCallException(
                PortalDiagnosticMessages.formatRuntimeCrashMessage(cause, crash),
                PortalInvocationEvidence.UNKNOWN_COMPLETION,
                cause,
                crash,
            )
    }

private fun retireFatalUnreturnedSlot(
    returnedToPool: Boolean,
    slot: WorkerSlot,
    fatal: Error,
    destroySlotNow: (WorkerSlot) -> Boolean,
    scheduleRecycle: (WorkerSlot, RecycleReason) -> Unit,
): Nothing {
    if (returnedToPool) raiseBrokerFailure(fatal)
    if (slot.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION) {
        slot.crash.retirementReason = SlotRetirementReason.WORKER_FAILURE
    }
    if (slot.crash.failureReason == null) {
        slot.crash.failureReason = (fatal.message ?: fatal.javaClass.simpleName).take(MAX_CRASH_REASON_CHARS)
    }
    PortalInvocationRetirement.retain(slot.retired, fatal)
    val retirement = dev.mazewall.platform.fd
        .ResourceRetirement()
    retirement.record(fatal)
    retirement.attempt { val _ = destroySlotNow(slot) }
    retirement.attempt { scheduleRecycle(slot, RecycleReason.WORKER_FAILURE) }
    retirement.finish()
    raiseBrokerFailure(fatal)
}

@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Isolate host decodeReply Exceptions so healthy workers return to pool while protocol/fatal failures retire them.
internal fun <T> validateCheckedOutReply(
    payloadBytes: ByteArray,
    decodeReply: (ByteArray) -> T,
    replyLease: PortalReplyBudget.ReplyLease?,
    currentState: () -> PortalBrokerCallState,
    onStateChange: (PortalBrokerCallState) -> Unit,
    releaseWorker: () -> Unit,
    slot: WorkerSlot? = null,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)? = null,
): BrokerCallOutcome<T> {
    val frame =
        if (slot != null && onProtocolViolation != null) {
            PortalProtocolViolationContext.ActiveFrame(slot, slot.workerEpoch) { reason -> onProtocolViolation(slot, reason) }
        } else {
            null
        }
    val outcome =
        try {
            val metered: () -> T = { replyLease?.runWithMeter { decodeReply(payloadBytes) } ?: decodeReply(payloadBytes) }
            val value = if (frame != null) PortalProtocolViolationContext.withFrame(frame, metered) else metered()
            BrokerCallOutcome.Value(value)
        } catch (protocolFailure: PortalCallException) {
            failDecodedProtocolError(frame, slot, onProtocolViolation, protocolFailure, currentState, onStateChange)
        } catch (interrupted: InterruptedException) {
            failReplyValidation(currentState(), "portal reply validation interrupted", interrupted, onStateChange)
        } catch (hostFailure: Exception) {
            frame?.reportedReason?.get()?.let { reported ->
                failReplyValidation(currentState(), reported, PortalMalformedPayloadException(reported, cause = hostFailure), onStateChange)
            }
            BrokerCallOutcome.HostFailure(hostFailure)
        }
    checkPostDecodeViolationOrInterrupt(frame, currentState, onStateChange)
    val validated = PortalBrokerCallMachine.evaluate(currentState(), PortalBrokerCallEvent.ReplyValidated)
    check(validated.state == PortalBrokerCallState.Completed && validated.effect == PortalBrokerCallEffect.ReleaseWorker)
    releaseWorker()
    onStateChange(validated.state)
    return outcome
}

private fun failDecodedProtocolError(
    frame: PortalProtocolViolationContext.ActiveFrame?,
    slot: WorkerSlot?,
    onProtocolViolation: ((WorkerSlot, String) -> Unit)?,
    protocolFailure: PortalCallException,
    currentState: () -> PortalBrokerCallState,
    onStateChange: (PortalBrokerCallState) -> Unit,
): Nothing {
    val reported = frame?.reportedReason?.get()
    val effectiveFailure =
        if (reported != null) PortalMalformedPayloadException(reported, cause = protocolFailure) else protocolFailure
    if (reported == null && effectiveFailure is PortalMalformedPayloadException && slot != null && onProtocolViolation != null) {
        onProtocolViolation(slot, effectiveFailure.message ?: "malformed portal reply")
    }
    failReplyValidation(currentState(), reported ?: protocolFailure.message ?: "malformed portal reply", effectiveFailure, onStateChange)
}

private fun checkPostDecodeViolationOrInterrupt(
    frame: PortalProtocolViolationContext.ActiveFrame?,
    currentState: () -> PortalBrokerCallState,
    onStateChange: (PortalBrokerCallState) -> Unit,
) {
    frame?.reportedReason?.get()?.let { reported ->
        failReplyValidation(currentState(), reported, PortalMalformedPayloadException(reported), onStateChange)
    }
    if (Thread.currentThread().isInterrupted) {
        val interrupted = InterruptedException("portal reply validation interrupted")
        failReplyValidation(currentState(), "portal reply validation interrupted", interrupted, onStateChange)
    }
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

internal fun <T> dispatchBrokerCallEffect(
    effect: PortalBrokerCallEffect,
    onValidatePayload: (ByteArray) -> BrokerCallOutcome<T>,
    onRemoteError: (PortalRemoteFailure) -> Nothing,
    onProtocolViolation: (String) -> Nothing = { reason -> throw PortalMalformedPayloadException(reason) },
): BrokerCallOutcome<T> =
    when (effect) {
        is PortalBrokerCallEffect.ValidatePayload -> onValidatePayload(effect.payload.unsafeBytes())
        is PortalBrokerCallEffect.RemoteError -> onRemoteError(decodeRemoteErrorPayload(effect.payload.unsafeBytes()))
        is PortalBrokerCallEffect.ProtocolViolation -> onProtocolViolation(effect.reason)
        is PortalBrokerCallEffect.CallbackAbortAcknowledged,
        is PortalBrokerCallEffect.ServiceCallback,
        PortalBrokerCallEffect.ReleaseWorker,
        is PortalBrokerCallEffect.RecycleWorker,
        is PortalBrokerCallEffect.PostTerminalObservation,
        PortalBrokerCallEffect.AwaitReply,
        -> throw PortalCallException(unexpectedEffectMessage(effect))
    }

internal fun decodeRemoteErrorPayload(payload: ByteArray): PortalRemoteFailure =
    try {
        PortalRemoteFailureCodec.decode(payload)
    } catch (invalid: IllegalArgumentException) {
        throw PortalCallException("portal worker returned an invalid error payload", PortalInvocationEvidence.COMPLETED, invalid)
    }

internal fun unexpectedEffectMessage(effect: PortalBrokerCallEffect): String =
    when (effect) {
        PortalBrokerCallEffect.ReleaseWorker -> "portal RPC produced unexpected release effect"
        is PortalBrokerCallEffect.RecycleWorker -> effect.reason
        is PortalBrokerCallEffect.ProtocolViolation -> effect.reason
        is PortalBrokerCallEffect.PostTerminalObservation -> "portal RPC observed ${effect.event} after ${effect.state}"
        PortalBrokerCallEffect.AwaitReply -> "portal RPC produced no terminal result"
        is PortalBrokerCallEffect.ServiceCallback -> "portal worker yielded an unexpected callback frame"
        is PortalBrokerCallEffect.CallbackAbortAcknowledged -> "portal worker acknowledged callback abort unexpectedly"
        is PortalBrokerCallEffect.ValidatePayload,
        is PortalBrokerCallEffect.RemoteError,
        -> error("handled effect $effect")
    }

internal fun handleInterruptedCall(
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
