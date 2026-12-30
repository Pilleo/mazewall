// @ref: docs/architecture/portals.md
@file:OptIn(
    io.mazewall.enforcer.api.MazewallExperimental::class,
    io.mazewall.platform.lifecycle.MazewallInternal::class,
)

package io.mazewall.portal.testing

import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalCallbackLimits
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalRemoteCallException
import io.mazewall.portal.PortalStateLostException
import io.mazewall.portal.PortalTimeoutException
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import io.mazewall.portal.wire.PortalAuxiliaryDescriptors
import io.mazewall.portal.wire.PortalAuxiliaryEntry
import io.mazewall.portal.wire.PortalCallbackScope
import io.mazewall.portal.wire.PortalCallbackSpec
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker
import io.mazewall.portal.wire.PortalWorkerCallbackSink
import io.mazewall.portal.wire.ReplyBudgetProfile
import io.mazewall.portal.wire.drainAuxiliaryDescriptors
import io.mazewall.portal.wire.withAuxiliaryFdBudget
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

@MazewallInternal
internal sealed interface LoopbackWorkerResult {
    @MazewallInternal
    data class Ok(
        val payload: ByteArray,
    ) : LoopbackWorkerResult

    @MazewallInternal
    data class Error(
        val failure: PortalRemoteFailure,
    ) : LoopbackWorkerResult
}

/**
 * In-memory [PortalWireBroker] extracted from [PortalLoopbackHarness] to keep both files compact
 * and run the exact same `PortalCallbackScope`, monotonic deadline, `PortalReplyBudget`,
 * `PortalProtocolViolation`, and `@PortalCallback` invariants as `ProcessBroker`.
 */
@MazewallInternal
@Suppress("ConcurrentMutableStateBudget") // SUPPRESSION-RATIONALE: [test-harness] Single-JVM test-only loopback counters and fault hooks; not production concurrency state.
internal class LoopbackWireBroker(
    private val groupId: String,
    private val dispatch: (
        methodWire: Int,
        payload: ByteArray,
        grants: List<Capability.ReadFd>,
        callbackSink: PortalWorkerCallbackSink?,
    ) -> LoopbackWorkerResult,
    private val replyGroupBytes: Long,
    private val replyRuntimeBytes: Long,
    private val maxRequestBytes: Int,
    private val callTimeoutMs: Long = PortalLoopbackOptions.DEFAULT_CALL_TIMEOUT_MS,
    private val callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults(),
) : PortalWireBroker {
    val nextRequestId = AtomicInteger(1)
    val callCount = AtomicInteger(0)
    val epoch = AtomicInteger(1)
    val stateLost = AtomicBoolean(false)
    val closed = AtomicBoolean(false)
    val protocolViolations = AtomicLong(0L)
    val pendingFault = AtomicReference<PortalLoopbackFault?>()
    private val frameQueue = ArrayDeque<PortalLoopbackFrameRecord>()

    fun snapshotFrames(): List<PortalLoopbackFrameRecord> = synchronized(frameQueue) { frameQueue.toList() }

    private fun recordFrame(
        requestId: Int,
        method: PortalMethod,
        kind: PortalKind,
        payloadBytes: Int,
    ) {
        synchronized(frameQueue) {
            frameQueue.addLast(PortalLoopbackFrameRecord(requestId, method.wire, kind.toString(), payloadBytes))
        }
    }

    override fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        decodeReply: (ByteArray) -> T,
    ): T = invokeValidated(method, payload, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, decodeReply = decodeReply)

    override fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        decodeReply: (ByteArray) -> T,
    ): T = executeWithDuplicatedGrants(method, payload, granted.toList(), emptyList(), decodeReply, replyProfile = replyProfile) { it }

    override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = invokeEncoded(method, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, encode = encode, decodeReply = decodeReply)

    override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = executeEncoded(method, granted.toList(), encode, decodeReply, replyProfile = replyProfile) { it }

    override fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T =
        if (encode == null) {
            executeWithDuplicatedGrants(method, ByteArray(0), granted.toList(), emptyList(), decodeReply, replyProfile = ReplyBudgetProfile.STRUCTURED) { it() }
        } else {
            executeEncoded(method, granted.toList(), encode, decodeReply, replyProfile = ReplyBudgetProfile.STRUCTURED) { it() }
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    override fun invokeOutboundBlob(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
    ): PortalBlob = executeOutboundBlob(method, granted.toList(), encode, maxBulkOutputBytes, callbackSpec = null)

    override fun <T> invokeWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: ((PortalRequestWriter) -> Unit)?,
        callbacks: PortalCallbackSpec,
        decodeReply: (ByteArray) -> T,
    ): T =
        if (encode == null) {
            executeWithDuplicatedGrants(
                method = method,
                payload = ByteArray(0),
                granted = granted.toList(),
                auxiliary = emptyList(),
                decodeReply = decodeReply,
                replyProfile = replyProfile,
                callbackSpec = callbacks,
            ) { it }
        } else {
            executeEncoded(
                method = method,
                granted = granted.toList(),
                encode = encode,
                decodeReply = decodeReply,
                replyProfile = replyProfile,
                callbackSpec = callbacks,
            ) { it }
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    override fun invokeOutboundBlobWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
        callbacks: PortalCallbackSpec,
    ): PortalBlob = executeOutboundBlob(method, granted.toList(), encode, maxBulkOutputBytes, callbackSpec = callbacks)

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    private fun executeOutboundBlob(
        method: PortalMethod,
        granted: List<Capability.ReadFd>,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
        callbackSpec: PortalCallbackSpec?,
    ): PortalBlob {
        require(maxBulkOutputBytes >= 0L) { "maxBulkOutputBytes must not be negative: $maxBulkOutputBytes" }
        if (!IS_LINUX_HOST) {
            return executeEncoded(
                method = method,
                granted = granted,
                encode = encode ?: {},
                decodeReply = { replyBytes -> RuntimePortalSynthesizer.wrapInlineBlobForLoopback(replyBytes, maxBulkOutputBytes) },
                outboundMemfd = null,
                callbackSpec = callbackSpec,
                finish = { it },
            )
        }
        return RuntimePortalSynthesizer.openOutboundMemfdForLoopback().use { outbound ->
            executeEncoded(
                method = method,
                granted = granted,
                encode = encode ?: {},
                decodeReply = { replyBytes -> outbound.seal(replyBytes, maxBulkOutputBytes) },
                outboundMemfd = outbound,
                callbackSpec = callbackSpec,
                finish = { it },
            )
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Ensure temporary auxiliary memfds close on any encoding failure without masking the primary Throwable.
    @Suppress("TooGenericExceptionCaught")
    private fun <D, T> executeEncoded(
        method: PortalMethod,
        granted: List<Capability.ReadFd>,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> D,
        outboundMemfd: RuntimePortalSynthesizer.LoopbackOutboundMemfd? = null,
        replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        callbackSpec: PortalCallbackSpec? = null,
        finish: (D) -> T,
    ): T {
        val outboundReserved = if (outboundMemfd != null) 1 else 0
        val maxAuxFds =
            if (IS_LINUX_HOST) {
                maxOf(0, PortalFrame.MAX_FDS - granted.size - outboundReserved)
            } else {
                0
            }
        val writer = PortalRequestWriter(maxBytes = maxRequestBytes).withAuxiliaryFdBudget(maxAuxFds)
        val auxiliary =
            try {
                encode(writer)
                val aux = writer.drainAuxiliaryDescriptors()
                if (granted.size + aux.size + outboundReserved > PortalFrame.MAX_FDS) {
                    PortalAuxiliaryDescriptors.closeTemporary(aux)
                    throw PortalCallException(
                        "Portal request requires ${granted.size + aux.size + outboundReserved} descriptors, exceeding limit ${PortalFrame.MAX_FDS}",
                        PortalInvocationEvidence.NOT_STARTED,
                    )
                }
                aux
            } catch (failure: Throwable) {
                PortalAuxiliaryDescriptors.closeTemporarySafely(writer.drainAuxiliaryDescriptors(), failure)
                throw failure
            }
        return executeWithDuplicatedGrants(method, writer.toByteArray(), granted, auxiliary, decodeReply, outboundMemfd, replyProfile, callbackSpec, finish)
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Close duplicated worker FDs and temporary auxiliary blobs deterministically while preserving primary failure.
    @Suppress("TooGenericExceptionCaught")
    private fun <D, T> executeWithDuplicatedGrants(
        method: PortalMethod,
        payload: ByteArray,
        granted: List<Capability.ReadFd>,
        auxiliary: List<PortalAuxiliaryEntry>,
        decodeReply: (ByteArray) -> D,
        outboundMemfd: RuntimePortalSynthesizer.LoopbackOutboundMemfd? = null,
        replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        callbackSpec: PortalCallbackSpec? = null,
        finish: (D) -> T,
    ): T {
        val workerGrants = ArrayList<Capability.ReadFd>(granted.size + auxiliary.size + if (outboundMemfd != null) 1 else 0)
        return AutoCloseable {
            if (auxiliary.isNotEmpty()) {
                PortalAuxiliaryDescriptors.closeTemporary(auxiliary)
            }
        }.use {
            AutoCloseable {
                if (workerGrants.isNotEmpty()) {
                    Capability.closeAll(workerGrants)
                }
            }.use {
                duplicateGrantsInto(workerGrants, granted, auxiliary, outboundMemfd)
                executeCall(method, payload, workerGrants, decodeReply, replyProfile, callbackSpec, finish)
            }
        }
    }

    private fun duplicateGrantsInto(
        workerGrants: MutableList<Capability.ReadFd>,
        granted: List<Capability.ReadFd>,
        auxiliary: List<PortalAuxiliaryEntry>,
        outboundMemfd: RuntimePortalSynthesizer.LoopbackOutboundMemfd?,
    ) {
        val deadline = Deadline.afterMillis(callTimeoutMs)
        for (grant in granted) {
            workerGrants.add(RuntimePortalSynthesizer.duplicateReadFdForLoopback(grant, deadline) { closed.get() })
        }
        for (entry in auxiliary) {
            workerGrants.add(RuntimePortalSynthesizer.duplicateBlobForLoopback(entry.blob))
        }
        if (outboundMemfd != null) {
            workerGrants.add(outboundMemfd.duplicateWorkerSlot())
        }
    }

    private fun checkCallAllowed() {
        check(!closed.get()) { "loopback portal harness is closed" }
        if (stateLost.get()) {
            throw PortalStateLostException(groupId)
        }
        PortalCallbackScope.checkCallEntry(groupId, callbackLimits.maxCallbackDepth)
    }

    private fun <D, T> executeCall(
        method: PortalMethod,
        payload: ByteArray,
        grants: List<Capability.ReadFd>,
        decodeReply: (ByteArray) -> D,
        replyProfile: ReplyBudgetProfile,
        callbackSpec: PortalCallbackSpec?,
        finish: (D) -> T,
    ): T {
        checkCallAllowed()
        return PortalCallbackScope.withActivePortalCall(groupId, callbackLimits.maxCallbackDepth) {
            PortalCallbackScope.withMonotonicDeadline(callTimeoutMs) { deadline ->
                executeScopedCall(method, payload, grants, deadline, decodeReply, replyProfile, callbackSpec, finish)
            }
        }
    }

    private fun <D, T> executeScopedCall(
        method: PortalMethod,
        payload: ByteArray,
        grants: List<Capability.ReadFd>,
        deadline: Deadline,
        decodeReply: (ByteArray) -> D,
        replyProfile: ReplyBudgetProfile,
        callbackSpec: PortalCallbackSpec?,
        finish: (D) -> T,
    ): T {
        val requestId = nextRequestId.getAndIncrement()
        callCount.incrementAndGet()
        recordFrame(requestId, method, PortalKind.Request, payload.size)

        pollCallLevelFault(callbackSpec != null)?.let { fault ->
            return handleFault(fault, requestId, method, deadline, decodeReply, replyProfile, finish)
        }

        val session =
            callbackSpec?.let { spec ->
                LoopbackCallbackSession(
                    LoopbackCallbackHooks(
                        requestId = requestId,
                        method = method,
                        deadline = deadline,
                        callbackSpec = spec,
                        callbackLimits = callbackLimits,
                        replyGroupBytes = replyGroupBytes,
                        replyRuntimeBytes = replyRuntimeBytes,
                        currentEpoch = epoch::get,
                        isClosed = closed::get,
                        recordFrame = { kind, size -> recordFrame(requestId, method, kind, size) },
                        recordViolation = ::recordProtocolViolation,
                        pollCallbackFault = ::pollCallbackLevelFault,
                    ),
                )
            }
        val workerResult =
            try {
                dispatch(method.wire, payload, grants, session)
            } finally {
                session?.close()
            }
        session?.protocolViolation?.let { throw it }
        session?.pendingHostAbort?.let { hostException ->
            val ack = PortalRemoteFailureCodec.hostAbortAckPayload()
            recordFrame(requestId, method, PortalKind.Error, ack.size)
            throw wrapHostCallbackException(hostException)
        }
        return finishWorkerResult(workerResult, requestId, method, deadline, decodeReply, replyProfile, finish)
    }

    private fun <D, T> finishWorkerResult(
        workerResult: LoopbackWorkerResult,
        requestId: Int,
        method: PortalMethod,
        deadline: Deadline,
        decodeReply: (ByteArray) -> D,
        replyProfile: ReplyBudgetProfile,
        finish: (D) -> T,
    ): T =
        when (workerResult) {
            is LoopbackWorkerResult.Ok -> {
                recordFrame(requestId, method, PortalKind.Response, workerResult.payload.size)
                decodeWithBudget(workerResult.payload, deadline, decodeReply, replyProfile, finish)
            }
            is LoopbackWorkerResult.Error -> {
                val encodedError = encodeBoundedFailure(workerResult.failure, maxRequestBytes)
                recordFrame(requestId, method, PortalKind.Error, encodedError.size)
                val decoded = PortalRemoteFailureCodec.decode(encodedError)
                throw PortalRemoteCallException(decoded.type, decoded.message, decoded.stackSummary, decoded.declaredIndex)
            }
        }

    private fun pollCallLevelFault(hasCallbacks: Boolean): PortalLoopbackFault? {
        while (true) {
            val current = pendingFault.get() ?: return null
            if (hasCallbacks && isCallbackPhaseFault(current)) return null
            if (pendingFault.compareAndSet(current, null)) return current
        }
    }

    private fun pollCallbackLevelFault(): PortalLoopbackFault? {
        while (true) {
            val current = pendingFault.get() ?: return null
            if (!isCallbackPhaseFault(current)) return null
            if (pendingFault.compareAndSet(current, null)) return current
        }
    }

    private fun isCallbackPhaseFault(fault: PortalLoopbackFault): Boolean =
        fault is PortalLoopbackFault.CallbackMalformedPayload ||
            fault is PortalLoopbackFault.CallbackQuotaExceeded

    private fun <D, T> handleFault(
        fault: PortalLoopbackFault,
        requestId: Int,
        method: PortalMethod,
        deadline: Deadline,
        decodeReply: (ByteArray) -> D,
        replyProfile: ReplyBudgetProfile,
        finish: (D) -> T,
    ): T =
        when (fault) {
            PortalLoopbackFault.UnknownCompletion ->
                throw PortalCallException("simulated unknown completion", PortalInvocationEvidence.UNKNOWN_COMPLETION)
            is PortalLoopbackFault.WorkerCrash -> {
                epoch.incrementAndGet()
                throw PortalCallException(fault.message, PortalInvocationEvidence.UNKNOWN_COMPLETION)
            }
            is PortalLoopbackFault.MalformedPayload -> {
                recordFrame(requestId, method, PortalKind.Response, fault.rawPayload.size)
                try {
                    decodeWithBudget(fault.rawPayload, deadline, decodeReply, replyProfile, finish)
                } catch (malformed: PortalMalformedPayloadException) {
                    epoch.incrementAndGet()
                    throw malformed
                }
            }
            PortalLoopbackFault.StateLost -> {
                stateLost.set(true)
                throw PortalStateLostException(groupId)
            }
            PortalLoopbackFault.CallbackReentrancy ->
                PortalCallbackScope.withWorkerCallback {
                    PortalCallbackScope.checkCallEntry(groupId, callbackLimits.maxCallbackDepth)
                    error("re-entrancy fault failed to reject active group $groupId")
                }
            PortalLoopbackFault.UnexpectedCallbackYield -> {
                recordFrame(requestId, method, PortalKind.CallbackYield, 0)
                recordProtocolViolation()
                throw PortalMalformedPayloadException("simulated unexpected CallbackYield on non-callback call")
            }
            PortalLoopbackFault.CallbackQuotaExceeded -> {
                recordProtocolViolation()
                throw PortalMalformedPayloadException("simulated loopback callback quota exceeded")
            }
            is PortalLoopbackFault.CallbackMalformedPayload -> {
                recordFrame(requestId, method, PortalKind.CallbackYield, fault.rawPayload.size)
                recordProtocolViolation()
                throw PortalMalformedPayloadException("simulated loopback malformed callback payload")
            }
        }

    private fun <D, T> decodeWithBudget(
        replyBytes: ByteArray,
        deadline: Deadline,
        decodeReply: (ByteArray) -> D,
        replyProfile: ReplyBudgetProfile,
        finish: (D) -> T,
    ): T =
        RuntimePortalSynthesizer.withProtocolViolationFrame(
            workerEpoch = epoch.get(),
            onViolation = { recordProtocolViolation() },
        ) {
            RuntimePortalSynthesizer.withReplyBudget(
                groupLimit = replyGroupBytes,
                runtimeLimit = replyRuntimeBytes,
                payloadBytes = replyBytes.size,
                replyProfile = replyProfile,
                deadline = deadline,
                aborted = { closed.get() },
            ) {
                val decoded = decodeReply(replyBytes)
                finish(decoded)
            }
        }

    private fun recordProtocolViolation() {
        protocolViolations.incrementAndGet()
        epoch.incrementAndGet()
    }

    private fun wrapHostCallbackException(hostException: Exception): Exception =
        when (hostException) {
            is PortalTimeoutException ->
                if (hostException.evidence == PortalInvocationEvidence.UNKNOWN_COMPLETION) {
                    hostException
                } else {
                    PortalTimeoutException(
                        hostException.message ?: "host callback timed out",
                        PortalInvocationEvidence.UNKNOWN_COMPLETION,
                        hostException,
                    )
                }
            is PortalCallException ->
                if (hostException.evidence == PortalInvocationEvidence.UNKNOWN_COMPLETION) {
                    hostException
                } else {
                    PortalCallException(
                        hostException.message ?: "host callback failed",
                        PortalInvocationEvidence.UNKNOWN_COMPLETION,
                        hostException,
                    )
                }
            else -> hostException
        }

    @MazewallInternal
    companion object {
        val IS_LINUX_HOST: Boolean =
            System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

        fun encodeBoundedFailure(
            failure: PortalRemoteFailure,
            maxBytes: Int,
        ): ByteArray {
            var encoded = PortalRemoteFailureCodec.encode(failure)
            var frameCount = failure.stackSummary.size - 1
            while (encoded.size > maxBytes && frameCount >= 0) {
                encoded =
                    PortalRemoteFailureCodec.encode(
                        failure.copy(stackSummary = failure.stackSummary.take(frameCount)),
                    )
                frameCount--
            }
            var msgLen = failure.message.length
            while (encoded.size > maxBytes && msgLen > 0) {
                msgLen /= 2
                if (msgLen > 0 && Character.isHighSurrogate(failure.message[msgLen - 1])) {
                    msgLen--
                }
                encoded =
                    PortalRemoteFailureCodec.encode(
                        failure.copy(message = failure.message.take(msgLen), stackSummary = emptyList()),
                    )
            }
            return encoded
        }
    }
}
