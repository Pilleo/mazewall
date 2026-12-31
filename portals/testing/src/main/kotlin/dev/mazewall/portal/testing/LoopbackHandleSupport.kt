// @ref: docs/architecture/portals.md
@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.testing

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalHandlePin
import dev.mazewall.portal.PortalHandleToken
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalHandleStubFactory
import dev.mazewall.portal.wire.PortalHandleTableScope
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.WorkerHandleTable
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * In-memory `@PortalHandle` lifecycle manager for [LoopbackWireBroker], mirroring
 * `BrokerHandleRegistry` + `WorkerHandleTable` epoch rotation, capacity enforcement,
 * `HANDLE_RELEASE` frame recording, and callback-thread deferred release (H-1..H-4).
 */
@MazewallInternal
internal class LoopbackHandleSupport(
    private val groupId: String,
    private val maxHandlesPerWorker: Int,
    private val currentEpoch: () -> Int,
    private val isClosed: () -> Boolean,
    private val nextRequestId: () -> Int,
    private val recordFrame: (Int, PortalMethod, PortalKind, Int) -> Unit,
    private val onProtocolViolation: () -> Unit,
) {
    // SUPPRESSION-RATIONALE: [ownership-transfer] Owned by handleTableRef and closed in rotateEpoch() and close().
    @Suppress("MissingUseCall")
    private val handleTableRef = AtomicReference(WorkerHandleTable(maxEntries = maxHandlesPerWorker))
    private val liveSlots = ConcurrentHashMap.newKeySet<Long>()
    private val deferredLock = Any()
    private val deferredReleases = ArrayDeque<PortalHandleToken>()

    val activeHandleCount: Int
        get() = liveSlots.size

    fun currentTable(): WorkerHandleTable = handleTableRef.get()

    // SUPPRESSION-RATIONALE: [ownership-transfer] Replacement WorkerHandleTable is stored in handleTableRef and closed on next rotation or close().
    @Suppress("MissingUseCall")
    fun rotateEpoch(newEpoch: Int) {
        val oldTable = handleTableRef.getAndSet(WorkerHandleTable(maxEntries = maxHandlesPerWorker))
        liveSlots.removeIf { raw -> PortalHandleToken.fromRaw(raw).workerEpoch < newEpoch }
        synchronized(deferredLock) {
            deferredReleases.removeIf { token -> token.workerEpoch < newEpoch }
        }
        oldTable.close()
    }

    fun close() {
        val table = handleTableRef.get()
        liveSlots.clear()
        synchronized(deferredLock) {
            deferredReleases.clear()
        }
        table.close()
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Roll back registered loopback handle slot if stub instantiation fails without masking primary Throwable.
    @Suppress("TooGenericExceptionCaught")
    fun <H : AutoCloseable> registerAndInstantiate(
        broker: PortalWireBroker,
        openedEpoch: Int,
        handleContractName: String,
        ownerTenantId: String?,
        replyBytes: ByteArray,
        factory: PortalHandleStubFactory<H>,
    ): H {
        val slotId =
            try {
                PortalHandleTableScope.decodeSlotId(replyBytes, "$handleContractName.open")
            } catch (malformed: PortalMalformedPayloadException) {
                onProtocolViolation()
                throw malformed
            }
        val token = PortalHandleToken.pack(openedEpoch, slotId)
        if (!liveSlots.add(token.raw)) {
            rejectProtocolViolation("duplicate live @PortalHandle slotId=$slotId for epoch $openedEpoch", "$handleContractName.open")
        }
        if (liveSlots.size > maxHandlesPerWorker) {
            liveSlots.remove(token.raw)
            rejectProtocolViolation("live @PortalHandle count exceeded maxHandlesPerWorker ($maxHandlesPerWorker)", "$handleContractName.open")
        }
        // SUPPRESSION-RATIONALE: [ownership-transfer] PortalHandlePin ownership transfers to the synthesized handle proxy returned to the caller.
        @Suppress("MissingUseCall")
        val pin =
            PortalHandlePin(
                token = token,
                isolationGroup = groupId,
                contractName = handleContractName,
                ownerTenantId = ownerTenantId,
                isEpochLive = { currentEpoch() == openedEpoch && !isClosed() },
                onReleaseSync = ::releaseSync,
                onReleaseDeferred = ::enqueueDeferred,
            )
        return try {
            factory.create(broker, pin)
        } catch (failure: Throwable) {
            liveSlots.remove(token.raw)
            throw failure
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Mirror ProcessBrokerHandleSupport.releaseHandleSync: swallow non-fatal guest close() errors on loopback while still releasing host slot and propagating Errors; WorkerHandleTable is borrowed from handleTableRef.
    @Suppress("TooGenericExceptionCaught", "MissingUseCall")
    fun releaseSync(token: PortalHandleToken) {
        if (isClosed() || currentEpoch() != token.workerEpoch) {
            liveSlots.remove(token.raw)
            return
        }
        val payload = PortalHandleTableScope.encodeReleasePayload(intArrayOf(token.slotId))
        val requestId = nextRequestId()
        recordFrame(requestId, PortalInternalMethods.HANDLE_RELEASE, PortalKind.Request, payload.size)
        try {
            val reply = PortalHandleTableScope.handleReleasePayload(currentTable(), payload)
            recordFrame(requestId, PortalInternalMethods.HANDLE_RELEASE, PortalKind.Response, reply.size)
        } catch (_: Exception) {
            recordFrame(requestId, PortalInternalMethods.HANDLE_RELEASE, PortalKind.Error, 0)
        } finally {
            liveSlots.remove(token.raw)
        }
    }

    fun enqueueDeferred(token: PortalHandleToken) {
        synchronized(deferredLock) {
            deferredReleases.addLast(token)
        }
    }

    fun drainDeferredReleases() {
        while (true) {
            val next =
                synchronized(deferredLock) {
                    deferredReleases.pollFirst()
                } ?: return
            releaseSync(next)
        }
    }

    private fun rejectProtocolViolation(
        message: String,
        method: String,
    ): Nothing {
        onProtocolViolation()
        throw PortalMalformedPayloadException(message, method)
    }
}

@MazewallInternal
internal fun pollPendingLoopbackFault(
    pendingFault: AtomicReference<PortalLoopbackFault?>,
    predicate: (PortalLoopbackFault) -> Boolean,
): PortalLoopbackFault? {
    while (true) {
        val current = pendingFault.get() ?: return null
        if (!predicate(current)) return null
        if (pendingFault.compareAndSet(current, null)) return current
    }
}

@MazewallInternal
internal fun wrapLoopbackHostCallbackException(hostException: Exception): Exception =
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
internal fun encodeLoopbackBoundedFailure(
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

@MazewallInternal
internal fun isLoopbackCallbackPhaseFault(fault: PortalLoopbackFault): Boolean =
    fault is PortalLoopbackFault.CallbackMalformedPayload ||
        fault is PortalLoopbackFault.CallbackQuotaExceeded
