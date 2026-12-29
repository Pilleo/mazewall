// @ref: docs/architecture/portals.md
@file:JvmName("PortalAuxiliaryCodec")

package io.mazewall.portal.wire

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import java.io.InputStream

private const val SNAPSHOT_SCRATCH_BYTES: Int = 8_192

@MazewallInternal
public class ReaderAuxiliaryState internal constructor() {
    private var descriptors: List<Capability.ReadFd> = emptyList()
    private var nextIndex: Int = 0

    @OptIn(MazewallExperimental::class)
    private val openedBlobs = ArrayList<PortalBlob>(0)

    internal fun attach(
        reader: PortalCodec.Reader,
        granted: List<Capability.ReadFd>,
        startIndex: Int,
    ) {
        check(nextIndex == 0 && descriptors.isEmpty()) { "auxiliary descriptors already attached" }
        if (startIndex < 0 || startIndex > granted.size) {
            throw reader.malformed("invalid auxiliary descriptor startIndex=$startIndex for size=${granted.size}")
        }
        descriptors = if (startIndex == granted.size) emptyList() else granted.subList(startIndex, granted.size)
    }

    internal fun consume(
        reader: PortalCodec.Reader,
        fdIndex: Int,
    ): Capability.ReadFd {
        if (fdIndex != nextIndex) {
            throw reader.malformed("noncanonical auxiliary descriptor index: expected $nextIndex, got $fdIndex")
        }
        if (fdIndex !in descriptors.indices) {
            throw reader.malformed("missing auxiliary descriptor at index $fdIndex (received ${descriptors.size})")
        }
        nextIndex++
        return descriptors[fdIndex]
    }

    @OptIn(MazewallExperimental::class)
    internal fun track(blob: PortalBlob) {
        if (!PortalAuxiliaryDescriptors.registerIfScoped(blob)) {
            openedBlobs.add(blob)
        }
    }

    @OptIn(MazewallExperimental::class)
    internal fun closeAll() {
        if (openedBlobs.isEmpty()) return
        val snapshot = openedBlobs.toList()
        openedBlobs.clear()
        val retirement = ResourceRetirement()
        for (blob in snapshot) {
            retirement.attempt { blob.close() }
        }
        retirement.finish()
    }

    internal fun consumeOutboundSlot(reader: PortalCodec.Reader): Capability.ReadFd? {
        val supportsFdTransfer = PortalAuxiliaryDescriptors.currentScopeOrNull()?.supportsFdTransfer ?: PortalAuxiliaryDescriptors.isLinuxHost
        val remaining = descriptors.size - nextIndex
        if (!supportsFdTransfer) {
            if (remaining != 0) {
                throw reader.malformed("unexpected auxiliary descriptors ($remaining) on descriptor-free transport")
            }
            return null
        }
        if (remaining != 1) {
            throw reader.malformed("expected exactly 1 outbound PortalBlob descriptor, got $remaining")
        }
        val slot = descriptors[nextIndex]
        nextIndex++
        PortalAuxiliaryDescriptors.currentScopeOrNull()?.bindOutboundSlot(slot)
        return slot
    }

    internal fun requireAllConsumed(reader: PortalCodec.Reader) {
        if (nextIndex != descriptors.size) {
            throw reader.malformed("unconsumed auxiliary descriptors (${descriptors.size - nextIndex} remaining)")
        }
    }
}

@MazewallInternal
public class WriterAuxiliaryState internal constructor() {
    internal var budget: Int = 0
    internal var reservedBlobs: Int = 0
    private val entries = ArrayList<PortalAuxiliaryEntry>(0)

    internal fun canUpgradeSnapshot(maximumBytes: Int): Boolean =
        PortalAuxiliaryDescriptors.isLinuxHost &&
            entries.size + reservedBlobs < budget &&
            maximumBytes > PortalRequestWriter.INLINE_SNAPSHOT_THRESHOLD_BYTES

    internal fun drain(): List<PortalAuxiliaryEntry> {
        if (entries.isEmpty()) return emptyList()
        return entries.toList().also { entries.clear() }
    }

    @OptIn(MazewallExperimental::class)
    internal fun register(
        blob: PortalBlob,
        owned: Boolean,
    ): Int {
        val overBudget = entries.size >= budget || (owned && entries.size + reservedBlobs >= budget)
        if (!PortalAuxiliaryDescriptors.isLinuxHost || overBudget) {
            val failure =
                PortalCallException(
                    "portal auxiliary descriptor budget exhausted (limit=$budget, reservedBlobs=$reservedBlobs)",
                    PortalInvocationEvidence.NOT_STARTED,
                )
            if (owned) {
                PortalAuxiliaryDescriptors.closeTemporarySafely(listOf(PortalAuxiliaryEntry(blob, owned = true)), failure)
            }
            throw failure
        }
        val index = entries.size
        entries.add(PortalAuxiliaryEntry(blob, owned))
        if (!owned && reservedBlobs > 0) reservedBlobs--
        return index
    }
}

@MazewallInternal
public fun PortalCodec.Reader.withAuxiliaryDescriptors(
    descriptors: List<Capability.ReadFd>,
    startIndex: Int,
): PortalCodec.Reader {
    auxiliaryState.attach(this, descriptors, startIndex)
    return this
}

// SUPPRESSION-RATIONALE: [ownership-transfer] Inline PortalBlob owns no FD/mmap; memfd PortalBlob is registered in WorkerScope or reader.auxiliaryState.
@Suppress("MissingUseCall")
@MazewallInternal
@MazewallExperimental
public fun PortalCodec.Reader.portalBlob(): PortalBlob =
    when (val mode = byte()) {
        PortalRequestWriter.BLOB_MODE_INLINE ->
            PortalBlob.fromInlineBytes(readBytes(PortalCodec.MAX_PAYLOAD_BYTES, PortalCodec.PayloadShape.BYTES))
        PortalRequestWriter.BLOB_MODE_MEMFD -> {
            val fdIndex = varint()
            val sizeBytes = long()
            if (sizeBytes < 0L) throw malformed("negative portal blob sizeBytes: $sizeBytes")
            val cap = auxiliaryState.consume(this, fdIndex)
            openTrackedBlob(this, cap, sizeBytes)
        }
        else -> throw malformed("invalid portal blob mode tag: $mode")
    }

@MazewallInternal
@OptIn(MazewallExperimental::class)
public fun PortalCodec.Reader.inputSnapshot(maximumBytes: Int): InputStream {
    require(maximumBytes >= 0) { "portal input snapshot maximumBytes must not be negative" }
    return when (val mode = byte()) {
        PortalRequestWriter.SNAPSHOT_MODE_INLINE ->
            readBytes(minOf(maximumBytes, PortalCodec.MAX_PAYLOAD_BYTES), PortalCodec.PayloadShape.BYTES).inputStream()
        PortalRequestWriter.SNAPSHOT_MODE_MEMFD -> {
            val fdIndex = varint()
            val sizeBytes = long()
            if (sizeBytes < 0L || sizeBytes > maximumBytes.toLong()) {
                throw malformed("portal input snapshot size $sizeBytes exceeds configured limit of $maximumBytes bytes")
            }
            val cap = auxiliaryState.consume(this, fdIndex)
            // SUPPRESSION-RATIONALE: [ownership-transfer] Returned stream's backing PortalBlob is owned by WorkerScope or reader.closeAuxiliaryBlobs().
            @Suppress("MissingUseCall")
            openTrackedBlob(this, cap, sizeBytes).asInputStream()
        }
        else -> throw malformed("invalid portal input snapshot mode tag: $mode")
    }
}

@MazewallInternal
public fun PortalCodec.Reader.closeAuxiliaryBlobs() {
    auxiliaryState.closeAll()
}

@MazewallInternal
public fun PortalCodec.Reader.consumeOutboundBlobSlot(): Capability.ReadFd? = auxiliaryState.consumeOutboundSlot(this)

// SUPPRESSION-RATIONALE: [cleanup-boundary] Close returned worker PortalBlob in finally while preserving primary Throwable.
@Suppress("TooGenericExceptionCaught")
@MazewallInternal
@MazewallExperimental
public fun encodeOutboundBlob(
    outboundSlot: Capability.ReadFd?,
    blob: PortalBlob,
): ByteArray {
    var primaryFailure: Throwable? = null
    return try {
        check(!blob.isClosed) { "portal blob is closed" }
        if (outboundSlot != null) {
            val bytesWritten =
                if (blob.isOutboundWrittenTo(outboundSlot)) {
                    blob.sizeBytes
                } else {
                    check(PortalAuxiliaryDescriptors.currentScopeOrNull()?.wasOutboundSlotClaimed() != true) {
                        "outbound PortalBlob slot was already written by a different unreturned PortalBlob"
                    }
                    blob.writeToOutboundSlot(outboundSlot)
                }
            PortalRequestWriter.forReply().apply { long(bytesWritten) }.toByteArray()
        } else {
            val limit = PortalRequestWriter.currentReplyByteLimit()
            if (blob.sizeBytes > limit.toLong()) {
                throw io.mazewall.portal.PortalMalformedPayloadException(
                    "outbound PortalBlob size ${blob.sizeBytes} exceeds configured inline reply limit ($limit)",
                )
            }
            blob.inlineBytesCopy()
        }
    } catch (failure: Throwable) {
        primaryFailure = failure
        throw failure
    } finally {
        val active = primaryFailure
        if (active == null) {
            blob.close()
        } else {
            val retirement = ResourceRetirement()
            retirement.attempt { blob.close() }
            retirement.finishFailure()?.let { secondary ->
                if (secondary !== active) active.addSuppressed(secondary)
            }
        }
    }
}

@MazewallInternal
public fun PortalRequestWriter.withAuxiliaryFdBudget(maxAuxiliaryFds: Int): PortalRequestWriter {
    check(!isFinished && writtenBytes == 0) { "auxiliary descriptor budget must be attached before encoding" }
    require(maxAuxiliaryFds in 0..PortalCodec.MAX_FDS) {
        "auxiliary descriptor budget $maxAuxiliaryFds not in 0..${PortalCodec.MAX_FDS}"
    }
    auxiliaryState.budget = maxAuxiliaryFds
    return this
}

@MazewallInternal
public fun PortalRequestWriter.reserveBlobSlots(count: Int): PortalRequestWriter {
    check(!isFinished) { "portal request writer is already finished" }
    require(count in 0..PortalCodec.MAX_FDS) {
        "reserved blob slot count $count not in 0..${PortalCodec.MAX_FDS}"
    }
    auxiliaryState.reservedBlobs = count
    return this
}

@MazewallInternal
public fun PortalRequestWriter.drainAuxiliaryDescriptors(): List<PortalAuxiliaryEntry> = auxiliaryState.drain()

@MazewallInternal
@MazewallExperimental
public fun PortalRequestWriter.blob(value: PortalBlob) {
    check(!isFinished) { "portal request writer is already finished" }
    if (value.isClosed) {
        throw PortalCallException("portal blob is closed", PortalInvocationEvidence.NOT_STARTED)
    }
    if (value.isInline || auxiliaryState.budget == 0) {
        val inlineBytes = value.inlineBytesCopy()
        byte(PortalRequestWriter.BLOB_MODE_INLINE)
        bytes(inlineBytes)
        if (auxiliaryState.reservedBlobs > 0) auxiliaryState.reservedBlobs--
        return
    }
    val fdIndex = auxiliaryState.register(value, owned = false)
    byte(PortalRequestWriter.BLOB_MODE_MEMFD)
    varint(fdIndex)
    long(value.sizeBytes)
}

@OptIn(MazewallExperimental::class)
internal fun writeProbeableInputSnapshot(
    writer: PortalRequestWriter,
    source: InputStream,
    maximumBytes: Int,
) {
    val prefix = ByteArray(PortalRequestWriter.INLINE_SNAPSHOT_THRESHOLD_BYTES + 1)
    val prefixLen = probeSnapshotPrefix(source, prefix)
    if (prefixLen <= PortalRequestWriter.INLINE_SNAPSHOT_THRESHOLD_BYTES) {
        writer.byte(PortalRequestWriter.SNAPSHOT_MODE_INLINE)
        writer.bytes(if (prefixLen == prefix.size) prefix else prefix.copyOf(prefixLen))
        return
    }
    // SUPPRESSION-RATIONALE: [ownership-transfer] Newly sealed memfd is registered in writer.auxiliaryState and closed by broker in finally.
    @Suppress("MissingUseCall")
    val blob = PortalBlob.fromPrefixAndStream(prefix, prefixLen, source, maximumBytes.toLong())
    val fdIndex = writer.auxiliaryState.register(blob, owned = true)
    writer.byte(PortalRequestWriter.SNAPSHOT_MODE_MEMFD)
    writer.varint(fdIndex)
    writer.long(blob.sizeBytes)
}

private fun probeSnapshotPrefix(
    source: InputStream,
    prefix: ByteArray,
): Int {
    var total = 0
    while (total < prefix.size) {
        val readLimit = minOf(SNAPSHOT_SCRATCH_BYTES, prefix.size - total)
        val read = source.read(prefix, total, readLimit)
        if (read < 0) break
        if (read > 0) total += read
    }
    return total
}

@OptIn(MazewallExperimental::class)
private fun openTrackedBlob(
    reader: PortalCodec.Reader,
    cap: Capability.ReadFd,
    sizeBytes: Long,
): PortalBlob {
    // SUPPRESSION-RATIONALE: [ownership-transfer] Borrowed PortalBlob is registered in WorkerScope or reader.auxiliaryState for deterministic close.
    @Suppress("MissingUseCall")
    val blob = PortalBlob.fromAdoptedReadFd(cap, sizeBytes)
    reader.auxiliaryState.track(blob)
    return blob
}
