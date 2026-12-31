// @ref: docs/architecture/portals.md
@file:JvmName("PortalAuxiliaryCodec")

package dev.mazewall.portal.wire

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalBlobSupport
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import java.io.InputStream
import java.nio.file.Path

private const val SNAPSHOT_SCRATCH_BYTES: Int = 8_192
private const val INLINE_BLOB_FRAMING_OVERHEAD_BYTES: Long = 5L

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
    internal var allowDevFileFallback: Boolean = false
    private val entries = ArrayList<PortalAuxiliaryEntry>(0)
    private val devTempFiles = ArrayList<Path>(0)

    internal fun hasRemainingBudget(): Boolean = PortalAuxiliaryDescriptors.isLinuxHost && entries.size < budget

    internal fun canUpgradeSnapshot(maximumBytes: Int): Boolean =
        PortalAuxiliaryDescriptors.isLinuxHost &&
            entries.size + reservedBlobs < budget &&
            maximumBytes > PortalRequestWriter.INLINE_SNAPSHOT_THRESHOLD_BYTES

    internal fun drain(): List<PortalAuxiliaryEntry> {
        if (entries.isEmpty()) return emptyList()
        return entries.toList().also { entries.clear() }
    }

    internal fun registerDevTempFile(path: Path) {
        devTempFiles.add(path)
    }

    internal fun drainDevTempFiles(): List<Path> {
        if (devTempFiles.isEmpty()) return emptyList()
        return devTempFiles.toList().also { devTempFiles.clear() }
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
        PortalRequestWriter.BLOB_MODE_DEV_FILE -> {
            val scope = PortalAuxiliaryDescriptors.currentScopeOrNull()
            val expectedParent = scope?.devBlobDir?.parent
            if (expectedParent == null) {
                throw malformed("dev file portal blob transfer is forbidden outside CrossPlatformDevOnly worker scope")
            }
            val rawPath = string()
            val sizeBytes = long()
            if (sizeBytes < 0L) throw malformed("negative portal blob sizeBytes: $sizeBytes")
            val path = PortalBlobSupport.validateInboundDevBlobFile(rawPath, sizeBytes, expectedParent)
            val blob = PortalBlob.fromDevTransferFile(path, sizeBytes, deleteOnClose = false)
            auxiliaryState.track(blob)
            blob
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
        encodeOutboundBlobBody(outboundSlot, blob)
    } catch (failure: Throwable) {
        primaryFailure = failure
        throw failure
    } finally {
        closeOutboundBlobSafely(blob, primaryFailure)
    }
}

@OptIn(MazewallExperimental::class)
private fun encodeOutboundBlobBody(
    outboundSlot: Capability.ReadFd?,
    blob: PortalBlob,
): ByteArray {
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
        return PortalRequestWriter.forReply().apply { long(bytesWritten) }.toByteArray()
    }
    val devBlobDir = PortalAuxiliaryDescriptors.currentScopeOrNull()?.devBlobDir
    if (devBlobDir != null) {
        return encodeDevOutboundBlob(devBlobDir, blob)
    }
    val limit = PortalRequestWriter.currentReplyByteLimit()
    if (blob.sizeBytes > limit.toLong()) {
        throw dev.mazewall.portal.PortalMalformedPayloadException(
            "outbound PortalBlob size ${blob.sizeBytes} exceeds configured inline reply limit ($limit)",
        )
    }
    return blob.inlineBytesCopy()
}

@OptIn(MazewallExperimental::class)
private fun closeOutboundBlobSafely(
    blob: PortalBlob,
    primaryFailure: Throwable?,
) {
    if (primaryFailure == null) {
        blob.close()
    } else {
        val retirement = ResourceRetirement()
        retirement.attempt { blob.close() }
        retirement.finishFailure()?.let { secondary ->
            if (secondary !== primaryFailure) primaryFailure.addSuppressed(secondary)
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

internal fun PortalRequestWriter.withDevFileBlobFallback(enabled: Boolean): PortalRequestWriter {
    check(!isFinished && writtenBytes == 0) { "dev file blob fallback must be configured before encoding" }
    auxiliaryState.allowDevFileFallback = enabled
    return this
}

internal fun PortalRequestWriter.drainDevTempFiles(): List<Path> = auxiliaryState.drainDevTempFiles()

@MazewallInternal
@MazewallExperimental
public fun PortalRequestWriter.blob(value: PortalBlob) {
    check(!isFinished) { "portal request writer is already finished" }
    if (value.isClosed) {
        throw PortalCallException("portal blob is closed", PortalInvocationEvidence.NOT_STARTED)
    }
    val wantsLinuxMemfd =
        auxiliaryState.budget > 0 &&
            PortalAuxiliaryDescriptors.isLinuxHost &&
            (!value.isInline || value.sizeBytes > PortalBlob.INLINE_THRESHOLD_BYTES.toLong())
    if (wantsLinuxMemfd) {
        if (!auxiliaryState.hasRemainingBudget()) {
            throw PortalCallException(
                "portal auxiliary descriptor budget exhausted (limit=${auxiliaryState.budget}, reservedBlobs=${auxiliaryState.reservedBlobs})",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        value.materializeForMemfdTransfer()
        val fdIndex = auxiliaryState.register(value, owned = false)
        byte(PortalRequestWriter.BLOB_MODE_MEMFD)
        varint(fdIndex)
        long(value.sizeBytes)
        return
    }
    val remainingForInline = maxOf(0L, maxBytes.toLong() - writtenBytes.toLong() - INLINE_BLOB_FRAMING_OVERHEAD_BYTES)
    val devInlineCap = minOf(PortalBlob.INLINE_THRESHOLD_BYTES.toLong(), remainingForInline)
    if (auxiliaryState.allowDevFileFallback && value.sizeBytes > devInlineCap) {
        val tempFile = PortalBlobSupport.writeBlobToDevTransferFile(value, dir = null, prefix = PortalBlobSupport.DEV_INBOUND_PREFIX)
        auxiliaryState.registerDevTempFile(tempFile)
        byte(PortalRequestWriter.BLOB_MODE_DEV_FILE)
        string(tempFile.toString())
        long(value.sizeBytes)
        if (auxiliaryState.reservedBlobs > 0) auxiliaryState.reservedBlobs--
        return
    }
    val inlineBytes = value.inlineBytesCopy()
    byte(PortalRequestWriter.BLOB_MODE_INLINE)
    bytes(inlineBytes)
    if (auxiliaryState.reservedBlobs > 0) auxiliaryState.reservedBlobs--
}

@OptIn(MazewallExperimental::class)
private fun encodeDevOutboundBlob(
    devBlobDir: Path,
    blob: PortalBlob,
): ByteArray {
    val inlineCap = minOf(PortalBlob.INLINE_THRESHOLD_BYTES.toLong(), maxOf(0L, PortalRequestWriter.currentReplyByteLimit().toLong() - 1L))
    if (blob.sizeBytes <= inlineCap) {
        val inline = blob.inlineBytesCopy()
        val out = ByteArray(1 + inline.size)
        out[0] = PortalRequestWriter.BLOB_MODE_INLINE
        inline.copyInto(out, destinationOffset = 1)
        return out
    }
    val filePath =
        blob.detachDevTempFileIn(devBlobDir)
            ?: PortalBlobSupport.writeBlobToDevTransferFile(blob, dir = devBlobDir, prefix = PortalBlobSupport.DEV_OUTBOUND_PREFIX)
    return PortalRequestWriter
        .forReply()
        .apply {
            byte(PortalRequestWriter.BLOB_MODE_DEV_FILE)
            string(filePath.toString())
            long(blob.sizeBytes)
        }.toByteArray()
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
