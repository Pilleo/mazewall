package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Streaming, zero-full-archive-buffer ZIP Central Directory validator and entry reader backed by
 * positional [FileChannel] reads. Enforces all [ZipHygieneScanner] structural hygiene, contiguity,
 * LFH/extra-field, data-descriptor, budget, and CRC-32 invariants.
 */
internal object DiskZipHygieneStreamer {
    internal const val STREAM_BUFFER_BYTES = 64 * 1024
    internal const val DEFAULT_STREAM_CHUNK_BYTES = STREAM_BUFFER_BYTES

    internal data class VerifiedZipSlice(
        val dataStart: Long,
        val compressedSize: Long,
        val uncompressedSize: Long,
        val compressionMethod: Int,
        val expectedCrc32: Long,
        val entryName: String,
    )

    internal class VerifiedZipEntry(
        val entry: ZipHygieneScanner.CentralDirectoryEntry,
        val slice: VerifiedZipSlice,
        val nextOffset: Long,
        private val channel: FileChannel,
        private val sourceLabel: String,
    ) {
        var isVerified: Boolean = false
            private set

        fun openStream(): InputStream =
            openVerifiedSliceStream(channel, slice, sourceLabel) {
                isVerified = true
            }

        fun drainAndVerify(onChunk: (ByteArray, Int) -> Unit) {
            val buf = ByteArray(STREAM_BUFFER_BYTES)
            openStream().use { stream ->
                while (true) {
                    val read = stream.read(buf)
                    if (read < 0) break
                    if (read > 0) onChunk(buf, read)
                }
            }
        }

        fun readAllBytes(maxBytes: Long = Long.MAX_VALUE): ByteArray {
            if (entry.uncompressedSize > maxBytes || entry.uncompressedSize > Int.MAX_VALUE.toLong()) {
                ZipHygieneScanner.failBudget("ZIP entry '${entry.name}' exceeds read buffer limit in $sourceLabel")
            }
            return readSliceIntoArray(channel, slice, sourceLabel).also { isVerified = true }
        }
    }

    internal data class ValidatedHeaderInfo(
        val scan: ZipHygieneScanner.CentralDirectoryScan,
        val fileSize: Long,
    )

    fun streamVerifiedEntries(
        path: Path,
        sourceLabel: String = path.toString(),
        maxArchiveBytes: Long = ZipHygieneScanner.DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
        maxEntryBytes: Long = ZipEntryExtractor.MAX_UNCOMPRESSED_ENTRY_BYTES,
        maxTotalUncompressedBytes: Long = ZipHygieneScanner.DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
        allowDuplicateDirectories: Boolean = false,
        requireZeroComment: Boolean = false,
        onManifestPreRead: ((ZipHygieneScanner.CentralDirectoryScan, ByteArray?) -> Unit)? = null,
        onArchiveSha256: ((String) -> Unit)? = null,
        onEntry: (VerifiedZipEntry) -> Unit,
    ): ZipHygieneScanner.CentralDirectoryScan {
        validateBudgets(maxArchiveBytes, maxTotalUncompressedBytes, sourceLabel)
        FileChannel.open(path, StandardOpenOption.READ).use { channel ->
            val header = validateChannelDirectory(channel, sourceLabel, maxArchiveBytes, allowDuplicateDirectories, requireZeroComment)
            if (onManifestPreRead != null) {
                val manifestBytes = readValidatedManifestIfPresent(channel, header.scan, maxEntryBytes, maxTotalUncompressedBytes, sourceLabel)
                onManifestPreRead(header.scan, manifestBytes)
            }
            streamSortedEntries(channel, header.scan, maxEntryBytes, maxTotalUncompressedBytes, sourceLabel, onEntry)
            if (onArchiveSha256 != null) {
                onArchiveSha256(computeChannelSha256(channel, header.fileSize, sourceLabel))
            }
            return header.scan
        }
    }

    fun readVerifiedSliceBytes(
        archivePath: Path,
        slice: VerifiedZipSlice,
        sourceLabel: String,
        chunkSize: Int = DEFAULT_STREAM_CHUNK_BYTES,
    ): ByteArray =
        try {
            FileChannel.open(archivePath, StandardOpenOption.READ).use { channel ->
                val fileSize = channel.size()
                if (slice.dataStart < 0L || slice.compressedSize < 0L || slice.dataStart > fileSize || slice.compressedSize > fileSize - slice.dataStart) {
                    ZipHygieneScanner.failIntegrity("ZIP slice '${slice.entryName}' out of bounds in mutated archive $sourceLabel")
                }
                if (slice.uncompressedSize < 0L || slice.uncompressedSize > Int.MAX_VALUE.toLong()) {
                    ZipHygieneScanner.failIntegrity("ZIP slice '${slice.entryName}' has invalid uncompressed size in $sourceLabel")
                }
                readSliceIntoArray(channel, slice, sourceLabel, chunkSize)
            }
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Failed to read verified ZIP slice '${slice.entryName}' from $sourceLabel: ${ex.message.orEmpty()}",
                cause = ex,
            )
        }

    internal fun validateChannelDirectory(
        channel: FileChannel,
        sourceLabel: String,
        maxArchiveBytes: Long,
        allowDuplicateDirectories: Boolean,
        requireZeroComment: Boolean,
    ): ValidatedHeaderInfo {
        val fileSize = channel.size()
        if (fileSize > maxArchiveBytes) {
            ZipHygieneScanner.failBudget("Archive size ($fileSize bytes) exceeds limit ($maxArchiveBytes bytes) in $sourceLabel")
        }
        if (fileSize > ZipHygieneScanner.UINT32_MASK) {
            ZipHygieneScanner.failBudget("Archive size ($fileSize bytes) exceeds ZIP32 bounds in $sourceLabel")
        }
        val tailSize = minOf(fileSize, (ZipHygieneScanner.MAX_ZIP_COMMENT + ZipHygieneScanner.EOCD_MIN_SIZE).toLong()).toInt()
        val tailOffset = fileSize - tailSize
        val tailBytes = readFullyAt(channel, tailOffset, tailSize, sourceLabel)
        val localEocdOffset = ZipHygieneScanner.findEocdOffset(tailBytes, requireZeroComment, sourceLabel)
        val tailBuf = ByteBuffer.wrap(tailBytes).order(ByteOrder.LITTLE_ENDIAN)
        val eocdOffset = tailOffset + localEocdOffset.toLong()
        val diskNumber = tailBuf.getShort(localEocdOffset + ZipHygieneScanner.EOCD_OFFSET_DISK).toInt() and ZipHygieneScanner.UINT16_MASK
        val cdStartDisk = tailBuf.getShort(localEocdOffset + ZipHygieneScanner.EOCD_OFFSET_CD_DISK).toInt() and ZipHygieneScanner.UINT16_MASK
        val diskEntries = tailBuf.getShort(localEocdOffset + ZipHygieneScanner.EOCD_OFFSET_DISK_ENTRIES).toInt() and ZipHygieneScanner.UINT16_MASK
        val totalEntries = tailBuf.getShort(localEocdOffset + ZipHygieneScanner.EOCD_OFFSET_ENTRIES).toInt() and ZipHygieneScanner.UINT16_MASK
        val cdSize = tailBuf.getInt(localEocdOffset + ZipHygieneScanner.EOCD_OFFSET_CD_SIZE).toLong() and ZipHygieneScanner.UINT32_MASK
        val cdOffset = tailBuf.getInt(localEocdOffset + ZipHygieneScanner.EOCD_OFFSET_CD_OFFSET).toLong() and ZipHygieneScanner.UINT32_MASK
        ZipHygieneScanner.validateEocdFields(diskNumber, cdStartDisk, diskEntries, totalEntries, cdSize, cdOffset, sourceLabel)
        validateChannelBounds(channel, tailBytes, localEocdOffset, cdOffset, cdSize, fileSize, eocdOffset, sourceLabel)
        val scan = scanCentralDirectory(channel, cdOffset, cdSize, totalEntries, allowDuplicateDirectories, sourceLabel)
        return ValidatedHeaderInfo(scan, fileSize)
    }

    private fun readValidatedManifestIfPresent(
        channel: FileChannel,
        scan: ZipHygieneScanner.CentralDirectoryScan,
        maxEntryBytes: Long,
        maxTotalUncompressedBytes: Long,
        sourceLabel: String,
    ): ByteArray? {
        val manifestEntry = scan.entries.firstOrNull { it.name == "META-INF/MANIFEST.MF" } ?: return null
        val metadataLimit = LoggingConfigAnalyzer.MAX_CONFIG_BYTES.toLong()
        when {
            manifestEntry.uncompressedSize > maxTotalUncompressedBytes ->
                ZipHygieneScanner.failBudget(
                    "Aggregate uncompressed ZIP size exceeds limit ($maxTotalUncompressedBytes bytes) at 'META-INF/MANIFEST.MF' in $sourceLabel",
                )
            manifestEntry.uncompressedSize > maxEntryBytes ->
                ZipHygieneScanner.failBudget("ZIP entry 'META-INF/MANIFEST.MF' exceeds max uncompressed size in $sourceLabel")
            manifestEntry.uncompressedSize > metadataLimit ->
                ZipHygieneScanner.failBudget(
                    "META-INF/MANIFEST.MF exceeds metadata limit ($metadataLimit bytes) in $sourceLabel",
                    isMetadataLimit = true,
                )
        }
        val cap = minOf(maxEntryBytes, maxTotalUncompressedBytes, metadataLimit)
        val verified = verifyLocalHeaderAndDescriptor(channel, manifestEntry, scan.cdOffset, cap, sourceLabel)
        return readSliceIntoArray(channel, verified.slice, sourceLabel)
    }

    private fun computeChannelSha256(
        channel: FileChannel,
        expectedSize: Long,
        sourceLabel: String,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val bytes = ByteArray(STREAM_BUFFER_BYTES)
        val buf = ByteBuffer.wrap(bytes)
        var pos = 0L
        while (true) {
            buf.clear()
            val read = channel.read(buf, pos)
            if (read < 0) break
            if (read > 0) {
                digest.update(bytes, 0, read)
                pos += read
            }
        }
        if (pos != expectedSize || channel.size() != expectedSize) {
            ZipHygieneScanner.failIntegrity("Archive size changed while hashing $sourceLabel (expected $expectedSize, read $pos)")
        }
        return Sha256.encodeHex(digest.digest())
    }

    private fun validateBudgets(
        maxArchiveBytes: Long,
        maxTotalUncompressedBytes: Long,
        sourceLabel: String,
    ) {
        if (maxArchiveBytes < 0L) {
            ZipHygieneScanner.failBudget("Invalid negative maxArchiveBytes ($maxArchiveBytes) for $sourceLabel")
        }
        if (maxTotalUncompressedBytes < 0L) {
            ZipHygieneScanner.failBudget("Invalid negative maxTotalUncompressedBytes ($maxTotalUncompressedBytes) for $sourceLabel")
        }
    }

    private fun validateChannelBounds(
        channel: FileChannel,
        tailBytes: ByteArray,
        localEocdOffset: Int,
        cdOffset: Long,
        cdSize: Long,
        fileSize: Long,
        eocdOffset: Long,
        sourceLabel: String,
    ) {
        if (cdOffset < 0L || cdSize < 0L || cdOffset + cdSize > fileSize) {
            ZipHygieneScanner.failIntegrity("ZIP Central Directory extends out of archive bounds in $sourceLabel")
        }
        if (cdOffset + cdSize != eocdOffset) {
            ZipHygieneScanner.failIntegrity(
                "Gap or overlap between ZIP Central Directory and EOCD in $sourceLabel: " +
                    "CD ends at ${cdOffset + cdSize}, EOCD starts at $eocdOffset",
            )
        }
        if (eocdOffset >= ZipHygieneScanner.ZIP64_LOCATOR_SIZE) {
            val locSig =
                if (localEocdOffset >= ZipHygieneScanner.ZIP64_LOCATOR_SIZE) {
                    ByteBuffer
                        .wrap(tailBytes)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .getInt(localEocdOffset - ZipHygieneScanner.ZIP64_LOCATOR_SIZE)
                } else {
                    val locBytes = readFullyAt(channel, eocdOffset - ZipHygieneScanner.ZIP64_LOCATOR_SIZE, Int.SIZE_BYTES, sourceLabel)
                    ByteBuffer.wrap(locBytes).order(ByteOrder.LITTLE_ENDIAN).getInt(0)
                }
            if (locSig == ZipHygieneScanner.ZIP64_LOCSIG) {
                ZipHygieneScanner.failIntegrity("Unsupported ZIP64 End of Central Directory locator in $sourceLabel")
            }
        }
        if (cdSize > Int.MAX_VALUE.toLong()) {
            ZipHygieneScanner.failBudget("ZIP Central Directory size exceeds supported limit in $sourceLabel")
        }
    }

    private fun scanCentralDirectory(
        channel: FileChannel,
        cdOffset: Long,
        cdSize: Long,
        totalEntries: Int,
        allowDuplicateDirectories: Boolean,
        sourceLabel: String,
    ): ZipHygieneScanner.CentralDirectoryScan {
        val cdBytes = readFullyAt(channel, cdOffset, cdSize.toInt(), sourceLabel)
        val cdBuf = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN)
        val names = ArrayList<String>(totalEntries)
        val entries = ArrayList<ZipHygieneScanner.CentralDirectoryEntry>(totalEntries)
        val seen = HashSet<String>(totalEntries)
        val seenFiles = HashSet<String>(totalEntries)
        val seenDirs = HashSet<String>()
        var cursor = 0L
        var hasSignature = false
        for (index in 0 until totalEntries) {
            val (entry, nextCursor) =
                readNextCdEntry(channel, cdBytes, cdBuf, cursor, cdOffset, cdBytes.size.toLong(), index, sourceLabel, seen, allowDuplicateDirectories)
            ZipHygieneScanner.validateNoFileDirCollision(entry.name, seenFiles, seenDirs, sourceLabel)
            names.add(entry.name)
            entries.add(entry)
            if (ZipHygieneScanner.isSignatureEntry(entry.name)) hasSignature = true
            cursor = nextCursor
        }
        if (cursor != cdBytes.size.toLong()) {
            ZipHygieneScanner.failIntegrity(
                "ZIP Central Directory size mismatch in $sourceLabel: consumed $cursor bytes, expected $cdSize",
            )
        }
        return ZipHygieneScanner.CentralDirectoryScan(names, hasSignature, entries, cdOffset)
    }

    private fun readNextCdEntry(
        channel: FileChannel,
        cdBytes: ByteArray,
        cdBuf: ByteBuffer,
        cursor: Long,
        cdOffset: Long,
        cdLength: Long,
        index: Int,
        sourceLabel: String,
        seen: MutableSet<String>,
        allowDuplicateDirectories: Boolean,
    ): Pair<ZipHygieneScanner.CentralDirectoryEntry, Long> {
        if (cursor + ZipHygieneScanner.CD_FIXED_HEADER_BYTES > cdLength || cdBuf.getInt(cursor.toInt()) != ZipHygieneScanner.CD_FILE_HEADER_SIG) {
            ZipHygieneScanner.failIntegrity("Corrupt ZIP Central Directory header at entry #$index in $sourceLabel")
        }
        val base = cursor.toInt()
        val flags = cdBuf.getShort(base + ZipHygieneScanner.CD_OFFSET_FLAGS).toInt() and ZipHygieneScanner.UINT16_MASK
        val method = cdBuf.getShort(base + ZipHygieneScanner.CD_OFFSET_METHOD).toInt() and ZipHygieneScanner.UINT16_MASK
        val crc32 = cdBuf.getInt(base + ZipHygieneScanner.CD_OFFSET_CRC32).toLong() and ZipHygieneScanner.UINT32_MASK
        val compressedSize = cdBuf.getInt(base + ZipHygieneScanner.CD_OFFSET_COMPRESSED_SIZE).toLong() and ZipHygieneScanner.UINT32_MASK
        val uncompressedSize = cdBuf.getInt(base + ZipHygieneScanner.CD_OFFSET_UNCOMPRESSED_SIZE).toLong() and ZipHygieneScanner.UINT32_MASK
        val nameLen = cdBuf.getShort(base + ZipHygieneScanner.CD_OFFSET_NAME_LEN).toInt() and ZipHygieneScanner.UINT16_MASK
        val extraLen = cdBuf.getShort(base + ZipHygieneScanner.CD_OFFSET_EXTRA_LEN).toInt() and ZipHygieneScanner.UINT16_MASK
        val commentLen = cdBuf.getShort(base + ZipHygieneScanner.CD_OFFSET_COMMENT_LEN).toInt() and ZipHygieneScanner.UINT16_MASK
        val externalAttr = cdBuf.getInt(base + ZipHygieneScanner.CD_OFFSET_EXTERNAL_ATTR)
        val localHeaderOffset = cdBuf.getInt(base + ZipHygieneScanner.CD_OFFSET_LOCAL_HEADER).toLong() and ZipHygieneScanner.UINT32_MASK
        val nameStart = cursor + ZipHygieneScanner.CD_FIXED_HEADER_BYTES
        val extraStart = nameStart + nameLen
        val nextCursor = extraStart + extraLen + commentLen
        if (nextCursor > cdLength) {
            ZipHygieneScanner.failIntegrity("Truncated ZIP Central Directory entry #$index in $sourceLabel")
        }
        ZipEntryExtractor.validateExtraField(cdBuf, extraStart.toInt(), extraLen, sourceLabel)
        val name = ZipHygieneScanner.decodeEntryName(cdBytes, nameStart.toInt(), nameLen, flags, index, sourceLabel)
        ZipHygieneScanner.validateCdEntryPolicy(name, flags, method, compressedSize, uncompressedSize, externalAttr, localHeaderOffset, index, sourceLabel)
        ZipHygieneScanner.validateEntryName(name, seen, allowDuplicateDirectories)
        verifyLocalHeaderName(channel, cdBytes, localHeaderOffset, nameStart.toInt(), nameLen, cdOffset, index, sourceLabel)
        val entry =
            ZipHygieneScanner.CentralDirectoryEntry(name, flags, method, crc32, compressedSize, uncompressedSize, localHeaderOffset, nameLen)
        return entry to nextCursor
    }

    private fun verifyLocalHeaderName(
        channel: FileChannel,
        cdBytes: ByteArray,
        localOffset: Long,
        cdNameStart: Int,
        cdNameLen: Int,
        cdOffset: Long,
        index: Int,
        sourceLabel: String,
    ) {
        if (localOffset < 0L || localOffset + ZipEntryExtractor.LFH_FIXED_HEADER_BYTES > cdOffset) {
            ZipHygieneScanner.failIntegrity("ZIP local file header out of bounds at entry #$index in $sourceLabel")
        }
        val lfhBytes = readFullyAt(channel, localOffset, ZipEntryExtractor.LFH_FIXED_HEADER_BYTES, sourceLabel)
        val lfhBuf = ByteBuffer.wrap(lfhBytes).order(ByteOrder.LITTLE_ENDIAN)
        if (lfhBuf.getInt(0) != ZipEntryExtractor.LFH_SIG) {
            ZipHygieneScanner.failIntegrity("Invalid ZIP local file header signature at entry #$index in $sourceLabel")
        }
        val lfhNameLen = lfhBuf.getShort(ZipEntryExtractor.LFH_OFFSET_NAME_LEN).toInt() and ZipHygieneScanner.UINT16_MASK
        val lfhNameStart = localOffset + ZipEntryExtractor.LFH_FIXED_HEADER_BYTES
        if (lfhNameLen != cdNameLen || lfhNameStart + lfhNameLen > cdOffset) {
            ZipHygieneScanner.failIntegrity("ZIP local/central filename length mismatch at entry #$index in $sourceLabel")
        }
        val lfhNameBytes = readFullyAt(channel, lfhNameStart, cdNameLen, sourceLabel)
        for (i in 0 until cdNameLen) {
            if (lfhNameBytes[i] != cdBytes[cdNameStart + i]) {
                ZipHygieneScanner.failIntegrity("ZIP local/central filename mismatch at entry #$index in $sourceLabel")
            }
        }
    }

    private fun streamSortedEntries(
        channel: FileChannel,
        scan: ZipHygieneScanner.CentralDirectoryScan,
        maxEntryBytes: Long,
        maxTotalUncompressedBytes: Long,
        sourceLabel: String,
        onEntry: (VerifiedZipEntry) -> Unit,
    ) {
        val sortedByOffset = scan.entries.sortedBy { it.localHeaderOffset }
        val effectiveEntryCap = minOf(maxEntryBytes, ZipEntryExtractor.MAX_UNCOMPRESSED_ENTRY_BYTES)
        var expectedOffset = 0L
        var totalUncompressed = 0L
        for (entry in sortedByOffset) {
            if (entry.localHeaderOffset != expectedOffset) {
                ZipHygieneScanner.failIntegrity(
                    "Non-contiguous ZIP layout in $sourceLabel at '${entry.name}': " +
                        "expected offset $expectedOffset, found ${entry.localHeaderOffset}",
                )
            }
            val remainingBudget = maxTotalUncompressedBytes - totalUncompressed
            if (entry.uncompressedSize > remainingBudget) {
                ZipHygieneScanner.failBudget(
                    "Aggregate uncompressed ZIP size exceeds limit ($maxTotalUncompressedBytes bytes) " +
                        "at '${entry.name}' in $sourceLabel",
                )
            }
            val verified = verifyLocalHeaderAndDescriptor(channel, entry, scan.cdOffset, effectiveEntryCap, sourceLabel)
            onEntry(verified)
            if (!verified.isVerified) {
                verified.drainAndVerify { _, _ -> }
            }
            totalUncompressed += entry.uncompressedSize
            expectedOffset = verified.nextOffset
        }
        if (expectedOffset != scan.cdOffset) {
            ZipHygieneScanner.failIntegrity(
                "Unreferenced trailing bytes before ZIP Central Directory in $sourceLabel: " +
                    "entries ended at $expectedOffset, CD starts at ${scan.cdOffset}",
            )
        }
    }

    private fun verifyLocalHeaderAndDescriptor(
        channel: FileChannel,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        cdOffset: Long,
        maxEntryBytes: Long,
        sourceLabel: String,
    ): VerifiedZipEntry {
        if (entry.uncompressedSize > maxEntryBytes) {
            ZipHygieneScanner.failBudget("ZIP entry '${entry.name}' exceeds max uncompressed size in $sourceLabel")
        }
        val lfhBytes = readFullyAt(channel, entry.localHeaderOffset, ZipEntryExtractor.LFH_FIXED_HEADER_BYTES, sourceLabel)
        val lfhBuf = ByteBuffer.wrap(lfhBytes).order(ByteOrder.LITTLE_ENDIAN)
        val lfhFlags = lfhBuf.getShort(ZipEntryExtractor.LFH_OFFSET_FLAGS).toInt() and ZipHygieneScanner.UINT16_MASK
        val lfhMethod = lfhBuf.getShort(ZipEntryExtractor.LFH_OFFSET_METHOD).toInt() and ZipHygieneScanner.UINT16_MASK
        val lfhExtraLen = lfhBuf.getShort(ZipEntryExtractor.LFH_OFFSET_EXTRA_LEN).toInt() and ZipHygieneScanner.UINT16_MASK
        if (lfhFlags != entry.flags || lfhMethod != entry.compressionMethod) {
            ZipHygieneScanner.failIntegrity("ZIP local/central header flags or method mismatch for '${entry.name}' in $sourceLabel")
        }
        val extraStart = entry.localHeaderOffset + ZipEntryExtractor.LFH_FIXED_HEADER_BYTES + entry.nameLenBytes
        val dataStart = extraStart + lfhExtraLen
        val dataEnd = dataStart + entry.compressedSize
        if (dataStart > cdOffset || dataEnd > cdOffset) {
            ZipHygieneScanner.failIntegrity("ZIP entry payload out of bounds for '${entry.name}' in $sourceLabel")
        }
        if (lfhExtraLen > 0) {
            val extraBytes = readFullyAt(channel, extraStart, lfhExtraLen, sourceLabel)
            ZipEntryExtractor.validateLocalExtraField(
                ByteBuffer.wrap(extraBytes).order(ByteOrder.LITTLE_ENDIAN),
                0,
                lfhExtraLen,
                entry,
                sourceLabel,
            )
        }
        val nextOffset = verifyDescriptorOrMetadata(channel, lfhBuf, entry, dataEnd, cdOffset, sourceLabel)
        val slice = VerifiedZipSlice(dataStart, entry.compressedSize, entry.uncompressedSize, entry.compressionMethod, entry.crc32, entry.name)
        return VerifiedZipEntry(entry, slice, nextOffset, channel, sourceLabel)
    }

    private fun verifyDescriptorOrMetadata(
        channel: FileChannel,
        lfhBuf: ByteBuffer,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        dataEnd: Long,
        cdOffset: Long,
        sourceLabel: String,
    ): Long {
        if ((entry.flags and ZipHygieneScanner.FLAG_DATA_DESCRIPTOR) == 0) {
            ZipEntryExtractor.verifyLocalHeaderMetadata(lfhBuf, 0, entry, sourceLabel)
            return dataEnd
        }
        val avail = minOf(ZipEntryExtractor.DATA_DESCRIPTOR_SIG_BYTES, cdOffset - dataEnd).toInt()
        if (avail < ZipEntryExtractor.DATA_DESCRIPTOR_RAW_BYTES.toInt()) {
            ZipHygieneScanner.failIntegrity("Missing or mismatched ZIP data descriptor for '${entry.name}' in $sourceLabel")
        }
        val descBytes = readFullyAt(channel, dataEnd, avail, sourceLabel)
        val descBuf = ByteBuffer.wrap(descBytes).order(ByteOrder.LITTLE_ENDIAN)
        if (avail >= ZipEntryExtractor.DATA_DESCRIPTOR_SIG_BYTES.toInt() &&
            descBuf.getInt(0) == ZipEntryExtractor.DATA_DESCRIPTOR_SIG &&
            ZipEntryExtractor.dataDescriptorMatches(descBuf, ZipEntryExtractor.DATA_DESC_OFFSET_CRC, entry)
        ) {
            return dataEnd + ZipEntryExtractor.DATA_DESCRIPTOR_SIG_BYTES
        }
        if (ZipEntryExtractor.dataDescriptorMatches(descBuf, 0, entry)) {
            return dataEnd + ZipEntryExtractor.DATA_DESCRIPTOR_RAW_BYTES
        }
        ZipHygieneScanner.failIntegrity("Missing or mismatched ZIP data descriptor for '${entry.name}' in $sourceLabel")
    }

    private fun readSliceIntoArray(
        channel: FileChannel,
        slice: VerifiedZipSlice,
        sourceLabel: String,
        chunkSize: Int = DEFAULT_STREAM_CHUNK_BYTES,
    ): ByteArray {
        val out = ByteArray(slice.uncompressedSize.toInt())
        openVerifiedSliceStream(channel, slice, sourceLabel, chunkSize) {}.use { stream ->
            var offset = 0
            while (offset < out.size) {
                val read = stream.read(out, offset, out.size - offset)
                if (read < 0) break
                offset += read
            }
            if (offset != out.size || stream.read() != -1) {
                ZipHygieneScanner.failIntegrity("ZIP entry '${slice.entryName}' size mismatch in $sourceLabel")
            }
        }
        return out
    }

    private fun openVerifiedSliceStream(
        channel: FileChannel,
        slice: VerifiedZipSlice,
        sourceLabel: String,
        chunkSize: Int = DEFAULT_STREAM_CHUNK_BYTES,
        onVerified: () -> Unit,
    ): InputStream =
        when (slice.compressionMethod) {
            ZipHygieneScanner.METHOD_STORED -> StoredVerifiedInputStream(channel, slice, sourceLabel, onVerified)
            ZipHygieneScanner.METHOD_DEFLATED -> DeflatedVerifiedInputStream(channel, slice, sourceLabel, onVerified, chunkSize)
            else ->
                ZipHygieneScanner.failIntegrity(
                    "Unsupported ZIP compression method ${slice.compressionMethod} for '${slice.entryName}' in $sourceLabel",
                )
        }

    internal fun readFullyAt(
        channel: FileChannel,
        position: Long,
        length: Int,
        sourceLabel: String,
    ): ByteArray {
        val out = ByteArray(length)
        val buf = ByteBuffer.wrap(out)
        var offset = 0L
        while (buf.hasRemaining()) {
            val read = channel.read(buf, position + offset)
            if (read < 0) {
                ZipHygieneScanner.failIntegrity("Unexpected EOF reading $length bytes at offset $position in $sourceLabel")
            }
            offset += read
        }
        return out
    }
}

private class StoredVerifiedInputStream(
    private val channel: FileChannel,
    private val slice: DiskZipHygieneStreamer.VerifiedZipSlice,
    private val sourceLabel: String,
    private val onVerified: () -> Unit,
) : InputStream() {
    private val crc = CRC32()
    private var position = slice.dataStart
    private var remaining = slice.uncompressedSize
    private var verified = false
    private val singleByte = ByteArray(1)

    init {
        if (slice.compressedSize != slice.uncompressedSize) {
            ZipHygieneScanner.failIntegrity("STORED ZIP entry size mismatch for '${slice.entryName}' in $sourceLabel")
        }
    }

    override fun read(): Int {
        val n = read(singleByte, 0, 1)
        return if (n < 0) -1 else singleByte[0].toInt() and BYTE_MASK
    }

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        if (len == 0) return 0
        if (remaining == 0L) {
            finishIfNeeded()
            return -1
        }
        val toRead = minOf(len.toLong(), remaining).toInt()
        val buf = ByteBuffer.wrap(b, off, toRead)
        val read = channel.read(buf, position)
        if (read < 0) {
            ZipHygieneScanner.failIntegrity("Truncated STORED ZIP entry '${slice.entryName}' in $sourceLabel")
        }
        crc.update(b, off, read)
        position += read
        remaining -= read
        return read
    }

    private fun finishIfNeeded() {
        if (verified) return
        if (crc.value != slice.expectedCrc32) {
            ZipHygieneScanner.failIntegrity("ZIP CRC-32 mismatch for '${slice.entryName}' in $sourceLabel")
        }
        verified = true
        onVerified()
    }

    private companion object {
        const val BYTE_MASK = 0xFF
    }
}

private class DeflatedVerifiedInputStream(
    private val channel: FileChannel,
    private val slice: DiskZipHygieneStreamer.VerifiedZipSlice,
    private val sourceLabel: String,
    private val onVerified: () -> Unit,
    chunkSize: Int = DiskZipHygieneStreamer.DEFAULT_STREAM_CHUNK_BYTES,
) : InputStream() {
    private val inflater = Inflater(true)
    private val crc = CRC32()
    private val compressedBuf = ByteArray(chunkSize)
    private val singleByte = ByteArray(1)
    private val overflowScratch = ByteArray(OVERFLOW_SCRATCH_BYTES)
    private var position = slice.dataStart
    private var remainingCompressed = slice.compressedSize
    private var totalUncompressed = 0L
    private var verified = false
    private var closed = false

    override fun read(): Int {
        val n = read(singleByte, 0, 1)
        return if (n < 0) -1 else singleByte[0].toInt() and BYTE_MASK
    }

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        if (len == 0) return 0
        if (verified) return -1
        return try {
            readNextInflated(b, off, len)
        } catch (ex: DataFormatException) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Corrupt DEFLATE stream for '${slice.entryName}' in $sourceLabel: ${ex.message.orEmpty()}",
                cause = ex,
            )
        }
    }

    private fun readNextInflated(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        while (true) {
            val produced = inflater.inflate(b, off, len)
            if (produced > 0) {
                totalUncompressed += produced
                if (totalUncompressed > slice.uncompressedSize) {
                    ZipHygieneScanner.failIntegrity("DEFLATED ZIP entry '${slice.entryName}' exceeded declared uncompressed size in $sourceLabel")
                }
                crc.update(b, off, produced)
                return produced
            }
            if (inflater.finished()) {
                checkTrailerAndFinalize()
                return -1
            }
            if (inflater.needsDictionary() || !feedMoreCompressed()) {
                ZipHygieneScanner.failIntegrity("DEFLATED ZIP entry '${slice.entryName}' size/stream mismatch in $sourceLabel")
            }
        }
    }

    private fun feedMoreCompressed(): Boolean {
        if (!inflater.needsInput() || remainingCompressed == 0L) return false
        val toRead = minOf(compressedBuf.size.toLong(), remainingCompressed).toInt()
        val buf = ByteBuffer.wrap(compressedBuf, 0, toRead)
        val read = channel.read(buf, position)
        if (read <= 0) {
            ZipHygieneScanner.failIntegrity("Truncated DEFLATED ZIP entry '${slice.entryName}' in $sourceLabel")
        }
        position += read
        remainingCompressed -= read
        inflater.setInput(compressedBuf, 0, read)
        return true
    }

    private fun checkTrailerAndFinalize() {
        val extra = inflater.inflate(overflowScratch)
        if (extra > 0 || totalUncompressed != slice.uncompressedSize || inflater.remaining != 0 || remainingCompressed != 0L) {
            ZipHygieneScanner.failIntegrity("DEFLATED ZIP entry '${slice.entryName}' size/stream mismatch in $sourceLabel")
        }
        if (crc.value != slice.expectedCrc32) {
            ZipHygieneScanner.failIntegrity("ZIP CRC-32 mismatch for '${slice.entryName}' in $sourceLabel")
        }
        verified = true
        onVerified()
    }

    override fun close() {
        if (!closed) {
            closed = true
            inflater.end()
        }
    }

    private companion object {
        const val BYTE_MASK = 0xFF
        const val OVERFLOW_SCRATCH_BYTES = 16
    }
}
