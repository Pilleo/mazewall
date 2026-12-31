package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.ByteBuffer
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object ZipEntryExtractor {
    internal const val LFH_SIG = 0x04034b50
    internal const val DATA_DESCRIPTOR_SIG = 0x08074b50
    internal const val DATA_DESCRIPTOR_SIG_BYTES = 16L
    internal const val DATA_DESCRIPTOR_RAW_BYTES = 12L
    internal const val DATA_DESC_OFFSET_CRC = 4
    private const val DATA_DESC_OFFSET_CSIZE = 8
    private const val DATA_DESC_OFFSET_USIZE = 12
    internal const val LFH_FIXED_HEADER_BYTES = 30
    internal const val LFH_OFFSET_FLAGS = 6
    internal const val LFH_OFFSET_METHOD = 8
    internal const val LFH_OFFSET_CRC32 = 14
    internal const val LFH_OFFSET_COMPRESSED_SIZE = 18
    internal const val LFH_OFFSET_UNCOMPRESSED_SIZE = 22
    internal const val LFH_OFFSET_NAME_LEN = 26
    internal const val LFH_OFFSET_EXTRA_LEN = 28
    private const val INFLATE_CHUNK_BYTES = 8192
    internal const val MAX_UNCOMPRESSED_ENTRY_BYTES: Long = 512L * 1024L * 1024L
    private const val EXTRA_HEADER_BYTES = 4
    private const val EXTRA_LENGTH_OFFSET = 2
    private const val ZIP64_EXTRA_TAG = 0x0001
    private const val ZIP64_LFH_SIZES_BYTES = 16
    private const val ZIP64_LFH_CSIZE_OFFSET = 8
    private const val UNICODE_PATH_EXTRA_TAG = 0x7075
    private const val HEX_RADIX = 16

    fun extractAndVerifyEntry(
        bytes: ByteArray,
        buf: ByteBuffer,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        cdOffset: Long,
        remainingBudget: Long,
        sourceLabel: String,
    ): Pair<ByteArray, Long> {
        val lfh = entry.localHeaderOffset.toInt()
        val lfhFlags = buf.getShort(lfh + LFH_OFFSET_FLAGS).toInt() and ZipHygieneScanner.UINT16_MASK
        val lfhMethod = buf.getShort(lfh + LFH_OFFSET_METHOD).toInt() and ZipHygieneScanner.UINT16_MASK
        val lfhExtraLen = buf.getShort(lfh + LFH_OFFSET_EXTRA_LEN).toInt() and ZipHygieneScanner.UINT16_MASK
        if (lfhFlags != entry.flags || lfhMethod != entry.compressionMethod) {
            ZipHygieneScanner.failIntegrity("ZIP local/central header flags or method mismatch for '${entry.name}' in $sourceLabel")
        }
        val extraStart = lfh.toLong() + LFH_FIXED_HEADER_BYTES + entry.nameLenBytes
        val dataStart = extraStart + lfhExtraLen
        val dataEnd = dataStart + entry.compressedSize
        if (dataStart > cdOffset || dataEnd > cdOffset) {
            ZipHygieneScanner.failIntegrity("ZIP entry payload out of bounds for '${entry.name}' in $sourceLabel")
        }
        validateLocalExtraField(buf, extraStart.toInt(), lfhExtraLen, entry, sourceLabel)
        val nextOffset = verifySizesAndDataDescriptor(buf, entry, lfh, dataEnd, cdOffset, sourceLabel)
        val content = decompressEntry(bytes, dataStart.toInt(), entry, remainingBudget, sourceLabel)
        verifyCrc32(content, entry, sourceLabel)
        return content to nextOffset
    }

    internal fun verifyLocalHeaderMetadata(
        buf: ByteBuffer,
        lfh: Int,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        sourceLabel: String,
    ) {
        val lfhCrc = buf.getInt(lfh + LFH_OFFSET_CRC32).toLong() and ZipHygieneScanner.UINT32_MASK
        val lfhCsize = buf.getInt(lfh + LFH_OFFSET_COMPRESSED_SIZE).toLong() and ZipHygieneScanner.UINT32_MASK
        val lfhUsize = buf.getInt(lfh + LFH_OFFSET_UNCOMPRESSED_SIZE).toLong() and ZipHygieneScanner.UINT32_MASK
        if (lfhCrc != entry.crc32 || lfhCsize != entry.compressedSize || lfhUsize != entry.uncompressedSize) {
            ZipHygieneScanner.failIntegrity("ZIP local/central header metadata mismatch for '${entry.name}' in $sourceLabel")
        }
    }

    private fun verifySizesAndDataDescriptor(
        buf: ByteBuffer,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        lfh: Int,
        dataEnd: Long,
        cdOffset: Long,
        sourceLabel: String,
    ): Long {
        if ((entry.flags and ZipHygieneScanner.FLAG_DATA_DESCRIPTOR) == 0) {
            verifyLocalHeaderMetadata(buf, lfh, entry, sourceLabel)
            return dataEnd
        }
        val descStart = dataEnd.toInt()
        if (dataEnd + DATA_DESCRIPTOR_SIG_BYTES <= cdOffset &&
            buf.getInt(descStart) == DATA_DESCRIPTOR_SIG &&
            dataDescriptorMatches(buf, descStart + DATA_DESC_OFFSET_CRC, entry)
        ) {
            return dataEnd + DATA_DESCRIPTOR_SIG_BYTES
        }
        if (dataEnd + DATA_DESCRIPTOR_RAW_BYTES <= cdOffset && dataDescriptorMatches(buf, descStart, entry)) {
            return dataEnd + DATA_DESCRIPTOR_RAW_BYTES
        }
        ZipHygieneScanner.failIntegrity("Missing or mismatched ZIP data descriptor for '${entry.name}' in $sourceLabel")
    }

    internal fun dataDescriptorMatches(
        buf: ByteBuffer,
        base: Int,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
    ): Boolean {
        val descCrc = buf.getInt(base).toLong() and ZipHygieneScanner.UINT32_MASK
        val descCsize = buf.getInt(base + DATA_DESC_OFFSET_CSIZE - DATA_DESC_OFFSET_CRC).toLong() and ZipHygieneScanner.UINT32_MASK
        val descUsize = buf.getInt(base + DATA_DESC_OFFSET_USIZE - DATA_DESC_OFFSET_CRC).toLong() and ZipHygieneScanner.UINT32_MASK
        return descCrc == entry.crc32 && descCsize == entry.compressedSize && descUsize == entry.uncompressedSize
    }

    private fun decompressEntry(
        bytes: ByteArray,
        dataStart: Int,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        remainingBudget: Long,
        sourceLabel: String,
    ): ByteArray {
        if (entry.uncompressedSize > MAX_UNCOMPRESSED_ENTRY_BYTES || entry.uncompressedSize > remainingBudget) {
            ZipHygieneScanner.failBudget("ZIP entry '${entry.name}' exceeds max uncompressed size in $sourceLabel")
        }
        val expectedSize = entry.uncompressedSize.toInt()
        return when (entry.compressionMethod) {
            ZipHygieneScanner.METHOD_STORED -> {
                if (entry.compressedSize != entry.uncompressedSize) {
                    ZipHygieneScanner.failIntegrity("STORED ZIP entry size mismatch for '${entry.name}' in $sourceLabel")
                }
                bytes.copyOfRange(dataStart, dataStart + expectedSize)
            }
            ZipHygieneScanner.METHOD_DEFLATED -> inflateBounded(bytes, dataStart, entry.compressedSize.toInt(), expectedSize, entry.name, sourceLabel)
            else -> ZipHygieneScanner.failIntegrity("Unsupported ZIP compression method ${entry.compressionMethod} for '${entry.name}' in $sourceLabel")
        }
    }

    private fun inflateBounded(
        bytes: ByteArray,
        dataStart: Int,
        compressedSize: Int,
        expectedSize: Int,
        entryName: String,
        sourceLabel: String,
    ): ByteArray =
        Inflater(true).use { inflater ->
            try {
                inflater.setInput(bytes, dataStart, compressedSize)
                val out = ByteArray(expectedSize)
                val total = drainInflater(inflater, out, expectedSize, entryName, sourceLabel)
                if (!inflater.finished() || inflater.remaining != 0 || total != expectedSize) {
                    ZipHygieneScanner.failIntegrity("DEFLATED ZIP entry '$entryName' size/stream mismatch in $sourceLabel")
                }
                out
            } catch (ex: DataFormatException) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Corrupt DEFLATE stream for '$entryName' in $sourceLabel: ${ex.message.orEmpty()}",
                    cause = ex,
                )
            }
        }

    private fun drainInflater(
        inflater: Inflater,
        out: ByteArray,
        expectedSize: Int,
        entryName: String,
        sourceLabel: String,
    ): Int {
        var total = 0
        val scratch = ByteArray(INFLATE_CHUNK_BYTES)
        while (!inflater.finished()) {
            val count =
                if (total < expectedSize) {
                    inflater.inflate(out, total, expectedSize - total)
                } else {
                    inflater.inflate(scratch)
                }
            if (count > 0 && total >= expectedSize) {
                ZipHygieneScanner.failIntegrity("DEFLATED ZIP entry '$entryName' exceeded declared uncompressed size in $sourceLabel")
            }
            total += count
            if (count == 0 && (inflater.needsInput() || inflater.needsDictionary())) {
                break
            }
        }
        return total
    }

    private fun verifyCrc32(
        content: ByteArray,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        sourceLabel: String,
    ) {
        val crc = CRC32()
        crc.update(content)
        if (crc.value != entry.crc32) {
            ZipHygieneScanner.failIntegrity("ZIP CRC-32 mismatch for '${entry.name}' in $sourceLabel")
        }
    }

    fun validateExtraField(
        buf: ByteBuffer,
        start: Int,
        length: Int,
        sourceLabel: String,
    ) {
        val end = start + length
        var pos = start
        while (pos < end) {
            if (pos + EXTRA_HEADER_BYTES > end) {
                ZipHygieneScanner.failIntegrity("Truncated ZIP extra field header in $sourceLabel")
            }
            val id = buf.getShort(pos).toInt() and ZipHygieneScanner.UINT16_MASK
            val dataLen = buf.getShort(pos + EXTRA_LENGTH_OFFSET).toInt() and ZipHygieneScanner.UINT16_MASK
            if (id == ZIP64_EXTRA_TAG || id == UNICODE_PATH_EXTRA_TAG) {
                ZipHygieneScanner.failIntegrity("Unsupported ZIP64 or Info-ZIP Unicode Path extra field (0x${id.toString(HEX_RADIX)}) in $sourceLabel")
            }
            val next = pos.toLong() + EXTRA_HEADER_BYTES + dataLen
            if (next > end.toLong()) {
                ZipHygieneScanner.failIntegrity("Truncated ZIP extra field payload in $sourceLabel")
            }
            pos = next.toInt()
        }
    }

    /**
     * Validates a Local File Header extra field. Apache Ant/Tomcat streaming JARs emit a 16-byte
     * `0x0001` ZIP64 block in the LFH containing `(uncompressedSize, compressedSize)` even when
     * both values fit in 32 bits; allow it strictly when its 64-bit values match the verified CD entry.
     */
    internal fun validateLocalExtraField(
        buf: ByteBuffer,
        start: Int,
        length: Int,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        sourceLabel: String,
    ) {
        val end = start + length
        var pos = start
        while (pos < end) {
            if (pos + EXTRA_HEADER_BYTES > end) {
                ZipHygieneScanner.failIntegrity("Truncated ZIP LFH extra field header in $sourceLabel")
            }
            val id = buf.getShort(pos).toInt() and ZipHygieneScanner.UINT16_MASK
            val dataLen = buf.getShort(pos + EXTRA_LENGTH_OFFSET).toInt() and ZipHygieneScanner.UINT16_MASK
            val next = pos.toLong() + EXTRA_HEADER_BYTES + dataLen
            if (next > end.toLong()) {
                ZipHygieneScanner.failIntegrity("Truncated ZIP LFH extra field payload in $sourceLabel")
            }
            val payloadStart = pos + EXTRA_HEADER_BYTES
            when (id) {
                UNICODE_PATH_EXTRA_TAG ->
                    ZipHygieneScanner.failIntegrity("Unsupported Info-ZIP Unicode Path extra field (0x${id.toString(HEX_RADIX)}) in $sourceLabel")
                ZIP64_EXTRA_TAG ->
                    verifyMatchingZip64LfhBlock(buf, payloadStart, dataLen, entry, sourceLabel)
            }
            pos = next.toInt()
        }
    }

    private fun verifyMatchingZip64LfhBlock(
        buf: ByteBuffer,
        payloadStart: Int,
        dataLen: Int,
        entry: ZipHygieneScanner.CentralDirectoryEntry,
        sourceLabel: String,
    ) {
        if (dataLen == 0) {
            return
        }
        if (dataLen != ZIP64_LFH_SIZES_BYTES) {
            ZipHygieneScanner.failIntegrity("Unsupported ZIP64 LFH extra field length $dataLen for '${entry.name}' in $sourceLabel")
        }
        val usize64 = buf.getLong(payloadStart)
        val csize64 = buf.getLong(payloadStart + ZIP64_LFH_CSIZE_OFFSET)
        if (usize64 != entry.uncompressedSize || csize64 != entry.compressedSize) {
            ZipHygieneScanner.failIntegrity("ZIP64 LFH extra field disagrees with Central Directory for '${entry.name}' in $sourceLabel")
        }
    }

    fun validateLocalHeaderName(
        bytes: ByteArray,
        buf: ByteBuffer,
        localOffset: Long,
        cdNameStart: Int,
        cdNameLen: Int,
        cdOffset: Int,
        index: Int,
        sourceLabel: String,
    ) {
        if (localOffset < 0L || localOffset + LFH_FIXED_HEADER_BYTES > cdOffset.toLong()) {
            ZipHygieneScanner.failIntegrity("ZIP local file header out of bounds at entry #$index in $sourceLabel")
        }
        val lfh = localOffset.toInt()
        if (buf.getInt(lfh) != LFH_SIG) {
            ZipHygieneScanner.failIntegrity("Invalid ZIP local file header signature at entry #$index in $sourceLabel")
        }
        val lfhNameLen = buf.getShort(lfh + LFH_OFFSET_NAME_LEN).toInt() and ZipHygieneScanner.UINT16_MASK
        val lfhNameStart = lfh + LFH_FIXED_HEADER_BYTES
        if (lfhNameLen != cdNameLen || lfhNameStart.toLong() + lfhNameLen > cdOffset.toLong()) {
            ZipHygieneScanner.failIntegrity("ZIP local/central filename length mismatch at entry #$index in $sourceLabel")
        }
        for (i in 0 until cdNameLen) {
            if (bytes[lfhNameStart + i] != bytes[cdNameStart + i]) {
                ZipHygieneScanner.failIntegrity("ZIP local/central filename mismatch at entry #$index in $sourceLabel")
            }
        }
    }
}
