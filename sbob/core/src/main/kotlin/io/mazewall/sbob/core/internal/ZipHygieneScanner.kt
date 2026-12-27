package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.TreeMap
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Raw ZIP Central Directory validator preventing parser-differential duplicate entry attacks,
 * backslash / relative-traversal entry names, and unsupported outer JAR signatures.
 */
internal object ZipHygieneScanner {
    internal const val DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES: Long = 512L * 1024L * 1024L
    private const val END_OF_CD_SIG = 0x06054b50
    private const val ZIP64_LOCSIG = 0x07064b50
    private const val ZIP64_LOCATOR_SIZE = 20
    private const val CD_FILE_HEADER_SIG = 0x02014b50
    private const val EOCD_MIN_SIZE = 22
    private const val EOCD_OFFSET_DISK = 4
    private const val EOCD_OFFSET_CD_DISK = 6
    private const val EOCD_OFFSET_DISK_ENTRIES = 8
    private const val EOCD_OFFSET_ENTRIES = 10
    private const val EOCD_OFFSET_CD_SIZE = 12
    private const val EOCD_OFFSET_CD_OFFSET = 16
    private const val EOCD_OFFSET_COMMENT_LEN = 20
    private const val CD_FIXED_HEADER_BYTES = 46
    private const val CD_OFFSET_FLAGS = 8
    private const val CD_OFFSET_METHOD = 10
    private const val CD_OFFSET_CRC32 = 16
    private const val CD_OFFSET_COMPRESSED_SIZE = 20
    private const val CD_OFFSET_UNCOMPRESSED_SIZE = 24
    private const val CD_OFFSET_NAME_LEN = 28
    private const val CD_OFFSET_EXTRA_LEN = 30
    private const val CD_OFFSET_COMMENT_LEN = 32
    private const val CD_OFFSET_EXTERNAL_ATTR = 38
    private const val CD_OFFSET_LOCAL_HEADER = 42
    private const val UNIX_MODE_SHIFT = 16
    private const val UNIX_FILE_TYPE_MASK = 0xF000
    private const val UNIX_SYMLINK_MODE = 0xA000
    private const val EMPTY_DEFLATE_BYTES = 2L
    private const val LFH_SIG = 0x04034b50
    private const val DATA_DESCRIPTOR_SIG = 0x08074b50
    private const val DATA_DESCRIPTOR_SIG_BYTES = 16L
    private const val DATA_DESCRIPTOR_RAW_BYTES = 12L
    private const val DATA_DESC_OFFSET_CRC = 4
    private const val DATA_DESC_OFFSET_CSIZE = 8
    private const val DATA_DESC_OFFSET_USIZE = 12
    private const val MAX_ASCII_CODE_POINT = 0x7F
    private const val LFH_FIXED_HEADER_BYTES = 30
    private const val LFH_OFFSET_FLAGS = 6
    private const val LFH_OFFSET_METHOD = 8
    private const val LFH_OFFSET_CRC32 = 14
    private const val LFH_OFFSET_COMPRESSED_SIZE = 18
    private const val LFH_OFFSET_UNCOMPRESSED_SIZE = 22
    private const val LFH_OFFSET_NAME_LEN = 26
    private const val LFH_OFFSET_EXTRA_LEN = 28
    private const val METHOD_STORED = 0
    private const val METHOD_DEFLATED = 8
    private const val FLAG_ENCRYPTED = 0x0001
    private const val FLAG_DATA_DESCRIPTOR = 0x0008
    private const val INFLATE_CHUNK_BYTES = 8192
    private const val MAX_UNCOMPRESSED_ENTRY_BYTES: Long = 512L * 1024L * 1024L
    private const val EXTRA_HEADER_BYTES = 4
    private const val EXTRA_LENGTH_OFFSET = 2
    private const val ZIP64_EXTRA_TAG = 0x0001
    private const val ZIP64_LFH_SIZES_BYTES = 16
    private const val ZIP64_LFH_CSIZE_OFFSET = 8
    private const val UNICODE_PATH_EXTRA_TAG = 0x7075
    private const val UTF8_EFS_FLAG = 0x0800
    private const val UINT16_MASK = 0xFFFF
    private const val UINT32_MASK = 0xFFFFFFFFL
    private const val MAX_ZIP_COMMENT = 65_535
    private const val HEX_RADIX = 16
    private const val META_INF_PREFIX = "META-INF/"
    private const val EOCD_SIG_B0 = 0x50.toByte()
    private const val EOCD_SIG_B1 = 0x4b.toByte()
    private const val EOCD_SIG_B2 = 0x05.toByte()
    private const val EOCD_SIG_B3 = 0x06.toByte()
    private const val EOCD_SIG_OFFSET_3 = 3

    data class CentralDirectoryEntry(
        val name: String,
        val flags: Int,
        val compressionMethod: Int,
        val crc32: Long,
        val compressedSize: Long,
        val uncompressedSize: Long,
        val localHeaderOffset: Long,
        val nameLenBytes: Int,
    )

    data class CentralDirectoryScan(
        val entryNames: List<String>,
        val hasOuterSignature: Boolean,
        val entries: List<CentralDirectoryEntry> = emptyList(),
        val cdOffset: Long = 0L,
    )

    /**
     * Validates ZIP Central Directory hygiene and extracts all non-directory entries strictly
     * from their verified Central Directory offsets while enforcing contiguous `[0..cdOffset)` coverage.
     */
    fun readVerifiedEntries(
        bytes: ByteArray,
        sourceLabel: String,
        allowDuplicateDirectories: Boolean = false,
        maxTotalUncompressedBytes: Long = DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
        requireZeroComment: Boolean = false,
    ): Pair<CentralDirectoryScan, TreeMap<String, ByteArray>> {
        if (maxTotalUncompressedBytes < 0L) {
            failIntegrity("Invalid negative maxTotalUncompressedBytes ($maxTotalUncompressedBytes) for $sourceLabel")
        }
        val scan = scanBytes(bytes, sourceLabel, allowDuplicateDirectories, requireZeroComment)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val extracted = TreeMap<String, ByteArray>()
        val sortedByOffset = scan.entries.sortedBy { it.localHeaderOffset }
        var expectedOffset = 0L
        var totalUncompressed = 0L
        for (entry in sortedByOffset) {
            if (entry.localHeaderOffset != expectedOffset) {
                failIntegrity(
                    "Non-contiguous ZIP layout in $sourceLabel at '${entry.name}': " +
                        "expected offset $expectedOffset, found ${entry.localHeaderOffset}",
                )
            }
            val remainingBudget = maxTotalUncompressedBytes - totalUncompressed
            if (entry.uncompressedSize > remainingBudget) {
                failIntegrity(
                    "Aggregate uncompressed ZIP size exceeds limit ($maxTotalUncompressedBytes bytes) " +
                        "at '${entry.name}' in $sourceLabel",
                )
            }
            val (content, nextOffset) = extractAndVerifyEntry(bytes, buf, entry, scan.cdOffset, remainingBudget, sourceLabel)
            totalUncompressed += content.size.toLong()
            if (!entry.name.endsWith("/") && extracted.putIfAbsent(entry.name, content) != null) {
                failIntegrity("Duplicate ZIP entry extracted from $sourceLabel: '${entry.name}'")
            }
            expectedOffset = nextOffset
        }
        if (expectedOffset != scan.cdOffset) {
            failIntegrity(
                "Unreferenced trailing bytes before ZIP Central Directory in $sourceLabel: " +
                    "entries ended at $expectedOffset, CD starts at ${scan.cdOffset}",
            )
        }
        return scan to extracted
    }

    fun scanJar(jarPath: Path): CentralDirectoryScan {
        if (!Files.isRegularFile(jarPath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Archive is not a regular file: $jarPath")
        }
        return scanBytes(Files.readAllBytes(jarPath), jarPath.toString())
    }

    fun scanBytes(
        bytes: ByteArray,
        sourceLabel: String,
        allowDuplicateDirectories: Boolean = false,
        requireZeroComment: Boolean = false,
    ): CentralDirectoryScan {
        val eocdOffset = findEocdOffset(bytes, requireZeroComment, sourceLabel)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val diskNumber = buf.getShort(eocdOffset + EOCD_OFFSET_DISK).toInt() and UINT16_MASK
        val cdStartDisk = buf.getShort(eocdOffset + EOCD_OFFSET_CD_DISK).toInt() and UINT16_MASK
        val diskEntries = buf.getShort(eocdOffset + EOCD_OFFSET_DISK_ENTRIES).toInt() and UINT16_MASK
        val totalEntries = buf.getShort(eocdOffset + EOCD_OFFSET_ENTRIES).toInt() and UINT16_MASK
        val cdSize = buf.getInt(eocdOffset + EOCD_OFFSET_CD_SIZE).toLong() and UINT32_MASK
        val cdOffset = buf.getInt(eocdOffset + EOCD_OFFSET_CD_OFFSET).toLong() and UINT32_MASK
        validateEocdFields(diskNumber, cdStartDisk, diskEntries, totalEntries, cdSize, cdOffset, sourceLabel)
        validateBounds(cdOffset, cdSize, bytes.size, eocdOffset, buf, sourceLabel)

        val names = ArrayList<String>(totalEntries)
        val entries = ArrayList<CentralDirectoryEntry>(totalEntries)
        val seen = HashSet<String>(totalEntries)
        val seenFiles = HashSet<String>(totalEntries)
        val seenDirs = HashSet<String>()
        var cursor = cdOffset
        val cdEnd = cdOffset + cdSize
        var hasSignature = false

        for (index in 0 until totalEntries) {
            val (entry, nextCursor) =
                readNextCdEntry(bytes, buf, cursor, cdOffset, cdEnd, index, sourceLabel, seen, allowDuplicateDirectories)
            validateNoFileDirCollision(entry.name, seenFiles, seenDirs, sourceLabel)
            names.add(entry.name)
            entries.add(entry)
            if (isSignatureEntry(entry.name)) {
                hasSignature = true
            }
            cursor = nextCursor
        }
        if (cursor != cdEnd) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "ZIP Central Directory size mismatch in $sourceLabel: consumed ${cursor - cdOffset} bytes, expected $cdSize",
            )
        }
        return CentralDirectoryScan(
            entryNames = names,
            hasOuterSignature = hasSignature,
            entries = entries,
            cdOffset = cdOffset,
        )
    }

    fun isSignatureEntry(name: String): Boolean {
        val upper = name.uppercase(Locale.ROOT)
        if (!upper.startsWith(META_INF_PREFIX) || upper.indexOf('/', META_INF_PREFIX.length) >= 0) {
            return false
        }
        return upper.endsWith(".SF") ||
            upper.endsWith(".RSA") ||
            upper.endsWith(".DSA") ||
            upper.endsWith(".EC")
    }

    fun validateEntryName(
        name: String,
        seen: MutableSet<String>,
        allowDuplicateDirectories: Boolean = false,
    ) {
        if (name.isEmpty() || name.startsWith("/") || name.contains('\\') || name.contains('\u0000')) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Illegal non-normalized ZIP entry name: '$name'",
            )
        }
        requireNormalizedSegments(name)
        val counterpart = if (name.endsWith('/')) name.dropLast(1) else "$name/"
        if (counterpart in seen) {
            failIntegrity("ZIP file/directory entry collision detected for '$name'")
        }
        if (!seen.add(name) && !(allowDuplicateDirectories && name.endsWith('/'))) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Duplicate ZIP Central Directory entry detected: '$name'",
            )
        }
    }

    private fun validateNoFileDirCollision(
        name: String,
        seenFiles: MutableSet<String>,
        seenDirs: MutableSet<String>,
        sourceLabel: String,
    ) {
        val isDir = name.endsWith('/')
        val trimmed = if (isDir) name.dropLast(1) else name
        var slash = trimmed.indexOf('/')
        while (slash >= 0) {
            val ancestor = trimmed.substring(0, slash)
            if (ancestor in seenFiles) {
                failIntegrity("ZIP file/directory collision in $sourceLabel: '$ancestor' conflicts with '$name'")
            }
            seenDirs.add(ancestor)
            slash = trimmed.indexOf('/', slash + 1)
        }
        if (isDir) {
            if (trimmed in seenFiles) {
                failIntegrity("ZIP file/directory collision in $sourceLabel: '$trimmed' conflicts with '$name'")
            }
            seenDirs.add(trimmed)
        } else {
            if (trimmed in seenDirs) {
                failIntegrity("ZIP file/directory collision in $sourceLabel: '$trimmed' conflicts with directory '$trimmed/'")
            }
            seenFiles.add(trimmed)
        }
    }

    private fun requireNormalizedSegments(name: String) {
        val trimmed = if (name.endsWith('/')) name.dropLast(1) else name
        val segments = trimmed.split('/')
        if (segments.any { seg -> seg == "." || seg == ".." || seg.isEmpty() }) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Illegal relative/empty segment in ZIP entry name: '$name'",
            )
        }
    }

    private fun readNextCdEntry(
        bytes: ByteArray,
        buf: ByteBuffer,
        cursor: Long,
        cdOffset: Long,
        cdEnd: Long,
        index: Int,
        sourceLabel: String,
        seen: MutableSet<String>,
        allowDuplicateDirectories: Boolean,
    ): Pair<CentralDirectoryEntry, Long> {
        if (cursor + CD_FIXED_HEADER_BYTES > cdEnd || buf.getInt(cursor.toInt()) != CD_FILE_HEADER_SIG) {
            failIntegrity("Corrupt ZIP Central Directory header at entry #$index in $sourceLabel")
        }
        val base = cursor.toInt()
        val flags = buf.getShort(base + CD_OFFSET_FLAGS).toInt() and UINT16_MASK
        val method = buf.getShort(base + CD_OFFSET_METHOD).toInt() and UINT16_MASK
        val crc32 = buf.getInt(base + CD_OFFSET_CRC32).toLong() and UINT32_MASK
        val compressedSize = buf.getInt(base + CD_OFFSET_COMPRESSED_SIZE).toLong() and UINT32_MASK
        val uncompressedSize = buf.getInt(base + CD_OFFSET_UNCOMPRESSED_SIZE).toLong() and UINT32_MASK
        val nameLen = buf.getShort(base + CD_OFFSET_NAME_LEN).toInt() and UINT16_MASK
        val extraLen = buf.getShort(base + CD_OFFSET_EXTRA_LEN).toInt() and UINT16_MASK
        val commentLen = buf.getShort(base + CD_OFFSET_COMMENT_LEN).toInt() and UINT16_MASK
        val externalAttr = buf.getInt(base + CD_OFFSET_EXTERNAL_ATTR)
        val localHeaderOffset = buf.getInt(base + CD_OFFSET_LOCAL_HEADER).toLong() and UINT32_MASK
        val nameStart = cursor + CD_FIXED_HEADER_BYTES
        val extraStart = nameStart + nameLen
        val nextCursor = extraStart + extraLen + commentLen
        if (nextCursor > cdEnd) {
            failIntegrity("Truncated ZIP Central Directory entry #$index in $sourceLabel")
        }
        validateExtraField(buf, extraStart.toInt(), extraLen, sourceLabel)
        val name = decodeEntryName(bytes, nameStart.toInt(), nameLen, flags, index, sourceLabel)
        validateCdEntryPolicy(name, flags, method, compressedSize, uncompressedSize, externalAttr, localHeaderOffset, index, sourceLabel)
        validateEntryName(name, seen, allowDuplicateDirectories)
        validateLocalHeaderName(bytes, buf, localHeaderOffset, nameStart.toInt(), nameLen, cdOffset.toInt(), index, sourceLabel)
        val entry =
            CentralDirectoryEntry(
                name = name,
                flags = flags,
                compressionMethod = method,
                crc32 = crc32,
                compressedSize = compressedSize,
                uncompressedSize = uncompressedSize,
                localHeaderOffset = localHeaderOffset,
                nameLenBytes = nameLen,
            )
        return entry to nextCursor
    }

    private fun decodeEntryName(
        bytes: ByteArray,
        nameStart: Int,
        nameLen: Int,
        flags: Int,
        index: Int,
        sourceLabel: String,
    ): String {
        val name =
            try {
                StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes, nameStart, nameLen))
                    .toString()
            } catch (_: java.nio.charset.CharacterCodingException) {
                failIntegrity("Invalid UTF-8 ZIP entry name at entry #$index in $sourceLabel")
            }
        if ((flags and UTF8_EFS_FLAG) == 0 && name.any { it.code > MAX_ASCII_CODE_POINT }) {
            failIntegrity("Non-ASCII ZIP entry name missing UTF-8 EFS flag at entry #$index in $sourceLabel")
        }
        return name
    }

    private fun validateCdEntryPolicy(
        name: String,
        flags: Int,
        method: Int,
        compressedSize: Long,
        uncompressedSize: Long,
        externalAttr: Int,
        localHeaderOffset: Long,
        index: Int,
        sourceLabel: String,
    ) {
        if ((flags and FLAG_ENCRYPTED) != 0) {
            failIntegrity("Encrypted ZIP entry is prohibited at entry #$index in $sourceLabel")
        }
        if (compressedSize == UINT32_MASK || uncompressedSize == UINT32_MASK || localHeaderOffset == UINT32_MASK) {
            failIntegrity("Unsupported ZIP64 sentinel in Central Directory entry #$index in $sourceLabel")
        }
        if (((externalAttr ushr UNIX_MODE_SHIFT) and UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK_MODE) {
            failIntegrity("Symbolic link ZIP entry is prohibited for '$name' in $sourceLabel")
        }
        if (method == METHOD_STORED && (flags and FLAG_DATA_DESCRIPTOR) != 0) {
            failIntegrity("STORED ZIP entry with data descriptor is prohibited for '$name' in $sourceLabel")
        }
        val isEmptyDeflateDir = method == METHOD_DEFLATED && compressedSize == EMPTY_DEFLATE_BYTES
        if (name.endsWith('/') && (uncompressedSize != 0L || (compressedSize != 0L && !isEmptyDeflateDir))) {
            failIntegrity("Directory ZIP entry must have empty payload for '$name' in $sourceLabel")
        }
    }

    private fun extractAndVerifyEntry(
        bytes: ByteArray,
        buf: ByteBuffer,
        entry: CentralDirectoryEntry,
        cdOffset: Long,
        remainingBudget: Long,
        sourceLabel: String,
    ): Pair<ByteArray, Long> {
        val lfh = entry.localHeaderOffset.toInt()
        val lfhFlags = buf.getShort(lfh + LFH_OFFSET_FLAGS).toInt() and UINT16_MASK
        val lfhMethod = buf.getShort(lfh + LFH_OFFSET_METHOD).toInt() and UINT16_MASK
        val lfhExtraLen = buf.getShort(lfh + LFH_OFFSET_EXTRA_LEN).toInt() and UINT16_MASK
        if (lfhFlags != entry.flags || lfhMethod != entry.compressionMethod) {
            failIntegrity("ZIP local/central header flags or method mismatch for '${entry.name}' in $sourceLabel")
        }
        val extraStart = lfh.toLong() + LFH_FIXED_HEADER_BYTES + entry.nameLenBytes
        val dataStart = extraStart + lfhExtraLen
        val dataEnd = dataStart + entry.compressedSize
        if (dataStart > cdOffset || dataEnd > cdOffset) {
            failIntegrity("ZIP entry payload out of bounds for '${entry.name}' in $sourceLabel")
        }
        validateLocalExtraField(buf, extraStart.toInt(), lfhExtraLen, entry, sourceLabel)
        val nextOffset = verifySizesAndDataDescriptor(buf, entry, lfh, dataEnd, cdOffset, sourceLabel)
        val content = decompressEntry(bytes, dataStart.toInt(), entry, remainingBudget, sourceLabel)
        verifyCrc32(content, entry, sourceLabel)
        return content to nextOffset
    }

    private fun verifySizesAndDataDescriptor(
        buf: ByteBuffer,
        entry: CentralDirectoryEntry,
        lfh: Int,
        dataEnd: Long,
        cdOffset: Long,
        sourceLabel: String,
    ): Long {
        if ((entry.flags and FLAG_DATA_DESCRIPTOR) == 0) {
            val lfhCrc = buf.getInt(lfh + LFH_OFFSET_CRC32).toLong() and UINT32_MASK
            val lfhCsize = buf.getInt(lfh + LFH_OFFSET_COMPRESSED_SIZE).toLong() and UINT32_MASK
            val lfhUsize = buf.getInt(lfh + LFH_OFFSET_UNCOMPRESSED_SIZE).toLong() and UINT32_MASK
            if (lfhCrc != entry.crc32 || lfhCsize != entry.compressedSize || lfhUsize != entry.uncompressedSize) {
                failIntegrity("ZIP local/central header metadata mismatch for '${entry.name}' in $sourceLabel")
            }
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
        failIntegrity("Missing or mismatched ZIP data descriptor for '${entry.name}' in $sourceLabel")
    }

    private fun dataDescriptorMatches(
        buf: ByteBuffer,
        base: Int,
        entry: CentralDirectoryEntry,
    ): Boolean {
        val descCrc = buf.getInt(base).toLong() and UINT32_MASK
        val descCsize = buf.getInt(base + DATA_DESC_OFFSET_CSIZE - DATA_DESC_OFFSET_CRC).toLong() and UINT32_MASK
        val descUsize = buf.getInt(base + DATA_DESC_OFFSET_USIZE - DATA_DESC_OFFSET_CRC).toLong() and UINT32_MASK
        return descCrc == entry.crc32 && descCsize == entry.compressedSize && descUsize == entry.uncompressedSize
    }

    private fun decompressEntry(
        bytes: ByteArray,
        dataStart: Int,
        entry: CentralDirectoryEntry,
        remainingBudget: Long,
        sourceLabel: String,
    ): ByteArray {
        if (entry.uncompressedSize > MAX_UNCOMPRESSED_ENTRY_BYTES || entry.uncompressedSize > remainingBudget) {
            failIntegrity("ZIP entry '${entry.name}' exceeds max uncompressed size in $sourceLabel")
        }
        val expectedSize = entry.uncompressedSize.toInt()
        return when (entry.compressionMethod) {
            METHOD_STORED -> {
                if (entry.compressedSize != entry.uncompressedSize) {
                    failIntegrity("STORED ZIP entry size mismatch for '${entry.name}' in $sourceLabel")
                }
                bytes.copyOfRange(dataStart, dataStart + expectedSize)
            }
            METHOD_DEFLATED -> inflateBounded(bytes, dataStart, entry.compressedSize.toInt(), expectedSize, entry.name, sourceLabel)
            else -> failIntegrity("Unsupported ZIP compression method ${entry.compressionMethod} for '${entry.name}' in $sourceLabel")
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
                    failIntegrity("DEFLATED ZIP entry '$entryName' size/stream mismatch in $sourceLabel")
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
                failIntegrity("DEFLATED ZIP entry '$entryName' exceeded declared uncompressed size in $sourceLabel")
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
        entry: CentralDirectoryEntry,
        sourceLabel: String,
    ) {
        val crc = CRC32()
        crc.update(content)
        if (crc.value != entry.crc32) {
            failIntegrity("ZIP CRC-32 mismatch for '${entry.name}' in $sourceLabel")
        }
    }

    private fun validateEocdFields(
        diskNumber: Int,
        cdStartDisk: Int,
        diskEntries: Int,
        totalEntries: Int,
        cdSize: Long,
        cdOffset: Long,
        sourceLabel: String,
    ) {
        if (diskNumber != 0 || cdStartDisk != 0 || diskEntries != totalEntries) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Unsupported multi-disk ZIP archive in $sourceLabel",
            )
        }
        if (totalEntries == UINT16_MASK || cdSize == UINT32_MASK || cdOffset == UINT32_MASK) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Unsupported ZIP64 archive sentinel in $sourceLabel",
            )
        }
    }

    private fun failIntegrity(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message)

    private fun validateExtraField(
        buf: ByteBuffer,
        start: Int,
        length: Int,
        sourceLabel: String,
    ) {
        val end = start + length
        var pos = start
        while (pos < end) {
            if (pos + EXTRA_HEADER_BYTES > end) {
                failIntegrity("Truncated ZIP extra field header in $sourceLabel")
            }
            val id = buf.getShort(pos).toInt() and UINT16_MASK
            val dataLen = buf.getShort(pos + EXTRA_LENGTH_OFFSET).toInt() and UINT16_MASK
            if (id == ZIP64_EXTRA_TAG || id == UNICODE_PATH_EXTRA_TAG) {
                failIntegrity("Unsupported ZIP64 or Info-ZIP Unicode Path extra field (0x${id.toString(HEX_RADIX)}) in $sourceLabel")
            }
            val next = pos.toLong() + EXTRA_HEADER_BYTES + dataLen
            if (next > end.toLong()) {
                failIntegrity("Truncated ZIP extra field payload in $sourceLabel")
            }
            pos = next.toInt()
        }
    }

    /**
     * Validates a Local File Header extra field. Apache Ant/Tomcat streaming JARs emit a 16-byte
     * `0x0001` ZIP64 block in the LFH containing `(uncompressedSize, compressedSize)` even when
     * both values fit in 32 bits; allow it strictly when its 64-bit values match the verified CD entry.
     */
    private fun validateLocalExtraField(
        buf: ByteBuffer,
        start: Int,
        length: Int,
        entry: CentralDirectoryEntry,
        sourceLabel: String,
    ) {
        val end = start + length
        var pos = start
        while (pos < end) {
            if (pos + EXTRA_HEADER_BYTES > end) {
                failIntegrity("Truncated ZIP LFH extra field header in $sourceLabel")
            }
            val id = buf.getShort(pos).toInt() and UINT16_MASK
            val dataLen = buf.getShort(pos + EXTRA_LENGTH_OFFSET).toInt() and UINT16_MASK
            val next = pos.toLong() + EXTRA_HEADER_BYTES + dataLen
            if (next > end.toLong()) {
                failIntegrity("Truncated ZIP LFH extra field payload in $sourceLabel")
            }
            val payloadStart = pos + EXTRA_HEADER_BYTES
            when (id) {
                UNICODE_PATH_EXTRA_TAG ->
                    failIntegrity("Unsupported Info-ZIP Unicode Path extra field (0x${id.toString(HEX_RADIX)}) in $sourceLabel")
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
        entry: CentralDirectoryEntry,
        sourceLabel: String,
    ) {
        if (dataLen == 0) {
            return
        }
        if (dataLen != ZIP64_LFH_SIZES_BYTES) {
            failIntegrity("Unsupported ZIP64 LFH extra field length $dataLen for '${entry.name}' in $sourceLabel")
        }
        val usize64 = buf.getLong(payloadStart)
        val csize64 = buf.getLong(payloadStart + ZIP64_LFH_CSIZE_OFFSET)
        if (usize64 != entry.uncompressedSize || csize64 != entry.compressedSize) {
            failIntegrity("ZIP64 LFH extra field disagrees with Central Directory for '${entry.name}' in $sourceLabel")
        }
    }

    private fun validateLocalHeaderName(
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
            failIntegrity("ZIP local file header out of bounds at entry #$index in $sourceLabel")
        }
        val lfh = localOffset.toInt()
        if (buf.getInt(lfh) != LFH_SIG) {
            failIntegrity("Invalid ZIP local file header signature at entry #$index in $sourceLabel")
        }
        val lfhNameLen = buf.getShort(lfh + LFH_OFFSET_NAME_LEN).toInt() and UINT16_MASK
        val lfhNameStart = lfh + LFH_FIXED_HEADER_BYTES
        if (lfhNameLen != cdNameLen || lfhNameStart.toLong() + lfhNameLen > cdOffset.toLong()) {
            failIntegrity("ZIP local/central filename length mismatch at entry #$index in $sourceLabel")
        }
        for (i in 0 until cdNameLen) {
            if (bytes[lfhNameStart + i] != bytes[cdNameStart + i]) {
                failIntegrity("ZIP local/central filename mismatch at entry #$index in $sourceLabel")
            }
        }
    }

    private fun findEocdOffset(
        bytes: ByteArray,
        requireZeroComment: Boolean,
        sourceLabel: String,
    ): Int {
        val minOffset = maxOf(0, bytes.size - MAX_ZIP_COMMENT - EOCD_MIN_SIZE)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        for (idx in (bytes.size - EOCD_MIN_SIZE) downTo minOffset) {
            if (bytes[idx] == EOCD_SIG_B0 &&
                bytes[idx + 1] == EOCD_SIG_B1 &&
                bytes[idx + 2] == EOCD_SIG_B2 &&
                bytes[idx + EOCD_SIG_OFFSET_3] == EOCD_SIG_B3 &&
                buf.getInt(idx) == END_OF_CD_SIG
            ) {
                val commentLen = buf.getShort(idx + EOCD_OFFSET_COMMENT_LEN).toInt() and UINT16_MASK
                if (idx + EOCD_MIN_SIZE + commentLen == bytes.size) {
                    validateEocdComment(bytes, buf, idx, commentLen, requireZeroComment, sourceLabel)
                    return idx
                }
            }
        }
        throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Archive is missing ZIP End of Central Directory record")
    }

    private fun validateEocdComment(
        bytes: ByteArray,
        buf: ByteBuffer,
        eocdOffset: Int,
        commentLen: Int,
        requireZeroComment: Boolean,
        sourceLabel: String,
    ) {
        if (requireZeroComment && (eocdOffset != bytes.size - EOCD_MIN_SIZE || commentLen != 0)) {
            failIntegrity("Non-empty ZIP EOCD archive comment is prohibited in $sourceLabel")
        }
        if (commentLen > 0) {
            val commentStart = eocdOffset + EOCD_MIN_SIZE
            val lastStart = bytes.size - Int.SIZE_BYTES
            for (pos in commentStart..lastStart) {
                if (buf.getInt(pos) == END_OF_CD_SIG) {
                    failIntegrity("Embedded EOCD signature inside ZIP archive comment is prohibited in $sourceLabel")
                }
            }
        }
    }

    private fun validateBounds(
        cdOffset: Long,
        cdSize: Long,
        fileSize: Int,
        eocdOffset: Int,
        buf: ByteBuffer,
        sourceLabel: String,
    ) {
        if (cdOffset < 0L || cdSize < 0L || cdOffset + cdSize > fileSize.toLong()) {
            failIntegrity("ZIP Central Directory extends out of archive bounds in $sourceLabel")
        }
        if (cdOffset + cdSize != eocdOffset.toLong()) {
            failIntegrity(
                "Gap or overlap between ZIP Central Directory and EOCD in $sourceLabel: " +
                    "CD ends at ${cdOffset + cdSize}, EOCD starts at $eocdOffset",
            )
        }
        if (eocdOffset >= ZIP64_LOCATOR_SIZE && buf.getInt(eocdOffset - ZIP64_LOCATOR_SIZE) == ZIP64_LOCSIG) {
            failIntegrity("Unsupported ZIP64 End of Central Directory locator in $sourceLabel")
        }
    }
}
