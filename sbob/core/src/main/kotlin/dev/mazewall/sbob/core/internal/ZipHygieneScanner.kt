package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.TreeMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Raw ZIP Central Directory validator preventing parser-differential duplicate entry attacks,
 * backslash / relative-traversal entry names, and unsupported outer JAR signatures.
 */
internal object ZipHygieneScanner {
    internal const val DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES: Long = 512L * 1024L * 1024L
    internal const val END_OF_CD_SIG = 0x06054b50
    internal const val ZIP64_LOCSIG = 0x07064b50
    internal const val ZIP64_LOCATOR_SIZE = 20
    internal const val CD_FILE_HEADER_SIG = 0x02014b50
    internal const val EOCD_MIN_SIZE = 22
    internal const val EOCD_OFFSET_DISK = 4
    internal const val EOCD_OFFSET_CD_DISK = 6
    internal const val EOCD_OFFSET_DISK_ENTRIES = 8
    internal const val EOCD_OFFSET_ENTRIES = 10
    internal const val EOCD_OFFSET_CD_SIZE = 12
    internal const val EOCD_OFFSET_CD_OFFSET = 16
    internal const val EOCD_OFFSET_COMMENT_LEN = 20
    internal const val CD_FIXED_HEADER_BYTES = 46
    internal const val CD_OFFSET_FLAGS = 8
    internal const val CD_OFFSET_METHOD = 10
    internal const val CD_OFFSET_CRC32 = 16
    internal const val CD_OFFSET_COMPRESSED_SIZE = 20
    internal const val CD_OFFSET_UNCOMPRESSED_SIZE = 24
    internal const val CD_OFFSET_NAME_LEN = 28
    internal const val CD_OFFSET_EXTRA_LEN = 30
    internal const val CD_OFFSET_COMMENT_LEN = 32
    internal const val CD_OFFSET_EXTERNAL_ATTR = 38
    internal const val CD_OFFSET_LOCAL_HEADER = 42
    private const val UNIX_MODE_SHIFT = 16
    private const val UNIX_FILE_TYPE_MASK = 0xF000
    private const val UNIX_SYMLINK_MODE = 0xA000
    private const val EMPTY_DEFLATE_BYTES = 2L
    private const val MAX_ASCII_CODE_POINT = 0x7F
    internal const val METHOD_STORED = 0
    internal const val METHOD_DEFLATED = 8
    private const val FLAG_ENCRYPTED = 0x0001
    internal const val FLAG_DATA_DESCRIPTOR = 0x0008
    private const val UTF8_EFS_FLAG = 0x0800
    internal const val UINT16_MASK = 0xFFFF
    internal const val UINT32_MASK = 0xFFFFFFFFL
    internal const val MAX_ZIP_COMMENT = 65_535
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
            failBudget("Invalid negative maxTotalUncompressedBytes ($maxTotalUncompressedBytes) for $sourceLabel")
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
                failBudget(
                    "Aggregate uncompressed ZIP size exceeds limit ($maxTotalUncompressedBytes bytes) " +
                        "at '${entry.name}' in $sourceLabel",
                )
            }
            val (content, nextOffset) = ZipEntryExtractor.extractAndVerifyEntry(bytes, buf, entry, scan.cdOffset, remainingBudget, sourceLabel)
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

    internal fun validateNoFileDirCollision(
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
        ZipEntryExtractor.validateExtraField(buf, extraStart.toInt(), extraLen, sourceLabel)
        val name = decodeEntryName(bytes, nameStart.toInt(), nameLen, flags, index, sourceLabel)
        validateCdEntryPolicy(name, flags, method, compressedSize, uncompressedSize, externalAttr, localHeaderOffset, index, sourceLabel)
        validateEntryName(name, seen, allowDuplicateDirectories)
        ZipEntryExtractor.validateLocalHeaderName(bytes, buf, localHeaderOffset, nameStart.toInt(), nameLen, cdOffset.toInt(), index, sourceLabel)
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

    internal fun decodeEntryName(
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

    internal fun validateCdEntryPolicy(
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

    internal fun validateEocdFields(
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

    internal class ArchiveBudgetExceededException(
        message: String,
        val isMetadataLimit: Boolean = false,
    ) : RuntimeException(message)

    internal fun failIntegrity(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message)

    internal fun failBudget(
        message: String,
        isMetadataLimit: Boolean = false,
    ): Nothing =
        throw SbobFailureException(
            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
            message,
            cause = ArchiveBudgetExceededException(message, isMetadataLimit),
        )

    internal fun findEocdOffset(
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
