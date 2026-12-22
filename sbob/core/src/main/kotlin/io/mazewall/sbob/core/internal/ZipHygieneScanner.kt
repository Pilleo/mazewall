package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Raw ZIP Central Directory validator preventing parser-differential duplicate entry attacks,
 * backslash / relative-traversal entry names, and unsupported outer JAR signatures.
 */
internal object ZipHygieneScanner {
    private const val END_OF_CD_SIG = 0x06054b50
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
    private const val CD_OFFSET_NAME_LEN = 28
    private const val CD_OFFSET_EXTRA_LEN = 30
    private const val CD_OFFSET_COMMENT_LEN = 32
    private const val CD_OFFSET_LOCAL_HEADER = 42
    private const val LFH_SIG = 0x04034b50
    private const val MAX_ASCII_CODE_POINT = 0x7F
    private const val LFH_FIXED_HEADER_BYTES = 30
    private const val LFH_OFFSET_NAME_LEN = 26
    private const val EXTRA_HEADER_BYTES = 4
    private const val EXTRA_LENGTH_OFFSET = 2
    private const val ZIP64_EXTRA_TAG = 0x0001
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

    data class CentralDirectoryScan(
        val entryNames: List<String>,
        val hasOuterSignature: Boolean,
    )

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
    ): CentralDirectoryScan {
        val eocdOffset = findEocdOffset(bytes)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val diskNumber = buf.getShort(eocdOffset + EOCD_OFFSET_DISK).toInt() and UINT16_MASK
        val cdStartDisk = buf.getShort(eocdOffset + EOCD_OFFSET_CD_DISK).toInt() and UINT16_MASK
        val diskEntries = buf.getShort(eocdOffset + EOCD_OFFSET_DISK_ENTRIES).toInt() and UINT16_MASK
        val totalEntries = buf.getShort(eocdOffset + EOCD_OFFSET_ENTRIES).toInt() and UINT16_MASK
        val cdSize = buf.getInt(eocdOffset + EOCD_OFFSET_CD_SIZE).toLong() and UINT32_MASK
        val cdOffset = buf.getInt(eocdOffset + EOCD_OFFSET_CD_OFFSET).toLong() and UINT32_MASK
        validateEocdFields(diskNumber, cdStartDisk, diskEntries, totalEntries, cdSize, cdOffset, sourceLabel)
        validateBounds(cdOffset, cdSize, bytes.size, eocdOffset)

        val names = ArrayList<String>(totalEntries)
        val seen = HashSet<String>(totalEntries)
        var cursor = cdOffset.toInt()
        val cdEnd = (cdOffset + cdSize).toInt()
        var hasSignature = false

        for (index in 0 until totalEntries) {
            val (name, nextCursor) = readNextCdEntry(bytes, buf, cursor, cdOffset.toInt(), cdEnd, index, sourceLabel, seen, allowDuplicateDirectories)
            names.add(name)
            if (isSignatureEntry(name)) {
                hasSignature = true
            }
            cursor = nextCursor
        }
        if (cursor != cdEnd) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "ZIP Central Directory size mismatch in $sourceLabel: consumed ${cursor - cdOffset.toInt()} bytes, expected $cdSize",
            )
        }
        return CentralDirectoryScan(entryNames = names, hasOuterSignature = hasSignature)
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
        if (!seen.add(name) && !(allowDuplicateDirectories && name.endsWith('/'))) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Duplicate ZIP Central Directory entry detected: '$name'",
            )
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
        cursor: Int,
        cdOffset: Int,
        cdEnd: Int,
        index: Int,
        sourceLabel: String,
        seen: MutableSet<String>,
        allowDuplicateDirectories: Boolean,
    ): Pair<String, Int> {
        if (cursor + CD_FIXED_HEADER_BYTES > cdEnd || buf.getInt(cursor) != CD_FILE_HEADER_SIG) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Corrupt ZIP Central Directory header at entry #$index in $sourceLabel",
            )
        }
        val flags = buf.getShort(cursor + CD_OFFSET_FLAGS).toInt() and UINT16_MASK
        val nameLen = buf.getShort(cursor + CD_OFFSET_NAME_LEN).toInt() and UINT16_MASK
        val extraLen = buf.getShort(cursor + CD_OFFSET_EXTRA_LEN).toInt() and UINT16_MASK
        val commentLen = buf.getShort(cursor + CD_OFFSET_COMMENT_LEN).toInt() and UINT16_MASK
        val localHeaderOffset = buf.getInt(cursor + CD_OFFSET_LOCAL_HEADER).toLong() and UINT32_MASK
        val nameStart = cursor + CD_FIXED_HEADER_BYTES
        val extraStart = nameStart + nameLen
        val nextCursor = nameStart.toLong() + nameLen + extraLen + commentLen
        if (nextCursor > cdEnd.toLong()) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Truncated ZIP Central Directory entry #$index in $sourceLabel",
            )
        }
        validateExtraField(buf, extraStart, extraLen, sourceLabel)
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
        validateEntryName(name, seen, allowDuplicateDirectories)
        validateLocalHeaderName(bytes, buf, localHeaderOffset, nameStart, nameLen, cdOffset, index, sourceLabel)
        return name to nextCursor.toInt()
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

    private fun findEocdOffset(bytes: ByteArray): Int {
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
                    return idx
                }
            }
        }
        throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Archive is missing ZIP End of Central Directory record")
    }

    private fun validateBounds(
        cdOffset: Long,
        cdSize: Long,
        fileSize: Int,
        eocdOffset: Int,
    ) {
        if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > eocdOffset || cdOffset + cdSize > fileSize) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "ZIP Central Directory extends out of archive bounds",
            )
        }
    }
}
