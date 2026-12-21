package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Raw ZIP Central Directory validator preventing parser-differential duplicate entry attacks,
 * backslash / relative-traversal entry names, and unsupported outer JAR signatures.
 */
internal object ZipHygieneScanner {
    private const val END_OF_CD_SIG = 0x06054b50
    private const val CD_FILE_HEADER_SIG = 0x02014b50
    private const val EOCD_MIN_SIZE = 22
    private const val EOCD_OFFSET_ENTRIES = 10
    private const val EOCD_OFFSET_CD_SIZE = 12
    private const val EOCD_OFFSET_CD_OFFSET = 16
    private const val CD_FIXED_HEADER_BYTES = 46
    private const val CD_OFFSET_FLAGS = 8
    private const val CD_OFFSET_NAME_LEN = 28
    private const val CD_OFFSET_EXTRA_LEN = 30
    private const val CD_OFFSET_COMMENT_LEN = 32
    private const val UTF8_EFS_FLAG = 0x0800
    private const val UINT16_MASK = 0xFFFF
    private const val UINT32_MASK = 0xFFFFFFFFL
    private const val MAX_ZIP_COMMENT = 65_535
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
        val totalEntries = buf.getShort(eocdOffset + EOCD_OFFSET_ENTRIES).toInt() and UINT16_MASK
        val cdSize = buf.getInt(eocdOffset + EOCD_OFFSET_CD_SIZE).toLong() and UINT32_MASK
        val cdOffset = buf.getInt(eocdOffset + EOCD_OFFSET_CD_OFFSET).toLong() and UINT32_MASK
        validateBounds(cdOffset, cdSize, bytes.size, eocdOffset)

        val names = ArrayList<String>(totalEntries)
        val seen = HashSet<String>(totalEntries)
        var cursor = cdOffset.toInt()
        val cdEnd = (cdOffset + cdSize).toInt()
        var hasSignature = false

        for (index in 0 until totalEntries) {
            val (name, nextCursor) = readNextCdEntry(bytes, buf, cursor, cdEnd, index, sourceLabel, seen, allowDuplicateDirectories)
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
        if (!name.startsWith(META_INF_PREFIX) || name.indexOf('/', META_INF_PREFIX.length) >= 0) {
            return false
        }
        val upper = name.uppercase()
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
        if (name.isEmpty() || name.startsWith("/") || name.contains('\\')) {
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
        val nameStart = cursor + CD_FIXED_HEADER_BYTES
        val nextCursor = nameStart.toLong() + nameLen + extraLen + commentLen
        if (nextCursor > cdEnd.toLong()) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Truncated ZIP Central Directory entry #$index in $sourceLabel",
            )
        }
        val charset = if ((flags and UTF8_EFS_FLAG) != 0) StandardCharsets.UTF_8 else StandardCharsets.ISO_8859_1
        val name = String(bytes, nameStart, nameLen, charset)
        validateEntryName(name, seen, allowDuplicateDirectories)
        return name to nextCursor.toInt()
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
                return idx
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
