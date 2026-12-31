package dev.mazewall.ffi.enforcer.internal

import dev.mazewall.platform.socket.StrictUtf8
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/**
 * Shared strict PKWARE ZIP32 validator using [StrictUtf8] for both outer Boot JARs
 * and bounded in-memory nested JARs. Rejects ZIP64, split archives, duplicate central
 * directory names, local/central filename mismatches, and truncated/inconsistent EOCDs.
 */
internal object StrictZip32Validator {
    internal const val EOCD_SIG = 0x06054b50L
    internal const val CD_SIG = 0x02014b50L
    internal const val LFH_SIG = 0x04034b50L
    internal const val DESCRIPTOR_SIG = 0x08074b50L
    internal const val EOCD_SIZE = 22
    internal const val CD_FIXED_SIZE = 46
    internal const val LFH_FIXED_SIZE = 30
    internal const val MAX_COMMENT = 65_535
    internal const val UTF8_FLAG = 0x0800
    internal const val U16_MASK = 0xFFFF
    internal const val U32_MASK = 0xFFFFFFFFL

    internal const val EOCD_ENTRIES_OFF = 10
    internal const val EOCD_CD_SIZE_OFF = 12
    internal const val EOCD_CD_OFF_OFF = 16
    internal const val EOCD_COMMENT_LEN_OFF = 20

    internal const val CD_FLAGS_OFF = 8
    internal const val CD_NAME_LEN_OFF = 28
    internal const val CD_EXTRA_LEN_OFF = 30
    internal const val CD_COMMENT_LEN_OFF = 32
    internal const val CD_LFH_OFF = 42

    internal const val LFH_NAME_LEN_OFF = 26

    /** Strictly decodes a ZIP entry filename using [StrictUtf8]. Rejects high-bit bytes without UTF-8 flag. */
    internal fun decodeEntryName(
        raw: ByteArray,
        flags: Int,
        context: String,
    ): String {
        require((flags and UTF8_FLAG) != 0 || raw.all { it >= 0 }) {
            "Non-UTF8 $context entry names are unsupported"
        }
        return StrictUtf8.decode(raw)
    }

    /** Finds the unique consistent EOCD offset within [tail] covering `[tailStart, fileSize)`. */
    internal fun findStrictEocdOffset(
        tail: ByteBuffer,
        tailStart: Long,
        fileSize: Long,
        context: String,
    ): Int {
        val leTail = tail.duplicate().order(ByteOrder.LITTLE_ENDIAN)
        for (idx in (leTail.capacity() - EOCD_SIZE) downTo 0) {
            if ((leTail.getInt(idx).toLong() and U32_MASK) == EOCD_SIG) {
                val commentLen = leTail.getShort(idx + EOCD_COMMENT_LEN_OFF).toInt() and U16_MASK
                if (tailStart + idx + EOCD_SIZE + commentLen == fileSize) {
                    return idx
                }
            }
        }
        throw IllegalArgumentException("$context end record is missing or inconsistent")
    }

    /** Validates an outer ZIP32 JAR file's EOCD, central directory uniqueness, and local/central header agreement. */
    internal fun validateOuterZip32(
        path: Path,
        maxEntries: Int,
        context: String = "outer Boot JAR",
    ) {
        FileChannel.open(path, StandardOpenOption.READ).use { ch ->
            val fileSize = ch.size()
            require(fileSize >= EOCD_SIZE) { "Truncated $context end record" }
            val tailLen = minOf(fileSize, (EOCD_SIZE + MAX_COMMENT).toLong()).toInt()
            val tailStart = fileSize - tailLen
            val tailBuf = ByteBuffer.allocate(tailLen).order(ByteOrder.LITTLE_ENDIAN)
            readChannelFully(ch, tailStart, tailBuf, context)
            val eocdRel = findStrictEocdOffset(tailBuf, tailStart, fileSize, context)
            val totalEntries = tailBuf.getShort(eocdRel + EOCD_ENTRIES_OFF).toInt() and U16_MASK
            val cdSize = tailBuf.getInt(eocdRel + EOCD_CD_SIZE_OFF).toLong() and U32_MASK
            val cdOffset = tailBuf.getInt(eocdRel + EOCD_CD_OFF_OFF).toLong() and U32_MASK
            val eocdAbs = tailStart + eocdRel
            require(
                totalEntries in 1..maxEntries &&
                    cdSize != U32_MASK &&
                    cdOffset != U32_MASK &&
                    cdOffset + cdSize <= eocdAbs,
            ) { "$context central directory bounds are invalid or ZIP64" }
            val cdBuf = ByteBuffer.allocate(cdSize.toInt()).order(ByteOrder.LITTLE_ENDIAN)
            readChannelFully(ch, cdOffset, cdBuf, context)
            val seen = HashSet<String>(totalEntries)
            var cursor = 0
            val lfhHeader = ByteBuffer.allocate(LFH_FIXED_SIZE).order(ByteOrder.LITTLE_ENDIAN)
            repeat(totalEntries) {
                require(cursor + CD_FIXED_SIZE <= cdBuf.capacity() && (cdBuf.getInt(cursor).toLong() and U32_MASK) == CD_SIG) {
                    "Corrupt $context central directory header"
                }
                val flags = cdBuf.getShort(cursor + CD_FLAGS_OFF).toInt() and U16_MASK
                val nameLen = cdBuf.getShort(cursor + CD_NAME_LEN_OFF).toInt() and U16_MASK
                val extraLen = cdBuf.getShort(cursor + CD_EXTRA_LEN_OFF).toInt() and U16_MASK
                val commentLen = cdBuf.getShort(cursor + CD_COMMENT_LEN_OFF).toInt() and U16_MASK
                val lfhOffset = cdBuf.getInt(cursor + CD_LFH_OFF).toLong() and U32_MASK
                val nameStart = cursor + CD_FIXED_SIZE
                val next = nameStart + nameLen + extraLen + commentLen
                require(next <= cdBuf.capacity()) { "Truncated $context central directory entry" }
                val cdNameBytes = ByteArray(nameLen)
                cdBuf.position(nameStart)
                cdBuf.get(cdNameBytes)
                val name = decodeEntryName(cdNameBytes, flags, context)
                require(seen.add(name)) { "Duplicate $context central directory entry: $name" }
                verifyLocalHeader(ch, lfhHeader, lfhOffset, cdNameBytes, cdOffset, context)
                cursor = next
            }
            require(cursor == cdBuf.capacity()) { "$context central directory length mismatch" }
        }
    }

    private fun verifyLocalHeader(
        ch: FileChannel,
        lfhHeader: ByteBuffer,
        lfhOffset: Long,
        cdNameBytes: ByteArray,
        cdOffset: Long,
        context: String,
    ) {
        require(lfhOffset + LFH_FIXED_SIZE <= cdOffset) { "$context local file header out of bounds" }
        lfhHeader.clear()
        readChannelFully(ch, lfhOffset, lfhHeader, context)
        require((lfhHeader.getInt(0).toLong() and U32_MASK) == LFH_SIG) { "Invalid $context local file header signature" }
        val lfhNameLen = lfhHeader.getShort(LFH_NAME_LEN_OFF).toInt() and U16_MASK
        require(lfhNameLen == cdNameBytes.size && lfhOffset + LFH_FIXED_SIZE + lfhNameLen <= cdOffset) {
            "$context local/central filename length mismatch"
        }
        val lfhNameBuf = ByteBuffer.allocate(lfhNameLen)
        readChannelFully(ch, lfhOffset + LFH_FIXED_SIZE, lfhNameBuf, context)
        require(lfhNameBuf.array().contentEquals(cdNameBytes)) { "$context local/central filename mismatch" }
    }

    private fun readChannelFully(
        ch: FileChannel,
        position: Long,
        dest: ByteBuffer,
        context: String,
    ) {
        dest.clear()
        var pos = position
        while (dest.hasRemaining()) {
            val n = ch.read(dest, pos)
            require(n > 0) { "Unexpected EOF reading $context" }
            pos += n
        }
        dest.flip()
    }
}
