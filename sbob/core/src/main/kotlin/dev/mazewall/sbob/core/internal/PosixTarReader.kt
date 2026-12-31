package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.OciLayerDecompressor
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.PushbackInputStream
import java.nio.charset.StandardCharsets
import java.util.ServiceConfigurationError
import java.util.ServiceLoader
import java.util.zip.GZIPInputStream

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Pure-JDK streaming POSIX tar reader supporting ustar, GNU long-name/long-link, PAX extended
 * headers, unsigned/signed checksum verification, magic-byte gzip detection, and optional
 * [OciLayerDecompressor] `ServiceLoader` delegation for zstd / `zstd:chunked` streams.
 */
internal object PosixTarReader {
    const val BLOCK_SIZE: Int = 512
    const val DEFAULT_MAX_ENTRIES: Int = 200_000
    const val DEFAULT_MAX_STREAM_BYTES: Long = 8L * 1024L * 1024L * 1024L
    const val TYPE_REGULAR: Byte = '0'.code.toByte()
    const val TYPE_REGULAR_OLD: Byte = 0
    const val TYPE_HARDLINK: Byte = '1'.code.toByte()
    const val TYPE_SYMLINK: Byte = '2'.code.toByte()
    const val TYPE_DIR: Byte = '5'.code.toByte()
    private const val TYPE_GNU_LONG_NAME: Byte = 'L'.code.toByte()
    private const val TYPE_GNU_LONG_LINK: Byte = 'K'.code.toByte()
    private const val TYPE_PAX_GLOBAL: Byte = 'g'.code.toByte()
    private const val TYPE_PAX_ENTRY: Byte = 'x'.code.toByte()

    private const val OFF_NAME = 0
    private const val LEN_NAME = 100
    private const val OFF_SIZE = 124
    private const val LEN_SIZE = 12
    private const val OFF_CHKSUM = 148
    private const val LEN_CHKSUM = 8
    private const val OFF_TYPEFLAG = 156
    private const val OFF_LINKNAME = 157
    private const val LEN_LINKNAME = 100
    private const val OFF_MAGIC = 257
    private const val LEN_MAGIC = 6
    private const val OFF_PREFIX = 345
    private const val LEN_PREFIX = 155
    private const val CHECKSUM_SPACE: Int = 0x20
    private const val BYTE_MASK: Int = 0xFF
    private const val OCTAL_RADIX = 8
    private const val GZIP_MAGIC_LEN = 2
    private const val MAX_ZERO_BLOCKS = 2
    private const val MAX_META_HEADER_BYTES = 4 * 1024 * 1024
    private const val SKIP_BUFFER_BYTES = 8192
    private val supportedPaxKeys = setOf("path", "linkpath", "size")

    private const val GZIP_MAGIC_0: Byte = 0x1F.toByte()
    private const val GZIP_MAGIC_1: Byte = 0x8B.toByte()
    private const val ZSTD_ENCODING = "zstd"
    private const val ZSTD_MAGIC_LEN = 4
    private const val ZSTD_MAGIC_0 = 0x28
    private const val ZSTD_MAGIC_1 = 0xB5
    private const val ZSTD_MAGIC_2 = 0x2F
    private const val ZSTD_MAGIC_3 = 0xFD
    private const val ZSTD_SKIPPABLE_MASK = 0xF0
    private const val ZSTD_SKIPPABLE_0 = 0x50
    private const val ZSTD_SKIPPABLE_1 = 0x2A
    private const val ZSTD_SKIPPABLE_2 = 0x4D
    private const val ZSTD_SKIPPABLE_3 = 0x18

    internal data class TarEntryHeader(
        val path: String,
        val size: Long,
        val typeFlag: Byte,
        val linkName: String?,
    ) {
        val isRegularFile: Boolean get() = typeFlag == TYPE_REGULAR || typeFlag == TYPE_REGULAR_OLD
        val isSymlink: Boolean get() = typeFlag == TYPE_SYMLINK
        val isHardlink: Boolean get() = typeFlag == TYPE_HARDLINK
    }

    private class HeaderCarry {
        val globalPax = LinkedHashMap<String, String>()
        var pendingPax: Map<String, String>? = null
        var pendingGnuName: String? = null
        var pendingGnuLink: String? = null
        var zeroBlocks = 0
        var entryCount = 0
        var totalStreamBytes: Long = 0L

        fun recordStreamBytes(
            added: Long,
            maxTotalBytes: Long,
            sourceLabel: String,
        ) {
            if (added < 0L || added > maxTotalBytes - totalStreamBytes) {
                abortTar("Tar stream exceeded decompressed byte limit ($maxTotalBytes bytes) in $sourceLabel")
            }
            totalStreamBytes += added
        }

        fun consumeMeta(
            typeFlag: Byte,
            metaBytes: ByteArray,
            sourceLabel: String,
        ) {
            when (typeFlag) {
                TYPE_GNU_LONG_NAME -> pendingGnuName = decodeNullTrimmedUtf8(metaBytes)
                TYPE_GNU_LONG_LINK -> pendingGnuLink = decodeNullTrimmedUtf8(metaBytes)
                TYPE_PAX_GLOBAL -> applyGlobalPax(parsePaxRecords(metaBytes, sourceLabel))
                TYPE_PAX_ENTRY -> pendingPax = parsePaxRecords(metaBytes, sourceLabel).filterKeys { it in supportedPaxKeys }
            }
        }

        private fun applyGlobalPax(records: Map<String, String>) {
            for ((key, value) in records) {
                if (key in supportedPaxKeys) {
                    if (value.isEmpty()) globalPax.remove(key) else globalPax[key] = value
                }
            }
        }

        fun buildEntryHeader(
            header: ByteArray,
            rawSize: Long,
            typeFlag: Byte,
            sourceLabel: String,
        ): Pair<TarEntryHeader, Long> {
            val localPax = pendingPax
            val mergedPax =
                if (localPax == null) {
                    globalPax
                } else {
                    LinkedHashMap(globalPax).also { merged ->
                        for ((key, value) in localPax) {
                            if (value.isEmpty()) merged.remove(key) else merged[key] = value
                        }
                    }
                }
            val rawName = mergedPax["path"] ?: pendingGnuName ?: extractUstarPath(header)
            val rawLink =
                mergedPax["linkpath"] ?: pendingGnuLink ?: extractFixedString(header, OFF_LINKNAME, LEN_LINKNAME).takeIf { it.isNotEmpty() }
            val size = mergedPax["size"]?.let { parseDecimalSize(it, sourceLabel) } ?: rawSize
            pendingPax = null
            pendingGnuName = null
            pendingGnuLink = null
            val normalizedPath = normalizeVirtualPath(rawName, sourceLabel)
            val sanitizedLink = rawLink?.also { requireNoNul(it, "tar link target", sourceLabel) }
            return TarEntryHeader(normalizedPath, size, typeFlag, sanitizedLink) to size
        }
    }

    /** Detects tar compression by magic bytes, supporting gzip and optional [OciLayerDecompressor] zstd streams. */
    internal fun openTarStream(
        raw: InputStream,
        sourceLabel: String,
        decompressorLookup: (String) -> OciLayerDecompressor? = ZstdSpiSupport::loadLayerDecompressor,
    ): InputStream {
        val pushback = PushbackInputStream(raw, BLOCK_SIZE)
        val peek = ByteArray(BLOCK_SIZE)
        val n = readUpTo(pushback, peek)
        return when {
            n == 0 -> pushback
            isGzipMagic(peek, n) -> wrapGzip(pushback, peek, n, sourceLabel)
            ZstdSpiSupport.isZstdMagic(peek, n) -> {
                // SUPPRESSION-RATIONALE: [ownership-transfer] Caller owns the returned decompressing InputStream.
                @Suppress("MissingUseCall")
                ZstdSpiSupport.wrapZstd(pushback, peek, n, sourceLabel, decompressorLookup)
            }
            n == BLOCK_SIZE && (isAllZero(peek) || hasValidChecksum(peek)) -> {
                pushback.unread(peek, 0, n)
                pushback
            }
            else -> throw failTar("Unsupported or corrupt tar stream in $sourceLabel")
        }
    }

    /** Streams tar entries invoking [onEntry] with a bounded stream capped at [TarEntryHeader.size]. */
    fun readEntries(
        input: InputStream,
        sourceLabel: String,
        maxEntryBytes: Long,
        maxEntries: Int = DEFAULT_MAX_ENTRIES,
        maxTotalStreamBytes: Long = DEFAULT_MAX_STREAM_BYTES,
        onEntry: (TarEntryHeader, InputStream) -> Unit,
    ) {
        val header = ByteArray(BLOCK_SIZE)
        val carry = HeaderCarry()
        var done = false
        while (!done) {
            val read = readUpTo(input, header)
            done =
                when {
                    read == 0 -> true
                    read < BLOCK_SIZE -> throw failTar("Truncated tar header in $sourceLabel")
                    isAllZero(header) -> {
                        carry.recordStreamBytes(BLOCK_SIZE.toLong(), maxTotalStreamBytes, sourceLabel)
                        carry.zeroBlocks++
                        carry.zeroBlocks >= MAX_ZERO_BLOCKS
                    }
                    else -> {
                        carry.zeroBlocks = 0
                        processSingleHeader(header, input, carry, sourceLabel, maxEntryBytes, maxEntries, maxTotalStreamBytes, onEntry)
                        false
                    }
                }
        }
    }

    private fun processSingleHeader(
        header: ByteArray,
        input: InputStream,
        carry: HeaderCarry,
        sourceLabel: String,
        maxEntryBytes: Long,
        maxEntries: Int,
        maxTotalStreamBytes: Long,
        onEntry: (TarEntryHeader, InputStream) -> Unit,
    ) {
        carry.recordStreamBytes(BLOCK_SIZE.toLong(), maxTotalStreamBytes, sourceLabel)
        if (!hasValidChecksum(header)) {
            abortTar("Invalid tar header checksum in $sourceLabel")
        }
        carry.entryCount++
        if (carry.entryCount > maxEntries) {
            abortTar("Tar entry count exceeded limit ($maxEntries) in $sourceLabel")
        }
        val typeFlag = header[OFF_TYPEFLAG]
        val rawSize = parseOctalLong(header, OFF_SIZE, LEN_SIZE, sourceLabel)
        if (isMetadataType(typeFlag)) {
            carry.recordStreamBytes(rawSize + paddingBytes(rawSize), maxTotalStreamBytes, sourceLabel)
            carry.consumeMeta(typeFlag, readMetaPayload(input, rawSize, sourceLabel), sourceLabel)
            return
        }
        val (entryHeader, size) = carry.buildEntryHeader(header, rawSize, typeFlag, sourceLabel)
        requireValidEntrySize(size, maxEntryBytes, entryHeader.path, sourceLabel)
        carry.recordStreamBytes(size + paddingBytes(size), maxTotalStreamBytes, sourceLabel)
        // SUPPRESSION-RATIONALE: [ownership] LimitedInputStream is a non-owning view over caller-owned tar input; closing it would close the outer stream.
        @Suppress("MissingUseCall")
        val bounded = LimitedInputStream(input, size)
        onEntry(entryHeader, bounded)
        drainRemainingAndPadding(input, bounded.remainingBytes(), size, sourceLabel)
    }

    internal fun normalizeVirtualPath(
        rawPath: String,
        sourceLabel: String,
    ): String {
        requireNoNul(rawPath, "tar entry path", sourceLabel)
        val unified = rawPath.replace('\\', '/')
        val parts = ArrayList<String>()
        for (segment in unified.split('/')) {
            when (segment) {
                "", "." -> Unit
                ".." -> throw failTar("Path traversal segment '..' rejected in tar entry '$rawPath' ($sourceLabel)")
                else -> parts.add(segment)
            }
        }
        return parts.joinToString("/")
    }

    internal fun hasValidChecksum(header: ByteArray): Boolean {
        val stored = parseOptionalOctal(header, OFF_CHKSUM, LEN_CHKSUM) ?: return false
        var unsignedSum = 0L
        var signedSum = 0L
        for (i in 0 until BLOCK_SIZE) {
            if (i in OFF_CHKSUM until OFF_CHKSUM + LEN_CHKSUM) {
                unsignedSum += CHECKSUM_SPACE
                signedSum += CHECKSUM_SPACE
            } else {
                val b = header[i]
                unsignedSum += (b.toInt() and BYTE_MASK)
                signedSum += b.toInt()
            }
        }
        return stored == unsignedSum || stored == signedSum
    }

    private fun isGzipMagic(
        peek: ByteArray,
        n: Int,
    ): Boolean = n >= GZIP_MAGIC_LEN && peek[0] == GZIP_MAGIC_0 && peek[1] == GZIP_MAGIC_1

    private fun wrapGzip(
        pushback: PushbackInputStream,
        peek: ByteArray,
        n: Int,
        sourceLabel: String,
    ): InputStream {
        pushback.unread(peek, 0, n)
        return try {
            GZIPInputStream(pushback)
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Corrupt gzip stream in $sourceLabel: ${ex.message.orEmpty()}",
                cause = ex,
            )
        }
    }

    private object ZstdSpiSupport {
        fun isZstdMagic(
            peek: ByteArray,
            n: Int,
        ): Boolean {
            if (n < ZSTD_MAGIC_LEN) return false
            val b0 = peek[0].toInt() and BYTE_MASK
            val b1 = peek[1].toInt() and BYTE_MASK
            val b2 = peek[2].toInt() and BYTE_MASK
            val b3 = peek[3].toInt() and BYTE_MASK
            val standard = b0 == ZSTD_MAGIC_0 && b1 == ZSTD_MAGIC_1 && b2 == ZSTD_MAGIC_2 && b3 == ZSTD_MAGIC_3
            val skippable =
                (b0 and ZSTD_SKIPPABLE_MASK) == ZSTD_SKIPPABLE_0 &&
                    b1 == ZSTD_SKIPPABLE_1 &&
                    b2 == ZSTD_SKIPPABLE_2 &&
                    b3 == ZSTD_SKIPPABLE_3
            return standard || skippable
        }

        fun wrapZstd(
            pushback: PushbackInputStream,
            peek: ByteArray,
            n: Int,
            sourceLabel: String,
            decompressorLookup: (String) -> OciLayerDecompressor?,
        ): InputStream {
            val provider =
                decompressorLookup(ZSTD_ENCODING)
                    ?: throw failTar(
                        "OCI layer uses zstd compression ($sourceLabel), which is not supported without a zstd " +
                            "OciLayerDecompressor provider; convert with 'skopeo copy ... --dest-compress-format gzip' " +
                            "or 'docker save' uncompressed",
                    )
            pushback.unread(peek, 0, n)
            // SUPPRESSION-RATIONALE: [ownership-transfer] Caller owns the returned decompressing InputStream.
            @Suppress("MissingUseCall")
            return runZstdIo(sourceLabel) {
                FailClosedDecompressStream(provider.decompress(pushback, sourceLabel), sourceLabel)
            }
        }

        private inline fun <T> runZstdIo(
            sourceLabel: String,
            block: () -> T,
        ): T =
            try {
                block()
            } catch (ex: IOException) {
                throw failZstd(sourceLabel, ex)
            } catch (
                // SUPPRESSION-RATIONALE: [fail-closed] Translate any runtime/IO failure from external OciLayerDecompressor providers to exit 23.
                @Suppress("TooGenericExceptionCaught")
                ex: RuntimeException,
            ) {
                throw failZstd(sourceLabel, ex)
            }

        private fun findDecompressor(
            loader: ClassLoader?,
            encoding: String,
        ): OciLayerDecompressor? =
            try {
                ServiceLoader
                    .load(OciLayerDecompressor::class.java, loader)
                    .firstOrNull { it.encoding.equals(encoding, ignoreCase = true) }
            } catch (ex: ServiceConfigurationError) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Invalid OciLayerDecompressor service provider configuration: ${ex.message.orEmpty()}",
                    cause = ex,
                )
            }

        fun loadLayerDecompressor(encoding: String): OciLayerDecompressor? {
            val ownLoader = OciLayerDecompressor::class.java.classLoader
            findDecompressor(ownLoader, encoding)?.let { return it }
            val contextLoader = Thread.currentThread().contextClassLoader
            return if (contextLoader != null && contextLoader !== ownLoader) {
                findDecompressor(contextLoader, encoding)
            } else {
                null
            }
        }

        private fun failZstd(
            sourceLabel: String,
            cause: Throwable,
        ): SbobFailureException =
            SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Failed to decompress zstd stream in $sourceLabel: ${cause.message.orEmpty()}",
                cause = cause,
            )

        private class FailClosedDecompressStream(
            delegate: InputStream,
            private val sourceLabel: String,
        ) : FilterInputStream(delegate) {
            override fun read(): Int = runZstdIo(sourceLabel) { super.read() }

            override fun read(
                b: ByteArray,
                off: Int,
                len: Int,
            ): Int = runZstdIo(sourceLabel) { super.read(b, off, len) }

            override fun skip(n: Long): Long = runZstdIo(sourceLabel) { super.skip(n) }

            override fun available(): Int = runZstdIo(sourceLabel) { super.available() }

            override fun close() {
                runZstdIo(sourceLabel) { super.close() }
            }
        }
    }

    private fun isMetadataType(typeFlag: Byte): Boolean = typeFlag == TYPE_GNU_LONG_NAME || typeFlag == TYPE_GNU_LONG_LINK || typeFlag == TYPE_PAX_GLOBAL || typeFlag == TYPE_PAX_ENTRY

    private fun requireNoNul(
        value: String,
        kind: String,
        sourceLabel: String,
    ) {
        if (value.indexOf('\u0000') >= 0) {
            throw failTar("NUL byte in $kind in $sourceLabel")
        }
    }

    private fun requireValidEntrySize(
        size: Long,
        maxEntryBytes: Long,
        path: String,
        sourceLabel: String,
    ) {
        if (size < 0L || size > maxEntryBytes) {
            throw failTar("Tar entry '$path' size ($size bytes) exceeds limit ($maxEntryBytes bytes) in $sourceLabel")
        }
    }

    private fun extractUstarPath(header: ByteArray): String {
        val name = extractFixedString(header, OFF_NAME, LEN_NAME)
        val prefix = if (hasPosixUstarMagic(header)) extractFixedString(header, OFF_PREFIX, LEN_PREFIX) else ""
        return if (prefix.isNotEmpty()) "$prefix/$name" else name
    }

    private fun hasPosixUstarMagic(header: ByteArray): Boolean =
        extractFixedString(header, OFF_MAGIC, LEN_MAGIC) == "ustar" &&
            header[OFF_MAGIC + LEN_MAGIC - 1] == 0.toByte()

    private fun extractFixedString(
        header: ByteArray,
        offset: Int,
        length: Int,
    ): String {
        var end = offset
        val limit = offset + length
        while (end < limit && header[end] != 0.toByte()) {
            end++
        }
        return String(header, offset, end - offset, StandardCharsets.UTF_8)
    }

    private fun decodeNullTrimmedUtf8(bytes: ByteArray): String {
        var end = bytes.size
        while (end > 0 && bytes[end - 1] == 0.toByte()) {
            end--
        }
        return String(bytes, 0, end, StandardCharsets.UTF_8)
    }

    private fun parseOptionalOctal(
        header: ByteArray,
        offset: Int,
        length: Int,
    ): Long? {
        val raw = extractFixedString(header, offset, length).trim { it <= ' ' || it == '\u0000' }
        if (raw.isEmpty()) return null
        return raw.toLongOrNull(OCTAL_RADIX)
    }

    private fun parseOctalLong(
        header: ByteArray,
        offset: Int,
        length: Int,
        sourceLabel: String,
    ): Long {
        val raw = extractFixedString(header, offset, length).trim { it <= ' ' || it == '\u0000' }
        if (raw.isEmpty()) return 0L
        return raw.toLongOrNull(OCTAL_RADIX)?.takeIf { it >= 0L }
            ?: throw failTar("Invalid octal tar size '$raw' in $sourceLabel")
    }

    private fun parseDecimalSize(
        raw: String,
        sourceLabel: String,
    ): Long =
        raw.trim().toLongOrNull()?.takeIf { it >= 0L }
            ?: throw failTar("Invalid PAX size '$raw' in $sourceLabel")

    private fun parsePaxRecords(
        bytes: ByteArray,
        sourceLabel: String,
    ): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        var pos = 0
        while (pos < bytes.size) {
            val (kv, nextPos) = readSinglePaxRecord(bytes, pos, sourceLabel)
            val eqIdx = kv.indexOf('=')
            if (eqIdx > 0) {
                result[kv.substring(0, eqIdx)] = kv.substring(eqIdx + 1)
            }
            pos = nextPos
        }
        return result
    }

    private fun readSinglePaxRecord(
        bytes: ByteArray,
        pos: Int,
        sourceLabel: String,
    ): Pair<String, Int> {
        val spaceIdx = findByte(bytes, pos, ' '.code.toByte()) ?: abortTar("Malformed PAX header in $sourceLabel")
        val prefixLen = spaceIdx - pos
        val maxRemaining = bytes.size - pos
        val lenStr = String(bytes, pos, prefixLen, StandardCharsets.US_ASCII)
        val recordLen =
            lenStr.toIntOrNull()?.takeIf { it > prefixLen + 1 && it <= maxRemaining }
                ?: abortTar("Invalid PAX record length '$lenStr' in $sourceLabel")
        val recordEnd = pos + recordLen
        if (bytes[recordEnd - 1] != '\n'.code.toByte()) {
            abortTar("Truncated PAX header record in $sourceLabel")
        }
        return String(bytes, spaceIdx + 1, recordLen - prefixLen - 2, StandardCharsets.UTF_8) to recordEnd
    }

    private fun findByte(
        bytes: ByteArray,
        start: Int,
        target: Byte,
    ): Int? {
        for (i in start until bytes.size) {
            if (bytes[i] == target) return i
        }
        return null
    }

    private fun readMetaPayload(
        input: InputStream,
        size: Long,
        sourceLabel: String,
    ): ByteArray {
        if (size < 0L || size > MAX_META_HEADER_BYTES) {
            throw failTar("Tar metadata header exceeds limit ($size bytes) in $sourceLabel")
        }
        val buf = ByteArray(size.toInt())
        var offset = 0
        while (offset < buf.size) {
            val n = input.read(buf, offset, buf.size - offset)
            if (n < 0) throw failTar("Truncated tar metadata header in $sourceLabel")
            offset += n
        }
        skipExact(input, paddingBytes(size), sourceLabel)
        return buf
    }

    private fun drainRemainingAndPadding(
        input: InputStream,
        remaining: Long,
        totalSize: Long,
        sourceLabel: String,
    ) {
        val toSkip = remaining + paddingBytes(totalSize)
        if (toSkip > 0L) {
            skipExact(input, toSkip, sourceLabel)
        }
    }

    private fun paddingBytes(size: Long): Long {
        val rem = size % BLOCK_SIZE
        return if (rem == 0L) 0L else BLOCK_SIZE - rem
    }

    private fun skipExact(
        input: InputStream,
        count: Long,
        sourceLabel: String,
    ) {
        var remaining = count
        val scratch = ByteArray(SKIP_BUFFER_BYTES)
        while (remaining > 0L) {
            val chunk = minOf(remaining, scratch.size.toLong()).toInt()
            val n = input.read(scratch, 0, chunk)
            if (n < 0) throw failTar("Unexpected EOF inside tar entry in $sourceLabel")
            remaining -= n
        }
    }

    private fun readUpTo(
        input: InputStream,
        dest: ByteArray,
    ): Int {
        var total = 0
        while (total < dest.size) {
            val n = input.read(dest, total, dest.size - total)
            if (n < 0) break
            total += n
        }
        return total
    }

    private fun isAllZero(buf: ByteArray): Boolean = buf.all { it == 0.toByte() }

    private fun failTar(message: String): SbobFailureException = SbobFailureException(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, message)

    private fun abortTar(message: String): Nothing = throw failTar(message)

    private class LimitedInputStream(
        private val delegate: InputStream,
        private var remaining: Long,
    ) : InputStream() {
        fun remainingBytes(): Long = remaining

        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = delegate.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            if (len == 0) return 0
            if (remaining <= 0L) return -1
            val allowed = minOf(len.toLong(), remaining).toInt()
            val n = delegate.read(b, off, allowed)
            if (n > 0) remaining -= n
            return n
        }
    }
}
