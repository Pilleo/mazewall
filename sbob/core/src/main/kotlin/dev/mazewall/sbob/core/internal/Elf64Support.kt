package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Pure-JDK streaming ELF64 little-endian inspector computing canonical load-segment digests
 * invariant under non-ALLOC section attachment (`objcopy --add-section .note.sbob`) and reading
 * embedded non-ALLOC seal sections safely.
 */
internal object Elf64Support {
    private const val MAX_PHDR_BYTES = 16L * 1024L * 1024L
    private const val ELF_EHDR_SIZE = 64
    private const val ELF_PHDR_MIN_SIZE = 56
    private const val ELF_SHDR_MIN_SIZE = 64
    private const val MAGIC_0 = 0x7F.toByte()
    private const val MAGIC_1 = 'E'.code.toByte()
    private const val MAGIC_2 = 'L'.code.toByte()
    private const val MAGIC_3 = 'F'.code.toByte()
    private const val MAGIC_OFFSET_3 = 3
    private const val EI_CLASS_OFFSET = 4
    private const val EI_DATA_OFFSET = 5
    private const val ELFCLASS64 = 2.toByte()
    private const val ELFDATA2LSB = 1.toByte()
    private const val EHDR_PHOFF = 32
    private const val EHDR_SHOFF = 40
    private const val EHDR_SHOFF_END = 48
    private const val EHDR_PHENTSIZE = 54
    private const val EHDR_PHNUM = 56
    private const val EHDR_SHENTSIZE = 58
    private const val EHDR_SHNUM = 60
    private const val EHDR_SHSTRNDX = 62
    private const val EHDR_SH_TRAILER_END = 64

    private const val PHDR_OFFSET_OFFSET = 8
    private const val PHDR_VADDR_OFFSET = 16
    private const val PHDR_FILESZ_OFFSET = 32
    private const val SHDR_TYPE_OFFSET = 4
    private const val SHDR_FLAGS_OFFSET = 8
    private const val SHDR_OFFSET_OFFSET = 24
    private const val SHDR_SIZE_OFFSET = 32

    private const val PT_LOAD = 1
    private const val PT_DYNAMIC = 2
    private const val PT_INTERP = 3
    private const val SHT_NOBITS = 8
    private const val SHF_ALLOC = 0x2L
    private const val UINT16_MASK = 0xFFFF
    private const val PN_XNUM = 0xFFFF

    private const val STREAM_CHUNK_BYTES = 65_536
    private const val MAX_SECTION_BYTES = 16L * 1024L * 1024L
    private const val DIGEST_META_BUFFER_BYTES = 32
    private const val PHDR_META_HEADER_BYTES = 10
    private const val SEGMENT_META_HEADER_BYTES = 28
    private val DIGEST_DOMAIN = "SBOB-ELF64-V1\u0000".toByteArray(StandardCharsets.US_ASCII)

    class InspectedElf(
        val canonicalBinarySha256: String,
        val sectionBytes: ByteArray?,
    )

    private class Ehdr(
        val raw: ByteArray,
        val phoff: Long,
        val shoff: Long,
        val phentsize: Int,
        val phnum: Int,
        val shentsize: Int,
        val shnum: Int,
        val shstrndx: Int,
    )

    private data class Phdr(
        val type: Int,
        val offset: Long,
        val vaddr: Long,
        val filesz: Long,
    )

    private data class SegmentRange(
        val start: Long,
        val end: Long,
    )

    private data class Shdr(
        val nameOffset: Int,
        val type: Int,
        val flags: Long,
        val offset: Long,
        val size: Long,
    )

    fun inspect(
        path: Path,
        sectionName: String? = null,
    ): InspectedElf {
        if (!Files.isRegularFile(path)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Native binary is not a regular file: $path")
        }
        FileChannel.open(path, StandardOpenOption.READ).use { channel ->
            val fileSize = channel.size()
            val ehdr = readEhdr(channel, fileSize, path)
            val (phdrRaw, phdrs) = readProgramHeaders(channel, ehdr, fileSize, path)
            val digest = computeCanonicalDigest(channel, ehdr, phdrRaw, phdrs)
            val hashedRanges =
                buildList {
                    add(SegmentRange(ehdr.phoff, ehdr.phoff + ehdr.phnum.toLong() * ehdr.phentsize.toLong()))
                    for (phdr in phdrs) {
                        if (isHashedSegmentType(phdr.type) && phdr.filesz > 0L) {
                            add(SegmentRange(phdr.offset, phdr.offset + phdr.filesz))
                        }
                    }
                }
            val section =
                if (sectionName != null) {
                    readNonAllocSection(channel, ehdr, hashedRanges, fileSize, sectionName, path)
                } else {
                    null
                }
            return InspectedElf(canonicalBinarySha256 = digest, sectionBytes = section)
        }
    }

    /** Locates the file offset of [sectionName] for read/tamper tooling, or null if absent. */
    fun findSectionOffset(
        path: Path,
        sectionName: String,
    ): Long? {
        if (!Files.isRegularFile(path)) {
            return null
        }
        return FileChannel.open(path, StandardOpenOption.READ).use { channel ->
            findSectionOffsetInChannel(channel, path, sectionName)
        }
    }

    private fun findSectionOffsetInChannel(
        channel: FileChannel,
        path: Path,
        sectionName: String,
    ): Long? {
        val fileSize = channel.size()
        val ehdr = readEhdr(channel, fileSize, path)
        var found: Long? = null
        if (ehdr.shoff != 0L && ehdr.shnum != 0) {
            val table = readSectionTable(channel, ehdr, fileSize, path)
            val shstrtab = readShstrtab(channel, table, ehdr, fileSize, path)
            for (idx in 0 until ehdr.shnum) {
                val entry = parseShdr(table, idx * ehdr.shentsize)
                val name = resolveSectionName(shstrtab, entry.nameOffset, path)
                if (name == sectionName && entry.type != SHT_NOBITS && entry.size > 0L) {
                    requireBounds(entry.offset, entry.size, fileSize, "ELF section '$sectionName' in $path")
                    found = entry.offset
                    break
                }
            }
        }
        return found
    }

    private fun readEhdr(
        channel: FileChannel,
        fileSize: Long,
        path: Path,
    ): Ehdr {
        requireIntegrity(fileSize >= ELF_EHDR_SIZE) { "Truncated ELF64 file (< $ELF_EHDR_SIZE bytes): $path" }
        val raw = readExact(channel, 0L, ELF_EHDR_SIZE)
        requireIntegrity(
            raw[0] == MAGIC_0 && raw[1] == MAGIC_1 && raw[2] == MAGIC_2 && raw[MAGIC_OFFSET_3] == MAGIC_3,
        ) { "Not an ELF binary (invalid magic): $path" }
        requireIntegrity(raw[EI_CLASS_OFFSET] == ELFCLASS64 && raw[EI_DATA_OFFSET] == ELFDATA2LSB) {
            "Unsupported ELF binary (expected 64-bit little-endian ELF64): $path"
        }
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val phoff = buf.getLong(EHDR_PHOFF)
        val shoff = buf.getLong(EHDR_SHOFF)
        val phentsize = buf.getShort(EHDR_PHENTSIZE).toInt() and UINT16_MASK
        val phnum = buf.getShort(EHDR_PHNUM).toInt() and UINT16_MASK
        val shentsize = buf.getShort(EHDR_SHENTSIZE).toInt() and UINT16_MASK
        val shnum = buf.getShort(EHDR_SHNUM).toInt() and UINT16_MASK
        val shstrndx = buf.getShort(EHDR_SHSTRNDX).toInt() and UINT16_MASK
        requireIntegrity(phentsize >= ELF_PHDR_MIN_SIZE && phnum in 1 until PN_XNUM) {
            "Invalid ELF64 program header dimensions in $path"
        }
        requireIntegrity(phoff >= ELF_EHDR_SIZE) { "Invalid ELF64 e_phoff in $path" }
        requireBounds(phoff, phnum.toLong() * phentsize.toLong(), fileSize, "ELF64 program headers in $path")
        return Ehdr(raw, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx)
    }

    private fun readProgramHeaders(
        channel: FileChannel,
        ehdr: Ehdr,
        fileSize: Long,
        path: Path,
    ): Pair<ByteArray, List<Phdr>> {
        val totalBytesLong = ehdr.phnum.toLong() * ehdr.phentsize.toLong()
        requireIntegrity(totalBytesLong in 1L..MAX_PHDR_BYTES) {
            "ELF64 program header table size ($totalBytesLong bytes) exceeds limit ($MAX_PHDR_BYTES) in $path"
        }
        val totalBytes = totalBytesLong.toInt()
        val raw = readExact(channel, ehdr.phoff, totalBytes)
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val parsed = ArrayList<Phdr>(ehdr.phnum)
        var ptLoadCount = 0
        for (idx in 0 until ehdr.phnum) {
            val base = idx * ehdr.phentsize
            val type = buf.getInt(base)
            val offset = buf.getLong(base + PHDR_OFFSET_OFFSET)
            val vaddr = buf.getLong(base + PHDR_VADDR_OFFSET)
            val filesz = buf.getLong(base + PHDR_FILESZ_OFFSET)
            if (type == PT_LOAD) {
                ptLoadCount++
            }
            if (isHashedSegmentType(type)) {
                requireBounds(offset, filesz, fileSize, "ELF64 segment #$idx in $path")
            }
            parsed.add(Phdr(type, offset, vaddr, filesz))
        }
        requireIntegrity(ptLoadCount > 0) { "ELF64 binary contains zero PT_LOAD segments: $path" }
        return raw to parsed
    }

    private fun computeCanonicalDigest(
        channel: FileChannel,
        ehdr: Ehdr,
        phdrRaw: ByteArray,
        phdrs: List<Phdr>,
    ): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(DIGEST_DOMAIN)
        val maskedEhdr = ehdr.raw.copyOf()
        zeroRange(maskedEhdr, EHDR_SHOFF, EHDR_SHOFF_END)
        zeroRange(maskedEhdr, EHDR_SHENTSIZE, EHDR_SH_TRAILER_END)
        md.update(maskedEhdr)

        val metaBuf = ByteBuffer.allocate(DIGEST_META_BUFFER_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        metaBuf.putLong(ehdr.phnum.toLong())
        metaBuf.putShort(ehdr.phentsize.toShort())
        md.update(metaBuf.array(), 0, PHDR_META_HEADER_BYTES)
        md.update(phdrRaw)

        val chunk = ByteArray(STREAM_CHUNK_BYTES)
        for (phdr in phdrs) {
            if (!isHashedSegmentType(phdr.type)) {
                continue
            }
            metaBuf.clear()
            metaBuf.putInt(phdr.type)
            metaBuf.putLong(phdr.offset)
            metaBuf.putLong(phdr.vaddr)
            metaBuf.putLong(phdr.filesz)
            md.update(metaBuf.array(), 0, SEGMENT_META_HEADER_BYTES)
            hashSegmentBytes(channel, phdr.offset, phdr.filesz, chunk, md)
        }
        return encodeHex(md.digest())
    }

    private fun hashSegmentBytes(
        channel: FileChannel,
        startOffset: Long,
        length: Long,
        chunk: ByteArray,
        md: MessageDigest,
    ) {
        var remaining = length
        var pos = startOffset
        val byteBuf = ByteBuffer.wrap(chunk)
        while (remaining > 0L) {
            val toRead = minOf(remaining, chunk.size.toLong()).toInt()
            byteBuf.clear()
            byteBuf.limit(toRead)
            readFullyAt(channel, pos, byteBuf)
            maskSegmentHeaderFields(chunk, toRead, pos)
            md.update(chunk, 0, toRead)
            pos += toRead
            remaining -= toRead
        }
    }

    private fun maskSegmentHeaderFields(
        chunk: ByteArray,
        len: Int,
        fileOffset: Long,
    ) {
        maskFileRangeInChunk(chunk, len, fileOffset, EHDR_SHOFF, EHDR_SHOFF_END)
        maskFileRangeInChunk(chunk, len, fileOffset, EHDR_SHENTSIZE, EHDR_SH_TRAILER_END)
    }

    private fun maskFileRangeInChunk(
        chunk: ByteArray,
        len: Int,
        fileOffset: Long,
        maskStart: Int,
        maskEnd: Int,
    ) {
        val chunkEnd = fileOffset + len
        if (chunkEnd <= maskStart.toLong() || fileOffset >= maskEnd.toLong()) {
            return
        }
        val from = maxOf(0, (maskStart.toLong() - fileOffset).toInt())
        val until = minOf(len, (maskEnd.toLong() - fileOffset).toInt())
        for (idx in from until until) {
            chunk[idx] = 0
        }
    }

    private fun readNonAllocSection(
        channel: FileChannel,
        ehdr: Ehdr,
        loadRanges: List<SegmentRange>,
        fileSize: Long,
        sectionName: String,
        path: Path,
    ): ByteArray? {
        if (ehdr.shoff == 0L && ehdr.shnum == 0) {
            return null
        }
        requireIntegrity(ehdr.shoff >= ELF_EHDR_SIZE && ehdr.shnum in 1 until PN_XNUM) {
            "Inconsistent ELF64 section header table metadata in $path"
        }
        val table = readSectionTable(channel, ehdr, fileSize, path)
        val shstrtab = readShstrtab(channel, table, ehdr, fileSize, path)
        var found: ByteArray? = null
        for (idx in 0 until ehdr.shnum) {
            val shdr = parseShdr(table, idx * ehdr.shentsize)
            val name = resolveSectionName(shstrtab, shdr.nameOffset, path)
            if (name == sectionName) {
                requireIntegrity(found == null) { "Duplicate ELF64 section '$sectionName' in $path" }
                found = readValidatedSealSection(channel, shdr, loadRanges, fileSize, sectionName, path)
            }
        }
        return found
    }

    private fun readValidatedSealSection(
        channel: FileChannel,
        shdr: Shdr,
        loadRanges: List<SegmentRange>,
        fileSize: Long,
        sectionName: String,
        path: Path,
    ): ByteArray {
        requireIntegrity((shdr.flags and SHF_ALLOC) == 0L) {
            "ELF section '$sectionName' must be non-ALLOC in $path"
        }
        requireIntegrity(shdr.type != SHT_NOBITS && shdr.size in 1L..MAX_SECTION_BYTES) {
            "ELF section '$sectionName' has invalid type or size (${shdr.size}) in $path"
        }
        requireBounds(shdr.offset, shdr.size, fileSize, "ELF section '$sectionName' in $path")
        requireIntegrity(shdr.offset >= ELF_EHDR_SIZE) {
            "ELF section '$sectionName' overlaps ELF header in $path"
        }
        val shEnd = shdr.offset + shdr.size
        requireIntegrity(loadRanges.none { seg -> shdr.offset < seg.end && shEnd > seg.start }) {
            "ELF section '$sectionName' overlaps hashed ELF64 segment or program header table in $path"
        }
        return readExact(channel, shdr.offset, shdr.size.toInt())
    }

    private fun readSectionTable(
        channel: FileChannel,
        ehdr: Ehdr,
        fileSize: Long,
        path: Path,
    ): ByteArray {
        requireIntegrity(ehdr.shentsize >= ELF_SHDR_MIN_SIZE && ehdr.shnum in 1 until PN_XNUM) {
            "Invalid ELF64 section header table geometry in $path"
        }
        requireIntegrity(ehdr.shoff >= ELF_EHDR_SIZE) { "Invalid ELF64 e_shoff in $path" }
        val tableBytes = ehdr.shnum.toLong() * ehdr.shentsize.toLong()
        requireIntegrity(tableBytes <= MAX_SECTION_BYTES) { "ELF64 section table exceeds limit in $path" }
        requireBounds(ehdr.shoff, tableBytes, fileSize, "ELF64 section headers in $path")
        requireIntegrity(ehdr.shstrndx < ehdr.shnum) { "Invalid ELF64 e_shstrndx in $path" }
        return readExact(channel, ehdr.shoff, tableBytes.toInt())
    }

    private fun readShstrtab(
        channel: FileChannel,
        table: ByteArray,
        ehdr: Ehdr,
        fileSize: Long,
        path: Path,
    ): ByteArray {
        val shstrHdr = parseShdr(table, ehdr.shstrndx * ehdr.shentsize)
        requireIntegrity(shstrHdr.type != SHT_NOBITS && shstrHdr.size in 1L..MAX_SECTION_BYTES) {
            "Invalid ELF64 .shstrtab size/type in $path"
        }
        requireBounds(shstrHdr.offset, shstrHdr.size, fileSize, "ELF64 .shstrtab in $path")
        return readExact(channel, shstrHdr.offset, shstrHdr.size.toInt())
    }

    private fun parseShdr(
        table: ByteArray,
        base: Int,
    ): Shdr {
        val buf = ByteBuffer.wrap(table).order(ByteOrder.LITTLE_ENDIAN)
        return Shdr(
            nameOffset = buf.getInt(base),
            type = buf.getInt(base + SHDR_TYPE_OFFSET),
            flags = buf.getLong(base + SHDR_FLAGS_OFFSET),
            offset = buf.getLong(base + SHDR_OFFSET_OFFSET),
            size = buf.getLong(base + SHDR_SIZE_OFFSET),
        )
    }

    private fun resolveSectionName(
        shstrtab: ByteArray,
        nameOffset: Int,
        path: Path,
    ): String {
        requireIntegrity(nameOffset in shstrtab.indices) { "Out-of-bounds ELF section name offset $nameOffset in $path" }
        var end = nameOffset
        while (end < shstrtab.size && shstrtab[end] != 0.toByte()) {
            end++
        }
        requireIntegrity(end < shstrtab.size) { "Unterminated ELF section name in .shstrtab of $path" }
        return String(shstrtab, nameOffset, end - nameOffset, StandardCharsets.UTF_8)
    }

    private fun isHashedSegmentType(type: Int): Boolean = type == PT_LOAD || type == PT_DYNAMIC || type == PT_INTERP

    private fun requireBounds(
        offset: Long,
        size: Long,
        fileSize: Long,
        label: String,
    ) {
        requireIntegrity(offset >= 0L && size >= 0L && offset <= fileSize && size <= fileSize - offset) {
            "Out-of-bounds $label (offset=$offset, size=$size, fileSize=$fileSize)"
        }
    }

    private fun readExact(
        channel: FileChannel,
        offset: Long,
        length: Int,
    ): ByteArray {
        val out = ByteArray(length)
        readFullyAt(channel, offset, ByteBuffer.wrap(out))
        return out
    }

    private fun readFullyAt(
        channel: FileChannel,
        offset: Long,
        buf: ByteBuffer,
    ) {
        var pos = offset
        while (buf.hasRemaining()) {
            val read = channel.read(buf, pos)
            requireIntegrity(read > 0) { "Unexpected EOF reading ELF64 bytes at offset $pos" }
            pos += read
        }
    }

    private fun zeroRange(
        bytes: ByteArray,
        from: Int,
        until: Int,
    ) {
        for (idx in from until until) {
            bytes[idx] = 0
        }
    }

    private fun encodeHex(bytes: ByteArray): String = Sha256.encodeHex(bytes)

    private fun requireIntegrity(
        condition: Boolean,
        message: () -> String,
    ) {
        if (!condition) {
            throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message())
        }
    }
}
