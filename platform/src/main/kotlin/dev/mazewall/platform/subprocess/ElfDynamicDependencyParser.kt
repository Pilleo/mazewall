package dev.mazewall.platform.subprocess

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.Locale

/** Parsed ELF64 dynamic dependency and interpreter metadata read directly from `PT_DYNAMIC`, `DT_STRTAB`, and `PT_INTERP`. */
@MazewallInternal
public data class ElfDynamicDependencies(
    public val machine: Int,
    public val elfType: Int,
    public val isLittleEndian: Boolean,
    public val soname: String?,
    public val needed: Set<String>,
    public val interpreter: String? = null,
)

/**
 * Pure-Kotlin ELF64 `PT_DYNAMIC` -> `DT_STRTAB` + `DT_NEEDED` parser.
 *
 * Rejects symlinks, non-regular files, truncated/corrupt headers, unknown endianness,
 * unexpected target architecture, unmapped `DT_STRTAB` ranges, unterminated strings,
 * and excessive table counts fail-closed with zero external tools or dependencies.
 */
@MazewallInternal
public object ElfDynamicDependencyParser {
    public const val ET_EXEC: Int = 2
    public const val ET_DYN: Int = 3
    public const val EM_X86_64: Int = 62
    public const val EM_AARCH64: Int = 183

    private const val ELF_EHDR_SIZE = 64
    private const val ELF64_PHDR_SIZE = 56
    private const val ELF_DYN_ENTRY_SIZE = 16
    private const val ELF_MAGIC_0 = 0x7F.toByte()
    private const val ELF_MAGIC_1 = 'E'.code.toByte()
    private const val ELF_MAGIC_2 = 'L'.code.toByte()
    private const val ELF_MAGIC_3 = 'F'.code.toByte()
    private const val EI_CLASS_OFFSET = 4
    private const val EI_DATA_OFFSET = 5
    private const val ELFCLASS64 = 2.toByte()
    private const val ELFDATA2LSB = 1.toByte()
    private const val ELFDATA2MSB = 2.toByte()

    private const val E_TYPE_OFFSET = 16
    private const val E_MACHINE_OFFSET = 18
    private const val E_PHOFF_OFFSET = 32
    private const val E_PHENTSIZE_OFFSET = 54
    private const val E_PHNUM_OFFSET = 56

    private const val P_TYPE_OFFSET = 0
    private const val P_OFFSET_OFFSET = 8
    private const val P_VADDR_OFFSET = 16
    private const val P_FILESZ_OFFSET = 32
    private const val P_MEMSZ_OFFSET = 40

    private const val PT_LOAD = 1
    private const val PT_DYNAMIC = 2
    private const val PT_INTERP = 3

    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_STRSZ = 10L
    private const val DT_SONAME = 14L
    private const val DT_RPATH = 15L
    private const val DT_RUNPATH = 29L
    private const val DT_DEPAUDIT = 0x6ffffef8L
    private const val DT_AUDIT = 0x6ffffef9L
    private const val DT_CONFIG = 0x6ffffefaL
    private const val DT_AUXILIARY = 0x7ffffffdL
    private const val DT_FILTER = 0x7fffffffL
    private val FORBIDDEN_DYNAMIC_TAGS: Map<Long, String> =
        mapOf(
            DT_RPATH to "DT_RPATH",
            DT_RUNPATH to "DT_RUNPATH",
            DT_FILTER to "DT_FILTER",
            DT_AUXILIARY to "DT_AUXILIARY",
            DT_AUDIT to "DT_AUDIT",
            DT_DEPAUDIT to "DT_DEPAUDIT",
            DT_CONFIG to "DT_CONFIG",
        )

    private const val MAX_PHNUM = 4096
    private const val MAX_DYNAMIC_ENTRIES = 65_536L
    private const val MAX_STRTAB_BYTES = 16L * 1024L * 1024L
    private const val MAX_DEPENDENCY_NAME_BYTES = 4096
    private const val MAX_INTERP_BYTES = 4096L
    private const val MIN_INTERP_BYTES = 2L
    private const val UNSIGNED_SHORT_MASK = 0xFFFF
    private const val HEX_RADIX = 16
    private const val MIN_PRINTABLE_ASCII = 0x20
    private const val MAX_PRINTABLE_ASCII = 0x7E

    private data class LoadSegment(
        val vaddr: Long,
        val fileOffset: Long,
        val fileSize: Long,
        val memSize: Long,
    )

    private data class DynamicSection(
        val vaddr: Long,
        val fileOffset: Long,
        val fileSize: Long,
        val memSize: Long,
    )

    private data class InterpSection(
        val fileOffset: Long,
        val fileSize: Long,
    )

    private data class ProgramHeaders(
        val loadSegments: List<LoadSegment>,
        val dynamic: DynamicSection?,
        val interp: InterpSection?,
    )

    private data class ParsedHeader(
        val order: ByteOrder,
        val isLittleEndian: Boolean,
        val elfType: Int,
        val machine: Int,
        val phoff: Long,
        val phentsize: Int,
        val phnum: Int,
    )

    /** Returns the ELF64 `e_machine` constant matching the current JVM host architecture. */
    public fun hostMachine(): Int {
        val arch = System.getProperty("os.arch").orEmpty().lowercase(Locale.ROOT)
        return when (arch) {
            "amd64", "x86_64" -> EM_X86_64
            "aarch64", "arm64" -> EM_AARCH64
            else -> throw IllegalArgumentException("Unsupported host architecture for ELF64 verification: $arch")
        }
    }

    /**
     * Parses ELF64 `DT_NEEDED` and `DT_SONAME` entries from [elfFile].
     *
     * @param elfFile regular non-symlink ELF64 file to inspect.
     * @param expectedMachine expected `e_machine` value (defaults to [hostMachine]).
     * @param allowedTypes accepted `e_type` values (defaults to `ET_DYN` and `ET_EXEC`).
     * @param displayPath caller-facing path reported in verification error messages (defaults to [elfFile]).
     */
    public fun parse(
        elfFile: Path,
        expectedMachine: Int = hostMachine(),
        allowedTypes: Set<Int> = setOf(ET_DYN, ET_EXEC),
        displayPath: Path = elfFile,
    ): ElfDynamicDependencies {
        require(!Files.isSymbolicLink(elfFile)) { "Refusing symlink ELF binary: $displayPath" }
        require(Files.isRegularFile(elfFile, NOFOLLOW_LINKS)) { "ELF path is not a regular file: $displayPath" }
        FileChannel.open(elfFile, StandardOpenOption.READ, NOFOLLOW_LINKS).use { channel ->
            val fileSize = channel.size()
            val header = readAndValidateHeader(displayPath, channel, fileSize, expectedMachine, allowedTypes)
            val headers = readProgramHeaders(displayPath, channel, fileSize, header)
            val interpreter = headers.interp?.let { readInterpreter(displayPath, channel, it) }
            val dynamic = headers.dynamic
            if (dynamic == null) {
                return ElfDynamicDependencies(
                    machine = header.machine,
                    elfType = header.elfType,
                    isLittleEndian = header.isLittleEndian,
                    soname = null,
                    needed = emptySet(),
                    interpreter = interpreter,
                )
            }
            return parseDynamicSection(displayPath, channel, fileSize, header, headers.loadSegments, dynamic, interpreter)
        }
    }

    /** Verifies every `DT_NEEDED` dependency recorded in [dependencies] is in [allowedDependencies]. */
    public fun verifyAllowedDependencies(
        elfFile: Path,
        dependencies: ElfDynamicDependencies,
        allowedDependencies: Set<String>,
    ) {
        val unlisted = dependencies.needed.filterNot { it in allowedDependencies }.sorted()
        require(unlisted.isEmpty()) {
            "ELF binary $elfFile declares unlisted DT_NEEDED dependencies: ${unlisted.joinToString()}"
        }
    }

    private fun readAndValidateHeader(
        elfFile: Path,
        channel: FileChannel,
        fileSize: Long,
        expectedMachine: Int,
        allowedTypes: Set<Int>,
    ): ParsedHeader {
        require(fileSize >= ELF_EHDR_SIZE) { "Truncated ELF64 header ($fileSize bytes): $elfFile" }
        val buf = readExact(channel, 0L, ELF_EHDR_SIZE, elfFile, "ELF64 header")
        val hasMagic =
            buf.get(0) == ELF_MAGIC_0 &&
                buf.get(1) == ELF_MAGIC_1 &&
                buf.get(2) == ELF_MAGIC_2 &&
                buf.get(3) == ELF_MAGIC_3
        require(hasMagic) { "Not an ELF binary: $elfFile" }
        require(buf.get(EI_CLASS_OFFSET) == ELFCLASS64) { "Only ELF64 binaries are supported: $elfFile" }
        val dataEncoding = buf.get(EI_DATA_OFFSET)
        val (order, isLittleEndian) =
            when (dataEncoding) {
                ELFDATA2LSB -> ByteOrder.LITTLE_ENDIAN to true
                ELFDATA2MSB -> ByteOrder.BIG_ENDIAN to false
                else -> throw IllegalArgumentException("Unsupported ELF64 data encoding ($dataEncoding): $elfFile")
            }
        buf.order(order)
        val elfType = buf.getShort(E_TYPE_OFFSET).toInt() and UNSIGNED_SHORT_MASK
        val machine = buf.getShort(E_MACHINE_OFFSET).toInt() and UNSIGNED_SHORT_MASK
        require(elfType in allowedTypes) {
            "Unexpected ELF64 e_type=$elfType (expected one of $allowedTypes): $elfFile"
        }
        require(machine == expectedMachine) {
            "ELF64 architecture mismatch for $elfFile: expected e_machine=$expectedMachine, got $machine"
        }
        val phoff = buf.getLong(E_PHOFF_OFFSET)
        val phentsize = buf.getShort(E_PHENTSIZE_OFFSET).toInt() and UNSIGNED_SHORT_MASK
        val phnum = buf.getShort(E_PHNUM_OFFSET).toInt() and UNSIGNED_SHORT_MASK
        require(phnum in 1..MAX_PHNUM) { "Invalid ELF64 program header count ($phnum): $elfFile" }
        require(phentsize == ELF64_PHDR_SIZE) {
            "Invalid ELF64 program header entry size ($phentsize, expected $ELF64_PHDR_SIZE): $elfFile"
        }
        val tableBytes = multiplyExact(phentsize.toLong(), phnum.toLong(), elfFile, "program header table size")
        requireRangeInFile(phoff, tableBytes, fileSize, elfFile, "program header table")
        return ParsedHeader(order, isLittleEndian, elfType, machine, phoff, phentsize, phnum)
    }

    private fun readProgramHeaders(
        elfFile: Path,
        channel: FileChannel,
        fileSize: Long,
        header: ParsedHeader,
    ): ProgramHeaders {
        val tableBytes = header.phentsize.toLong() * header.phnum.toLong()
        require(tableBytes <= Int.MAX_VALUE.toLong()) { "Program header table exceeds buffer limit: $elfFile" }
        val buf = readExact(channel, header.phoff, tableBytes.toInt(), elfFile, "program header table").order(header.order)
        val loadSegments = ArrayList<LoadSegment>()
        var dynamicSection: DynamicSection? = null
        var interpSection: InterpSection? = null
        for (i in 0 until header.phnum) {
            val base = i * header.phentsize
            val type = buf.getInt(base + P_TYPE_OFFSET)
            val offset = buf.getLong(base + P_OFFSET_OFFSET)
            val vaddr = buf.getLong(base + P_VADDR_OFFSET)
            val filesz = buf.getLong(base + P_FILESZ_OFFSET)
            val memsz = buf.getLong(base + P_MEMSZ_OFFSET)
            when (type) {
                PT_LOAD -> parseLoadSegment(elfFile, fileSize, i, offset, vaddr, filesz, memsz)?.let(loadSegments::add)
                PT_DYNAMIC -> {
                    require(dynamicSection == null) { "Multiple PT_DYNAMIC segments in ELF64 binary: $elfFile" }
                    dynamicSection = parseDynamicSegment(elfFile, fileSize, offset, vaddr, filesz, memsz)
                }
                PT_INTERP -> {
                    require(interpSection == null) { "Multiple PT_INTERP segments in ELF64 binary: $elfFile" }
                    interpSection = parseInterpSegment(elfFile, fileSize, offset, filesz, memsz)
                }
            }
        }
        if (dynamicSection != null) {
            val mappedOffset =
                mapVaddrToFileOffset(
                    elfFile = elfFile,
                    loadSegments = loadSegments,
                    vaddr = dynamicSection.vaddr,
                    size = dynamicSection.fileSize,
                    label = "PT_DYNAMIC",
                )
            require(mappedOffset == dynamicSection.fileOffset) {
                "PT_DYNAMIC p_offset (${dynamicSection.fileOffset}) does not match PT_LOAD mapping for " +
                    "p_vaddr=0x${dynamicSection.vaddr.toString(HEX_RADIX)} ($mappedOffset): $elfFile"
            }
        }
        return ProgramHeaders(loadSegments, dynamicSection, interpSection)
    }

    private fun parseLoadSegment(
        elfFile: Path,
        fileSize: Long,
        index: Int,
        offset: Long,
        vaddr: Long,
        filesz: Long,
        memsz: Long,
    ): LoadSegment? {
        require(filesz >= 0L && memsz >= 0L && memsz >= filesz) {
            "Invalid PT_LOAD[$index] sizes (p_filesz=$filesz, p_memsz=$memsz): $elfFile"
        }
        if (filesz == 0L) return null
        requireRangeInFile(offset, filesz, fileSize, elfFile, "PT_LOAD[$index]")
        return LoadSegment(vaddr, offset, filesz, memsz)
    }

    private fun parseDynamicSegment(
        elfFile: Path,
        fileSize: Long,
        offset: Long,
        vaddr: Long,
        filesz: Long,
        memsz: Long,
    ): DynamicSection {
        require(filesz == memsz) {
            "PT_DYNAMIC p_filesz ($filesz) does not match p_memsz ($memsz): $elfFile"
        }
        requireRangeInFile(offset, filesz, fileSize, elfFile, "PT_DYNAMIC")
        require(filesz > 0L && filesz % ELF_DYN_ENTRY_SIZE.toLong() == 0L) {
            "Misaligned or empty PT_DYNAMIC segment size ($filesz): $elfFile"
        }
        return DynamicSection(vaddr, offset, filesz, memsz)
    }

    private fun parseInterpSegment(
        elfFile: Path,
        fileSize: Long,
        offset: Long,
        filesz: Long,
        memsz: Long,
    ): InterpSection {
        require(filesz in MIN_INTERP_BYTES..MAX_INTERP_BYTES) {
            "Invalid PT_INTERP p_filesz ($filesz): $elfFile"
        }
        require(filesz == memsz) {
            "PT_INTERP p_filesz ($filesz) does not match p_memsz ($memsz): $elfFile"
        }
        requireRangeInFile(offset, filesz, fileSize, elfFile, "PT_INTERP")
        return InterpSection(offset, filesz)
    }

    private fun readInterpreter(
        elfFile: Path,
        channel: FileChannel,
        interp: InterpSection,
    ): String {
        val buf = readExact(channel, interp.fileOffset, interp.fileSize.toInt(), elfFile, "PT_INTERP")
        val limit = buf.limit()
        require(limit >= MIN_INTERP_BYTES.toInt() && buf.get(limit - 1) == 0.toByte()) {
            "PT_INTERP must be a non-empty NUL-terminated string: $elfFile"
        }
        val stringLen = limit - 1
        val bytes = ByteArray(stringLen)
        for (i in 0 until stringLen) {
            val raw = buf.get(i)
            val b = raw.toInt() and 0xFF
            require(b != 0) {
                "PT_INTERP p_filesz ($limit) does not match NUL-terminated string length (${i + 1}): $elfFile"
            }
            require(b in MIN_PRINTABLE_ASCII..MAX_PRINTABLE_ASCII) {
                "PT_INTERP contains non-printable ASCII byte 0x${b.toString(HEX_RADIX)}: $elfFile"
            }
            bytes[i] = raw
        }
        return String(bytes, Charsets.US_ASCII)
    }

    private fun parseDynamicSection(
        elfFile: Path,
        channel: FileChannel,
        fileSize: Long,
        header: ParsedHeader,
        loadSegments: List<LoadSegment>,
        dynamic: DynamicSection,
        interpreter: String?,
    ): ElfDynamicDependencies {
        val entryCount = dynamic.fileSize / ELF_DYN_ENTRY_SIZE.toLong()
        require(entryCount in 1..MAX_DYNAMIC_ENTRIES) { "Invalid PT_DYNAMIC entry count ($entryCount): $elfFile" }
        val buf = readExact(channel, dynamic.fileOffset, dynamic.fileSize.toInt(), elfFile, "PT_DYNAMIC").order(header.order)
        val neededOffsets = ArrayList<Long>()
        var strtabVaddr: Long? = null
        var strtabSize: Long? = null
        var sonameOffset: Long? = null
        var sawNull = false

        var pos = 0
        while (pos < buf.limit()) {
            val tag = buf.getLong(pos)
            val value = buf.getLong(pos + 8)
            pos += ELF_DYN_ENTRY_SIZE
            FORBIDDEN_DYNAMIC_TAGS[tag]?.let { name ->
                throw IllegalArgumentException("ELF binary $elfFile declares forbidden $name dynamic tag")
            }
            when (tag) {
                DT_NULL -> {
                    sawNull = true
                    break
                }
                DT_NEEDED -> neededOffsets.add(value)
                DT_STRTAB -> strtabVaddr = value
                DT_STRSZ -> strtabSize = value
                DT_SONAME -> sonameOffset = value
            }
        }
        require(sawNull) { "PT_DYNAMIC missing DT_NULL terminator: $elfFile" }

        if (neededOffsets.isEmpty() && sonameOffset == null) {
            return ElfDynamicDependencies(header.machine, header.elfType, header.isLittleEndian, null, emptySet(), interpreter)
        }
        val vaddr = requireNotNull(strtabVaddr) { "PT_DYNAMIC missing DT_STRTAB: $elfFile" }
        val strsz = requireNotNull(strtabSize) { "PT_DYNAMIC missing DT_STRSZ: $elfFile" }
        require(strsz in 1..MAX_STRTAB_BYTES) { "Invalid DT_STRSZ ($strsz): $elfFile" }
        val strtabFileOffset = mapVaddrToFileOffset(elfFile, loadSegments, vaddr, strsz, "DT_STRTAB")
        requireRangeInFile(strtabFileOffset, strsz, fileSize, elfFile, "DT_STRTAB")
        val strtab = readExact(channel, strtabFileOffset, strsz.toInt(), elfFile, "DT_STRTAB")
        val soname = sonameOffset?.let { readBoundedCString(elfFile, strtab, it, "DT_SONAME") }
        val needed = neededOffsets.mapTo(LinkedHashSet()) { readBoundedCString(elfFile, strtab, it, "DT_NEEDED") }
        return ElfDynamicDependencies(header.machine, header.elfType, header.isLittleEndian, soname, needed, interpreter)
    }

    private fun mapVaddrToFileOffset(
        elfFile: Path,
        loadSegments: List<LoadSegment>,
        vaddr: Long,
        size: Long,
        label: String,
    ): Long {
        var matched: Long? = null
        for (segment in loadSegments) {
            if (java.lang.Long.compareUnsigned(vaddr, segment.vaddr) >= 0) {
                val rel = vaddr - segment.vaddr
                if (size <= segment.fileSize && java.lang.Long.compareUnsigned(rel, segment.fileSize - size) <= 0) {
                    val fileOffset = addExact(segment.fileOffset, rel, elfFile, "$label file offset")
                    require(matched == null) {
                        "Ambiguous overlapping PT_LOAD segments cover $label range " +
                            "(vaddr=0x${vaddr.toString(HEX_RADIX)}, size=$size): $elfFile"
                    }
                    matched = fileOffset
                }
            }
        }
        return requireNotNull(matched) {
            "$label range (vaddr=0x${vaddr.toString(HEX_RADIX)}, size=$size) is not covered by PT_LOAD: $elfFile"
        }
    }

    private fun readBoundedCString(
        elfFile: Path,
        strtab: ByteBuffer,
        offset: Long,
        label: String,
    ): String {
        val limit = strtab.limit()
        require(offset >= 0L && offset < limit.toLong()) { "$label offset ($offset) out of DT_STRTAB bounds (0..<$limit): $elfFile" }
        val start = offset.toInt()
        var end = start
        while (end < limit && strtab.get(end) != 0.toByte()) {
            val b = strtab.get(end).toInt() and 0xFF
            require(b in MIN_PRINTABLE_ASCII..MAX_PRINTABLE_ASCII) { "$label contains non-printable ASCII byte 0x${b.toString(HEX_RADIX)}: $elfFile" }
            require(end - start < MAX_DEPENDENCY_NAME_BYTES) { "$label exceeds max length: $elfFile" }
            end++
        }
        require(end < limit) { "Unterminated $label string in DT_STRTAB: $elfFile" }
        require(end > start) { "Empty $label string in DT_STRTAB: $elfFile" }
        val bytes = ByteArray(end - start)
        for (i in bytes.indices) {
            bytes[i] = strtab.get(start + i)
        }
        return String(bytes, Charsets.US_ASCII)
    }

    private fun readExact(
        channel: FileChannel,
        offset: Long,
        length: Int,
        elfFile: Path,
        label: String,
    ): ByteBuffer {
        val buf = ByteBuffer.allocate(length)
        var pos = offset
        while (buf.hasRemaining()) {
            val read = channel.read(buf, pos)
            require(read > 0) { "Truncated $label at offset $pos: $elfFile" }
            pos += read.toLong()
        }
        buf.flip()
        return buf
    }

    private fun requireRangeInFile(
        offset: Long,
        length: Long,
        fileSize: Long,
        elfFile: Path,
        label: String,
    ) {
        require(offset >= 0L && length >= 0L) { "Negative $label bounds (offset=$offset, length=$length): $elfFile" }
        require(offset <= fileSize - length) {
            "Truncated ELF64 $label (offset=$offset, length=$length, fileSize=$fileSize): $elfFile"
        }
    }

    private fun multiplyExact(
        a: Long,
        b: Long,
        elfFile: Path,
        label: String,
    ): Long =
        try {
            Math.multiplyExact(a, b)
        } catch (_: ArithmeticException) {
            throw IllegalArgumentException("Overflow computing $label: $elfFile")
        }

    private fun addExact(
        a: Long,
        b: Long,
        elfFile: Path,
        label: String,
    ): Long =
        try {
            Math.addExact(a, b)
        } catch (_: ArithmeticException) {
            throw IllegalArgumentException("Overflow computing $label: $elfFile")
        }
}
