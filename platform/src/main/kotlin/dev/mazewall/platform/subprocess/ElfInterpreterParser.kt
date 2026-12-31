package dev.mazewall.platform.subprocess

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/** Dynamic-linking status determined strictly by ELF64 `PT_INTERP` presence. */
@MazewallInternal
public sealed interface ElfLinkage {
    public data object Static : ElfLinkage

    public data class Dynamic(
        val rawInterpreter: String,
        val resolvedInterpreter: Path,
    ) : ElfLinkage
}

private data class ProgramHeaderTable(
    val offset: Long,
    val entrySize: Int,
    val count: Int,
)

/**
 * Pure-Kotlin ELF64 `PT_INTERP` inspector.
 *
 * Rejects `#!` shebang scripts and malformed binaries, distinguishes static PIE binaries
 * (`ET_DYN` with no `PT_INTERP`) cleanly from dynamically linked executables, and resolves
 * symlinked interpreters (such as `/lib64/ld-linux-x86-64.so.2`) via `toRealPath()`.
 */
@MazewallInternal
public object ElfInterpreterParser {
    private const val ELF_EHDR_SIZE = 64
    private const val ELF_PHDR_MIN_SIZE = 56
    private const val ELF_MAGIC_0 = 0x7F.toByte()
    private const val ELF_MAGIC_1 = 'E'.code.toByte()
    private const val ELF_MAGIC_2 = 'L'.code.toByte()
    private const val ELF_MAGIC_3 = 'F'.code.toByte()
    private const val EI_CLASS_OFFSET = 4
    private const val EI_DATA_OFFSET = 5
    private const val ELFCLASS64 = 2.toByte()
    private const val ELFDATA2LSB = 1.toByte()
    private const val E_PHOFF_OFFSET = 32
    private const val E_PHENTSIZE_OFFSET = 54
    private const val E_PHNUM_OFFSET = 56
    private const val P_OFFSET_OFFSET = 8
    private const val P_FILESZ_OFFSET = 32
    private const val PT_INTERP = 3
    private const val MAX_PHNUM = 4096
    private const val MAX_INTERP_BYTES = 4096L
    private const val MIN_INTERP_BYTES = 2L
    private const val UNSIGNED_SHORT_MASK = 0xFFFF
    private const val HASH_BYTE = '#'.code.toByte()
    private const val BANG_BYTE = '!'.code.toByte()

    public fun parse(
        executable: Path,
        resolveRealPath: (Path) -> Path = { it.toRealPath() },
    ): ElfLinkage {
        require(Files.isRegularFile(executable)) {
            "Executable is not a regular file: $executable"
        }
        FileChannel.open(executable, StandardOpenOption.READ).use { channel ->
            val fileSize = channel.size()
            val table = readAndValidateHeader(executable, channel, fileSize)
            val interpPath = findInterpreterString(executable, channel, fileSize, table)
                ?: return ElfLinkage.Static
            return ElfLinkage.Dynamic(interpPath, resolveInterpreter(executable, interpPath, resolveRealPath))
        }
    }

    private fun readAndValidateHeader(
        executable: Path,
        channel: FileChannel,
        fileSize: Long,
    ): ProgramHeaderTable {
        require(fileSize >= ELF_EHDR_SIZE) {
            readTinyShebangError(executable, channel, fileSize)
        }
        val header = readExactBuffer(channel, 0L, ELF_EHDR_SIZE, executable, "ELF64 header")
        val magic0 = header.get(0)
        val magic1 = header.get(1)
        require(!(magic0 == HASH_BYTE && magic1 == BANG_BYTE)) {
            "Shebang scripts (#!) are not supported directly; specify the interpreter binary explicitly: $executable"
        }
        val hasMagic = magic0 == ELF_MAGIC_0 &&
            magic1 == ELF_MAGIC_1 &&
            header.get(2) == ELF_MAGIC_2 &&
            header.get(3) == ELF_MAGIC_3
        require(hasMagic) { "Not an ELF binary: $executable" }
        require(header.get(EI_CLASS_OFFSET) == ELFCLASS64) { "Only ELF64 binaries are supported: $executable" }
        require(header.get(EI_DATA_OFFSET) == ELFDATA2LSB) { "Only little-endian ELF64 binaries are supported: $executable" }

        val phoff = header.getLong(E_PHOFF_OFFSET)
        val phentsize = header.getShort(E_PHENTSIZE_OFFSET).toInt() and UNSIGNED_SHORT_MASK
        val phnum = header.getShort(E_PHNUM_OFFSET).toInt() and UNSIGNED_SHORT_MASK
        require(phnum in 1..MAX_PHNUM && phentsize >= ELF_PHDR_MIN_SIZE && phoff >= ELF_EHDR_SIZE) {
            "Malformed ELF64 program header table metadata in $executable"
        }
        val tableBytes = safeMultiply(phnum.toLong(), phentsize.toLong(), executable, "program header table size")
        val tableEnd = safeAdd(phoff, tableBytes, executable, "program header table bounds")
        require(tableEnd <= fileSize) { "Truncated ELF64 program header table in $executable" }
        return ProgramHeaderTable(phoff, phentsize, phnum)
    }

    private fun readTinyShebangError(
        executable: Path,
        channel: FileChannel,
        fileSize: Long,
    ): String {
        if (fileSize >= 2L) {
            val prefix = ByteBuffer.allocate(2)
            readFully(channel, prefix, 0L, executable, "prefix")
            if (prefix.get(0) == HASH_BYTE && prefix.get(1) == BANG_BYTE) {
                return "Shebang scripts (#!) are not supported directly; specify the interpreter binary explicitly: $executable"
            }
        }
        return "File too small to be an ELF64 binary ($fileSize bytes): $executable"
    }

    private fun findInterpreterString(
        executable: Path,
        channel: FileChannel,
        fileSize: Long,
        table: ProgramHeaderTable,
    ): String? {
        var found: String? = null
        val phdr = ByteBuffer.allocate(table.entrySize).order(ByteOrder.LITTLE_ENDIAN)
        for (index in 0 until table.count) {
            val entryOffset = safeAdd(table.offset, index.toLong() * table.entrySize, executable, "program header offset")
            readFully(channel, phdr, entryOffset, executable, "ELF64 program header")
            if (phdr.getInt(0) != PT_INTERP) continue
            require(found == null) { "Multiple PT_INTERP program headers in $executable" }
            val pOffset = phdr.getLong(P_OFFSET_OFFSET)
            val pFilesz = phdr.getLong(P_FILESZ_OFFSET)
            found = readInterpSegment(executable, channel, fileSize, pOffset, pFilesz)
        }
        return found
    }

    private fun readInterpSegment(
        executable: Path,
        channel: FileChannel,
        fileSize: Long,
        pOffset: Long,
        pFilesz: Long,
    ): String {
        require(pOffset >= 0L && pFilesz in MIN_INTERP_BYTES..MAX_INTERP_BYTES) {
            "Invalid PT_INTERP bounds (offset=$pOffset, size=$pFilesz) in $executable"
        }
        val segmentEnd = safeAdd(pOffset, pFilesz, executable, "PT_INTERP bounds")
        require(segmentEnd <= fileSize) { "Truncated PT_INTERP segment in $executable" }
        val bytes = ByteArray(pFilesz.toInt())
        readFully(channel, ByteBuffer.wrap(bytes), pOffset, executable, "PT_INTERP")
        require(bytes.last() == 0.toByte()) { "PT_INTERP is not NUL-terminated in $executable" }
        val rawPath = String(bytes, 0, bytes.size - 1, StandardCharsets.UTF_8)
        require(rawPath.isNotEmpty() && '\u0000' !in rawPath && rawPath.startsWith("/")) {
            "Malformed PT_INTERP path '$rawPath' in $executable"
        }
        return rawPath
    }

    private fun resolveInterpreter(
        executable: Path,
        rawPath: String,
        resolveRealPath: (Path) -> Path,
    ): Path =
        try {
            resolveRealPath(Path.of(rawPath))
        } catch (failure: IOException) {
            throw IllegalArgumentException(
                "Failed to resolve PT_INTERP '$rawPath' for $executable",
                failure,
            )
        } catch (failure: InvalidPathException) {
            throw IllegalArgumentException(
                "Invalid PT_INTERP '$rawPath' for $executable",
                failure,
            )
        }

    private fun readExactBuffer(
        channel: FileChannel,
        position: Long,
        size: Int,
        executable: Path,
        label: String,
    ): ByteBuffer =
        ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).also { buffer ->
            readFully(channel, buffer, position, executable, label)
        }

    private fun readFully(
        channel: FileChannel,
        buffer: ByteBuffer,
        position: Long,
        executable: Path,
        label: String,
    ) {
        buffer.clear()
        var cursor = position
        while (buffer.hasRemaining()) {
            val read = channel.read(buffer, cursor)
            require(read > 0) { "Unexpected EOF reading $label from $executable" }
            cursor += read
        }
        buffer.flip()
    }

    private fun safeAdd(
        a: Long,
        b: Long,
        executable: Path,
        label: String,
    ): Long =
        try {
            Math.addExact(a, b)
        } catch (overflow: ArithmeticException) {
            throw IllegalArgumentException("Integer overflow in $label for $executable", overflow)
        }

    private fun safeMultiply(
        a: Long,
        b: Long,
        executable: Path,
        label: String,
    ): Long =
        try {
            Math.multiplyExact(a, b)
        } catch (overflow: ArithmeticException) {
            throw IllegalArgumentException("Integer overflow in $label for $executable", overflow)
        }
}
