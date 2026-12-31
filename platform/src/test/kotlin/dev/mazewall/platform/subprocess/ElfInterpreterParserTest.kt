package dev.mazewall.platform.subprocess

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class ElfInterpreterParserTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `real host dynamically linked binary parses PT_INTERP and resolves real path`() {
        val candidate = listOf(Path.of("/bin/sh"), Path.of("/usr/bin/env")).first(Files::exists)
        val linkage = ElfInterpreterParser.parse(candidate)
        assertTrue(linkage is ElfLinkage.Dynamic, "Expected dynamic linkage for $candidate")
        val dynamic = linkage as ElfLinkage.Dynamic
        assertTrue(dynamic.rawInterpreter.startsWith("/"))
        assertTrue(Files.exists(dynamic.resolvedInterpreter))
        assertEquals(dynamic.resolvedInterpreter.toRealPath(), dynamic.resolvedInterpreter)
    }

    @Test
    fun `static ET_EXEC ELF64 without PT_INTERP returns Static`() {
        val binary = tempDir.resolve("static-exec")
        writeSyntheticElf64(binary, eType = 2, phdrs = listOf(PhdrSpec(type = 1, data = byteArrayOf(1, 2, 3, 4))))
        assertEquals(ElfLinkage.Static, ElfInterpreterParser.parse(binary))
    }

    @Test
    fun `static PIE ET_DYN ELF64 without PT_INTERP returns Static`() {
        val binary = tempDir.resolve("static-pie")
        writeSyntheticElf64(binary, eType = 3, phdrs = listOf(PhdrSpec(type = 1, data = byteArrayOf(1, 2, 3, 4))))
        assertEquals(ElfLinkage.Static, ElfInterpreterParser.parse(binary))
    }

    @Test
    fun `dynamic ELF64 resolves symlinked PT_INTERP target`() {
        val realLoader = Files.createFile(tempDir.resolve("ld-real.so"))
        val symlinkLoader = Files.createSymbolicLink(tempDir.resolve("ld-link.so"), realLoader)
        val binary = tempDir.resolve("dyn-symlink")
        val interpBytes = (symlinkLoader.toString() + "\u0000").toByteArray(StandardCharsets.UTF_8)
        writeSyntheticElf64(binary, eType = 3, phdrs = listOf(PhdrSpec(type = 3, data = interpBytes)))

        val linkage = ElfInterpreterParser.parse(binary) as ElfLinkage.Dynamic
        assertEquals(symlinkLoader.toString(), linkage.rawInterpreter)
        assertEquals(realLoader.toRealPath(), linkage.resolvedInterpreter)
    }

    @Test
    fun `shebang scripts fail closed both tiny and large`() {
        val tinyShebang = Files.writeString(tempDir.resolve("tiny.sh"), "#!/bin/sh\necho hi\n")
        val tinyEx = assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(tinyShebang) }
        assertTrue(tinyEx.message!!.contains("Shebang scripts"))

        val largeShebang = Files.writeString(
            tempDir.resolve("large.sh"),
            "#!/bin/sh\n" + "# padding\n".repeat(12),
        )
        val largeEx = assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(largeShebang) }
        assertTrue(largeEx.message!!.contains("Shebang scripts"))
    }

    @Test
    fun `non-regular non-elf elf32 big-endian and tiny files fail closed`() {
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(tempDir) }

        val tiny = Files.write(tempDir.resolve("tiny"), ByteArray(10))
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(tiny) }

        val notElf = Files.write(tempDir.resolve("not-elf"), ByteArray(64) { 0x41 })
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(notElf) }

        val elf32 = rawElf64HeaderBytes(eType = 2, phoff = 64L, phentsize = 56, phnum = 1).apply {
            this[4] = 1 // ELFCLASS32
        }
        val elf32File = Files.write(tempDir.resolve("elf32"), elf32 + ByteArray(56))
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(elf32File) }

        val bigEndian = rawElf64HeaderBytes(eType = 2, phoff = 64L, phentsize = 56, phnum = 1).apply {
            this[5] = 2 // ELFDATA2MSB
        }
        val beFile = Files.write(tempDir.resolve("be"), bigEndian + ByteArray(56))
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(beFile) }
    }

    @Test
    fun `malformed program header table and PT_INTERP bounds fail closed`() {
        val zeroPhnum = Files.write(
            tempDir.resolve("zero-phnum"),
            rawElf64HeaderBytes(eType = 2, phoff = 64L, phentsize = 56, phnum = 0),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(zeroPhnum) }

        val truncatedTable = Files.write(
            tempDir.resolve("trunc-table"),
            rawElf64HeaderBytes(eType = 2, phoff = 64L, phentsize = 56, phnum = 2) + ByteArray(56),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(truncatedTable) }

        val overflowInterp = tempDir.resolve("overflow-interp")
        writeSyntheticElf64WithRawPhdr(
            overflowInterp,
            pType = 3,
            pOffset = 100L,
            pFilesz = 5000L,
            trailing = ByteArray(16),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(overflowInterp) }

        val nonNul = tempDir.resolve("non-nul")
        writeSyntheticElf64(
            nonNul,
            eType = 3,
            phdrs = listOf(PhdrSpec(type = 3, data = "/lib64/ld.so".toByteArray(StandardCharsets.UTF_8))),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(nonNul) }

        val interiorNul = tempDir.resolve("interior-nul")
        writeSyntheticElf64(
            interiorNul,
            eType = 3,
            phdrs = listOf(PhdrSpec(type = 3, data = "/lib64\u0000/ld.so\u0000".toByteArray(StandardCharsets.UTF_8))),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(interiorNul) }

        val relativeInterp = tempDir.resolve("rel-interp")
        writeSyntheticElf64(
            relativeInterp,
            eType = 3,
            phdrs = listOf(PhdrSpec(type = 3, data = "ld.so\u0000".toByteArray(StandardCharsets.UTF_8))),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(relativeInterp) }

        val duplicateInterp = tempDir.resolve("dup-interp")
        val target = Files.createFile(tempDir.resolve("ld.so"))
        val bytes = (target.toString() + "\u0000").toByteArray(StandardCharsets.UTF_8)
        writeSyntheticElf64(
            duplicateInterp,
            eType = 3,
            phdrs = listOf(PhdrSpec(type = 3, data = bytes), PhdrSpec(type = 3, data = bytes)),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(duplicateInterp) }

        val missingInterp = tempDir.resolve("missing-interp")
        writeSyntheticElf64(
            missingInterp,
            eType = 3,
            phdrs = listOf(PhdrSpec(type = 3, data = "${tempDir.resolve("does-not-exist")}\u0000".toByteArray(StandardCharsets.UTF_8))),
        )
        assertThrows<IllegalArgumentException> { ElfInterpreterParser.parse(missingInterp) }
    }

    private data class PhdrSpec(
        val type: Int,
        val data: ByteArray,
    )

    private fun rawElf64HeaderBytes(
        eType: Short,
        phoff: Long,
        phentsize: Short,
        phnum: Short,
    ): ByteArray =
        ByteBuffer
            .allocate(64)
            .order(ByteOrder.LITTLE_ENDIAN)
            .apply {
            put(0x7F.toByte())
            put('E'.code.toByte())
            put('L'.code.toByte())
            put('F'.code.toByte())
            put(2.toByte()) // ELFCLASS64
            put(1.toByte()) // ELFDATA2LSB
            put(1.toByte()) // EV_CURRENT
            position(16)
            putShort(eType)
            putShort(62) // EM_X86_64
            putInt(1)
            position(32)
            putLong(phoff)
            position(52)
            putShort(64) // e_ehsize
            putShort(phentsize)
            putShort(phnum)
        }.array()

    private fun writeSyntheticElf64(
        path: Path,
        eType: Short,
        phdrs: List<PhdrSpec>,
    ) {
        val headerSize = 64
        val phdrSize = 56
        val tableEnd = headerSize + phdrs.size * phdrSize
        val totalData = phdrs.sumOf { it.data.size }
        val buf = ByteBuffer.allocate(tableEnd + totalData).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(rawElf64HeaderBytes(eType, phoff = headerSize.toLong(), phentsize = phdrSize.toShort(), phnum = phdrs.size.toShort()))
        var dataCursor = tableEnd
        phdrs.forEachIndexed { idx, spec ->
            val base = headerSize + idx * phdrSize
            buf.putInt(base, spec.type)
            buf.putLong(base + 8, dataCursor.toLong())
            buf.putLong(base + 32, spec.data.size.toLong())
            buf.putLong(base + 40, spec.data.size.toLong())
            System.arraycopy(spec.data, 0, buf.array(), dataCursor, spec.data.size)
            dataCursor += spec.data.size
        }
        Files.write(path, buf.array())
    }

    private fun writeSyntheticElf64WithRawPhdr(
        path: Path,
        pType: Int,
        pOffset: Long,
        pFilesz: Long,
        trailing: ByteArray,
    ) {
        val buf = ByteBuffer.allocate(64 + 56 + trailing.size).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(rawElf64HeaderBytes(eType = 3, phoff = 64L, phentsize = 56, phnum = 1))
        buf.putInt(64, pType)
        buf.putLong(64 + 8, pOffset)
        buf.putLong(64 + 32, pFilesz)
        buf.position(64 + 56)
        buf.put(trailing)
        Files.write(path, buf.array())
    }
}
