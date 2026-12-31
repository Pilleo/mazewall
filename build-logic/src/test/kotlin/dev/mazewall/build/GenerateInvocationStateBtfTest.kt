package dev.mazewall.build

import org.gradle.api.GradleException
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path

class GenerateInvocationStateBtfTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `copies prebuilt fallback when clang is absent and fails closed when required or missing`() {
        val work = Files.createDirectories(tempDir.resolve("fallback"))
        val src = work.resolve("invocation_state.c").also { Files.writeString(it, "// c\n") }
        val prebuilt = work.resolve("invocation_state.btf.prebuilt").also { Files.write(it, byteArrayOf(1, 2, 3, 4)) }
        val out = work.resolve("out/invocation_state.btf")

        val project = ProjectBuilder.builder().withProjectDir(work.toFile()).build()
        val task =
            project.tasks.register("genBtf", GenerateInvocationStateBtf::class.java).get().apply {
                source.set(src.toFile())
                clangVersion.set("absent")
                requireClang.set(false)
                fallbackBtf.set(prebuilt.toFile())
                resource.set(out.toFile())
            }
        task.generate()
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), Files.readAllBytes(out))

        task.requireClang.set(true)
        assertThrows(GradleException::class.java) { task.generate() }

        task.requireClang.set(false)
        task.fallbackBtf.set(null as java.io.File?)
        assertThrows(GradleException::class.java) { task.generate() }
    }

    @Test
    fun `extractBtf parses valid ELF64 BTF section and rejects malformed images`() {
        val work = Files.createDirectories(tempDir.resolve("elf"))
        val project = ProjectBuilder.builder().withProjectDir(work.toFile()).build()
        val task = project.tasks.register("genBtfElf", GenerateInvocationStateBtf::class.java).get()

        val expectedBtf = byteArrayOf(0x9f.toByte(), 0xeb.toByte(), 0x01, 0x00, 0x42, 0x54)
        val elfBytes = buildMinimalElf64WithBtf(expectedBtf)
        val objFile = work.resolve("valid.o").also { Files.write(it, elfBytes) }
        val outFile = work.resolve("valid.btf")

        task.extractBtf(objFile.toFile(), outFile.toFile())
        assertArrayEquals(expectedBtf, Files.readAllBytes(outFile))

        // Bad ELF magic
        val badMagic = elfBytes.copyOf().also { it[0] = 0x00 }
        val badMagicFile = work.resolve("bad_magic.o").also { Files.write(it, badMagic) }
        assertThrows(IllegalArgumentException::class.java) { task.extractBtf(badMagicFile.toFile(), outFile.toFile()) }

        // Wrong class / endianness (ELF32)
        val elf32 = elfBytes.copyOf().also { it[4] = 1 }
        val elf32File = work.resolve("elf32.o").also { Files.write(it, elf32) }
        assertThrows(IllegalArgumentException::class.java) { task.extractBtf(elf32File.toFile(), outFile.toFile()) }

        val bigEndian = elfBytes.copyOf().also { it[5] = 2 }
        val bigEndianFile = work.resolve("be.o").also { Files.write(it, bigEndian) }
        assertThrows(IllegalArgumentException::class.java) { task.extractBtf(bigEndianFile.toFile(), outFile.toFile()) }

        // Missing .BTF section (rename ".BTF" to ".XYZ")
        val renamedShstrtab = buildMinimalElf64WithBtf(expectedBtf, btfSectionName = ".XYZ")
        val noBtfFile = work.resolve("no_btf.o").also { Files.write(it, renamedShstrtab) }
        assertThrows(IllegalStateException::class.java) { task.extractBtf(noBtfFile.toFile(), outFile.toFile()) }

        // Out-of-bounds BTF section size in section header 2
        val oobSize = elfBytes.copyOf()
        val buf = ByteBuffer.wrap(oobSize).order(ByteOrder.LITTLE_ENDIAN)
        val shoff = buf.getLong(40).toInt()
        buf.putLong(shoff + 2 * 64 + 32, 9999L)
        val oobFile = work.resolve("oob.o").also { Files.write(it, oobSize) }
        assertThrows(IllegalArgumentException::class.java) { task.extractBtf(oobFile.toFile(), outFile.toFile()) }
    }

    private fun buildMinimalElf64WithBtf(
        btfPayload: ByteArray,
        btfSectionName: String = ".BTF",
    ): ByteArray {
        val strtabName = ".shstrtab"
        val strtabBytes = ("\u0000$strtabName\u0000$btfSectionName\u0000").toByteArray(Charsets.US_ASCII)
        val strtabOffset = 64
        val btfOffset = strtabOffset + strtabBytes.size
        val shoff = btfOffset + btfPayload.size
        val totalSize = shoff + 3 * 64

        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        buf.put(4, 2.toByte()) // ELFCLASS64
        buf.put(5, 1.toByte()) // ELFDATA2LSB
        buf.put(6, 1.toByte()) // EV_CURRENT
        buf.putLong(40, shoff.toLong()) // e_shoff
        buf.putShort(58, 64.toShort()) // e_shentsize
        buf.putShort(60, 3.toShort()) // e_shnum
        buf.putShort(62, 1.toShort()) // e_shstrndx

        buf.position(strtabOffset)
        buf.put(strtabBytes)
        buf.position(btfOffset)
        buf.put(btfPayload)

        // Section 1: .shstrtab
        val sh1 = shoff + 64
        buf.putInt(sh1, 1) // sh_name offset in strtab
        buf.putLong(sh1 + 24, strtabOffset.toLong())
        buf.putLong(sh1 + 32, strtabBytes.size.toLong())

        // Section 2: .BTF (or override)
        val sh2 = shoff + 128
        buf.putInt(sh2, 1 + strtabName.length + 1)
        buf.putLong(sh2 + 24, btfOffset.toLong())
        buf.putLong(sh2 + 32, btfPayload.size.toLong())

        assertEquals(totalSize, buf.capacity())
        return buf.array()
    }
}
