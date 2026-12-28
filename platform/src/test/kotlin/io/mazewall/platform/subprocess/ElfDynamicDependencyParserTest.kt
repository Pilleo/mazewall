package io.mazewall.platform.subprocess

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ElfDynamicDependencyParserTest {
    @Test
    fun `parses valid little endian ELF64 DT_NEEDED and DT_SONAME`(
        @TempDir tempDir: Path,
    ) {
        val elf = tempDir.resolve("libsample.so")
        Files.write(
            elf,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = "libsample.so.1",
                needed = listOf("libc.so.6", "libm.so.6"),
            ),
        )
        val parsed = ElfDynamicDependencyParser.parse(elf, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        assertEquals(ElfDynamicDependencyParser.EM_X86_64, parsed.machine)
        assertEquals(ElfDynamicDependencyParser.ET_DYN, parsed.elfType)
        assertTrue(parsed.isLittleEndian)
        assertEquals("libsample.so.1", parsed.soname)
        assertEquals(setOf("libc.so.6", "libm.so.6"), parsed.needed)
    }

    @Test
    fun `parses valid big endian ELF64 DT_NEEDED`(
        @TempDir tempDir: Path,
    ) {
        val elf = tempDir.resolve("libbe.so")
        Files.write(
            elf,
            buildSyntheticElf64(
                order = ByteOrder.BIG_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_AARCH64,
                soname = null,
                needed = listOf("libc.so.6"),
            ),
        )
        val parsed = ElfDynamicDependencyParser.parse(elf, expectedMachine = ElfDynamicDependencyParser.EM_AARCH64)
        assertEquals(false, parsed.isLittleEndian)
        assertEquals(setOf("libc.so.6"), parsed.needed)
    }

    @Test
    fun `rejects wrong architecture, truncation, non-ELF, and unlisted DT_NEEDED`(
        @TempDir tempDir: Path,
    ) {
        val valid = tempDir.resolve("libx86.so")
        Files.write(
            valid,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6", "libssl.so.3"),
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(valid, expectedMachine = ElfDynamicDependencyParser.EM_AARCH64)
        }
        val parsed = ElfDynamicDependencyParser.parse(valid, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        val err =
            assertFailsWith<IllegalArgumentException> {
                ElfDynamicDependencyParser.verifyAllowedDependencies(valid, parsed, setOf("libc.so.6"))
            }
        assertTrue(err.message.orEmpty().contains("libssl.so.3"))

        val truncated = tempDir.resolve("truncated.so")
        Files.write(truncated, ByteArray(16))
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(truncated, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        val notElf = tempDir.resolve("not-elf.so")
        Files.write(notElf, "not an elf binary at all".repeat(5).toByteArray(Charsets.US_ASCII))
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(notElf, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }
    }

    @Test
    fun `rejects symlink, missing DT_NULL, and unterminated DT_NEEDED`(
        @TempDir tempDir: Path,
    ) {
        val target = tempDir.resolve("real.so")
        Files.write(
            target,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
            ),
        )
        val link = tempDir.resolve("link.so")
        Files.createSymbolicLink(link, target)
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(link, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        val noNull = tempDir.resolve("no-null.so")
        Files.write(
            noNull,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                omitDtNull = true,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(noNull, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        val unterminated = tempDir.resolve("unterminated.so")
        Files.write(
            unterminated,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                unterminatedStrtab = true,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(unterminated, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }
    }

    @Test
    fun `rejects DT_RPATH DT_RUNPATH DT_FILTER and DT_AUXILIARY dynamic tags`(
        @TempDir tempDir: Path,
    ) {
        val forbidden =
            listOf(
                15L to "DT_RPATH",
                29L to "DT_RUNPATH",
                0x7fffffffL to "DT_FILTER",
                0x7ffffffdL to "DT_AUXILIARY",
            )
        for ((tag, name) in forbidden) {
            val elf = tempDir.resolve("forbidden-$name.so")
            Files.write(
                elf,
                buildSyntheticElf64(
                    order = ByteOrder.LITTLE_ENDIAN,
                    elfType = ElfDynamicDependencyParser.ET_DYN,
                    machine = ElfDynamicDependencyParser.EM_X86_64,
                    soname = null,
                    needed = listOf("libc.so.6"),
                    extraDynEntries = listOf(tag to 0L),
                ),
            )
            val err =
                assertFailsWith<IllegalArgumentException>("Expected $name (tag=$tag) to fail closed") {
                    ElfDynamicDependencyParser.parse(elf, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
                }
            assertTrue(err.message.orEmpty().contains(name), "Error message must mention $name: ${err.message}")
        }
    }

    private fun buildSyntheticElf64(
        order: ByteOrder,
        elfType: Int,
        machine: Int,
        soname: String?,
        needed: List<String>,
        omitDtNull: Boolean = false,
        unterminatedStrtab: Boolean = false,
        extraDynEntries: List<Pair<Long, Long>> = emptyList(),
    ): ByteArray {
        val strtabStream = ArrayList<Byte>()
        strtabStream.add(0)

        fun intern(s: String): Long {
            val offset = strtabStream.size.toLong()
            s.toByteArray(Charsets.US_ASCII).forEach(strtabStream::add)
            if (!unterminatedStrtab) strtabStream.add(0)
            return offset
        }
        val neededOffsets = needed.map(::intern)
        val sonameOffset = soname?.let(::intern)
        val strtabBytes = strtabStream.toByteArray()

        val dynEntries = ArrayList<Pair<Long, Long>>()
        neededOffsets.forEach { dynEntries.add(1L to it) } // DT_NEEDED
        sonameOffset?.let { dynEntries.add(14L to it) } // DT_SONAME
        dynEntries.addAll(extraDynEntries)
        dynEntries.add(5L to 0x2000L) // DT_STRTAB
        dynEntries.add(10L to strtabBytes.size.toLong()) // DT_STRSZ
        if (!omitDtNull) dynEntries.add(0L to 0L) // DT_NULL

        val ehdrSize = 64
        val phdrSize = 56
        val phnum = 2
        val dynOffset = (ehdrSize + phdrSize * phnum).toLong()
        val dynSize = (dynEntries.size * 16).toLong()
        val strtabOffset = dynOffset + dynSize
        val totalSize = (strtabOffset + strtabBytes.size).toInt()
        val buf = ByteBuffer.allocate(totalSize).order(order)

        // ELF64 header
        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 2.toByte()) // ELFCLASS64
        buf.put(5, if (order == ByteOrder.LITTLE_ENDIAN) 1.toByte() else 2.toByte())
        buf.put(6, 1.toByte()) // EV_CURRENT
        buf.putShort(16, elfType.toShort())
        buf.putShort(18, machine.toShort())
        buf.putInt(20, 1)
        buf.putLong(32, ehdrSize.toLong()) // e_phoff
        buf.putShort(52, ehdrSize.toShort()) // e_ehsize
        buf.putShort(54, phdrSize.toShort()) // e_phentsize
        buf.putShort(56, phnum.toShort()) // e_phnum

        // PT_LOAD covering strtab at vaddr 0x2000
        val loadBase = ehdrSize
        buf.putInt(loadBase + 0, 1) // PT_LOAD
        buf.putLong(loadBase + 8, strtabOffset)
        buf.putLong(loadBase + 16, 0x2000L)
        buf.putLong(loadBase + 24, 0x2000L)
        buf.putLong(loadBase + 32, strtabBytes.size.toLong())
        buf.putLong(loadBase + 40, strtabBytes.size.toLong())

        // PT_DYNAMIC
        val dynPhdrBase = ehdrSize + phdrSize
        buf.putInt(dynPhdrBase + 0, 2) // PT_DYNAMIC
        buf.putLong(dynPhdrBase + 8, dynOffset)
        buf.putLong(dynPhdrBase + 16, 0x1000L)
        buf.putLong(dynPhdrBase + 24, 0x1000L)
        buf.putLong(dynPhdrBase + 32, dynSize)
        buf.putLong(dynPhdrBase + 40, dynSize)

        var pos = dynOffset.toInt()
        for ((tag, value) in dynEntries) {
            buf.putLong(pos, tag)
            buf.putLong(pos + 8, value)
            pos += 16
        }
        buf.position(strtabOffset.toInt())
        buf.put(strtabBytes)
        return buf.array()
    }
}
