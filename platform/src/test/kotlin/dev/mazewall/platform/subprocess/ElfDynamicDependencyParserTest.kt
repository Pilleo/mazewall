package dev.mazewall.platform.subprocess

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
    fun `rejects DT_RPATH DT_RUNPATH DT_FILTER DT_AUXILIARY DT_AUDIT DT_DEPAUDIT and DT_CONFIG dynamic tags`(
        @TempDir tempDir: Path,
    ) {
        val forbidden =
            listOf(
                15L to "DT_RPATH",
                29L to "DT_RUNPATH",
                0x7fffffffL to "DT_FILTER",
                0x7ffffffdL to "DT_AUXILIARY",
                0x6ffffef9L to "DT_AUDIT",
                0x6ffffef8L to "DT_DEPAUDIT",
                0x6ffffefaL to "DT_CONFIG",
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

    @Test
    fun `rejects spoofed PT_DYNAMIC mapping, p_filesz mismatch, and oversized e_phentsize`(
        @TempDir tempDir: Path,
    ) {
        // Spoofed PT_DYNAMIC: p_vaddr maps to a different file offset than p_offset.
        val spoofed = tempDir.resolve("spoofed-dynamic.so")
        Files.write(
            spoofed,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                dynLoadFileOffsetDelta = 16L,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(spoofed, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        // Unmapped PT_DYNAMIC: no PT_LOAD covers PT_DYNAMIC.p_vaddr.
        val unmapped = tempDir.resolve("unmapped-dynamic.so")
        Files.write(
            unmapped,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                omitDynLoad = true,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(unmapped, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        // Mismatched PT_DYNAMIC p_filesz != p_memsz.
        val memszMismatch = tempDir.resolve("memsz-mismatch.so")
        Files.write(
            memszMismatch,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_DYN,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                dynMemszDelta = 16L,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(memszMismatch, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        // Oversized e_phentsize = 65535 (or non-56 value like 64) must fail closed before table allocation.
        for (badPhentsize in listOf(64, 65535)) {
            val badHeader =
                buildSyntheticElf64(
                    order = ByteOrder.LITTLE_ENDIAN,
                    elfType = ElfDynamicDependencyParser.ET_DYN,
                    machine = ElfDynamicDependencyParser.EM_X86_64,
                    soname = null,
                    needed = listOf("libc.so.6"),
                )
            ByteBuffer.wrap(badHeader).order(ByteOrder.LITTLE_ENDIAN).putShort(54, badPhentsize.toShort())
            val elf = tempDir.resolve("bad-phentsize-$badPhentsize.so")
            Files.write(elf, badHeader)
            val err =
                assertFailsWith<IllegalArgumentException> {
                    ElfDynamicDependencyParser.parse(elf, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
                }
            assertTrue(err.message.orEmpty().contains("entry size"), err.message)
        }
    }

    @Test
    fun `parses valid PT_INTERP and rejects duplicate, unterminated, embedded-NUL, and out-of-bounds PT_INTERP`(
        @TempDir tempDir: Path,
    ) {
        val withStandardInterp = tempDir.resolve("with-interp")
        Files.write(
            withStandardInterp,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            ),
        )
        val parsed = ElfDynamicDependencyParser.parse(withStandardInterp, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        assertEquals("/lib64/ld-linux-x86-64.so.2", parsed.interpreter)
        assertEquals(setOf("libc.so.6"), parsed.needed)

        // Custom interpreter is surfaced faithfully in ElfDynamicDependencies.interpreter for downstream allowlist checks.
        val withCustomInterp = tempDir.resolve("custom-interp")
        Files.write(
            withCustomInterp,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = emptyList(),
                interpreter = "/tmp/evil-ld.so",
            ),
        )
        val parsedCustom = ElfDynamicDependencyParser.parse(withCustomInterp, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        assertEquals("/tmp/evil-ld.so", parsedCustom.interpreter)

        // Duplicate PT_INTERP fails closed.
        val duplicateInterp = tempDir.resolve("dup-interp")
        Files.write(
            duplicateInterp,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
                duplicateInterp = true,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(duplicateInterp, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        // Unterminated PT_INTERP fails closed.
        val unterminatedInterp = tempDir.resolve("unterminated-interp")
        Files.write(
            unterminatedInterp,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
                unterminatedInterp = true,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(unterminatedInterp, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        // Embedded NUL / oversized p_filesz mismatch fails closed.
        val embeddedNulInterp = tempDir.resolve("embedded-nul-interp")
        Files.write(
            embeddedNulInterp,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2\u0000/evil",
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(embeddedNulInterp, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        // PT_INTERP p_filesz != p_memsz fails closed.
        val interpMemszMismatch = tempDir.resolve("interp-memsz-mismatch")
        Files.write(
            interpMemszMismatch,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
                interpMemszDelta = 4L,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(interpMemszMismatch, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        // Out-of-bounds PT_INTERP p_filesz fails closed.
        val oobInterp = tempDir.resolve("oob-interp")
        Files.write(
            oobInterp,
            buildSyntheticElf64(
                order = ByteOrder.LITTLE_ENDIAN,
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                machine = ElfDynamicDependencyParser.EM_X86_64,
                soname = null,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
                interpFileszDelta = 128L,
                interpMemszDelta = 128L,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            ElfDynamicDependencyParser.parse(oobInterp, expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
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
        omitDynLoad: Boolean = false,
        dynLoadFileOffsetDelta: Long = 0L,
        dynMemszDelta: Long = 0L,
        interpreter: String? = null,
        duplicateInterp: Boolean = false,
        unterminatedInterp: Boolean = false,
        interpFileszDelta: Long = 0L,
        interpMemszDelta: Long = 0L,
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

        val interpBytes =
            interpreter?.let { raw ->
                val ascii = raw.toByteArray(Charsets.US_ASCII)
                if (unterminatedInterp) ascii else ascii + byteArrayOf(0)
            } ?: ByteArray(0)

        val ehdrSize = 64
        val phdrSize = 56
        val dynLoadCount = if (omitDynLoad) 0 else 1
        val interpCount =
            when {
                interpreter == null -> 0
                duplicateInterp -> 2
                else -> 1
            }
        val phnum = 1 + dynLoadCount + 1 + interpCount
        val dynOffset = (ehdrSize + phdrSize * phnum).toLong()
        val dynSize = (dynEntries.size * 16).toLong()
        val strtabOffset = dynOffset + dynSize
        val interpOffset = strtabOffset + strtabBytes.size
        val extraPad = if (dynLoadFileOffsetDelta > 0L) dynLoadFileOffsetDelta.toInt() else 0
        val totalSize = (interpOffset + interpBytes.size + extraPad).toInt()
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

        var phdrIdx = 0

        fun writePhdr(
            type: Int,
            offset: Long,
            vaddr: Long,
            filesz: Long,
            memsz: Long,
        ) {
            val base = ehdrSize + phdrIdx * phdrSize
            phdrIdx++
            buf.putInt(base + 0, type)
            buf.putLong(base + 8, offset)
            buf.putLong(base + 16, vaddr)
            buf.putLong(base + 24, vaddr)
            buf.putLong(base + 32, filesz)
            buf.putLong(base + 40, memsz)
        }

        // PT_LOAD covering strtab at vaddr 0x2000
        writePhdr(1, strtabOffset, 0x2000L, strtabBytes.size.toLong(), strtabBytes.size.toLong())

        // PT_LOAD covering PT_DYNAMIC at vaddr 0x1000
        if (!omitDynLoad) {
            writePhdr(1, dynOffset + dynLoadFileOffsetDelta, 0x1000L, dynSize, dynSize)
        }

        // PT_DYNAMIC
        writePhdr(2, dynOffset, 0x1000L, dynSize, dynSize + dynMemszDelta)

        // PT_INTERP
        repeat(interpCount) {
            writePhdr(
                type = 3,
                offset = interpOffset,
                vaddr = 0x3000L,
                filesz = interpBytes.size.toLong() + interpFileszDelta,
                memsz = interpBytes.size.toLong() + interpMemszDelta,
            )
        }

        var pos = dynOffset.toInt()
        for ((tag, value) in dynEntries) {
            buf.putLong(pos, tag)
            buf.putLong(pos + 8, value)
            pos += 16
        }
        buf.position(strtabOffset.toInt())
        buf.put(strtabBytes)
        if (interpBytes.isNotEmpty()) {
            buf.position(interpOffset.toInt())
            buf.put(interpBytes)
        }
        return buf.array()
    }
}
