package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.ResourceLock
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.jar.JarFile
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class IntegrityHardeningRegressionTest {
    @Test
    @ResourceLock("jvm-default-locale")
    fun `ZipHygieneScanner detects lowercase meta-inf signature entry even under Turkish locale`() {
        val original = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertTrue(ZipHygieneScanner.isSignatureEntry("meta-inf/cert.sf"))
            assertTrue(ZipHygieneScanner.isSignatureEntry("Meta-Inf/key.rsa"))
            assertTrue(ZipHygieneScanner.isSignatureEntry("META-INF/sig.ec"))
        } finally {
            Locale.setDefault(original)
        }
    }

    @Test
    fun `ZipHygieneScanner rejects fake EOCD signature inside trailing comment`() {
        val valid = minimalZipBytes("hello.txt", "world".toByteArray())
        val fakeEocd = ByteArray(22)
        ByteBuffer
            .wrap(fakeEocd)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0, 0x06054b50)
        // Append fake EOCD (commentLen=0) followed by 1 trailing byte inside the real EOCD comment so fake idx+22+0 != size
        val trailing = fakeEocd.size + 1
        val modified = valid.copyOf(valid.size + trailing)
        System.arraycopy(fakeEocd, 0, modified, valid.size, fakeEocd.size)
        val eocdOffset = valid.size - 22
        ByteBuffer
            .wrap(modified)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putShort(eocdOffset + 20, trailing.toShort())

        val err =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(modified, "comment-spoof.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, err.exitCode)
    }

    @Test
    fun `ZipHygieneScanner rejects ZIP64 sentinel values and LFH vs CD filename mismatch`() {
        val valid = minimalZipBytes("alpha.txt", "data".toByteArray())
        val spoofed = valid.copyOf()
        val eocdOffset = spoofed.size - 22
        ByteBuffer
            .wrap(spoofed)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putShort(eocdOffset + 10, 0xFFFF.toShort())
        val zip64Err =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(spoofed, "zip64.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, zip64Err.exitCode)

        val lfhMismatch = valid.copyOf()
        // First LFH filename starts at offset 30 ("alpha.txt")
        lfhMismatch[30] = 'z'.code.toByte()
        val mismatchErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(lfhMismatch, "mismatch.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, mismatchErr.exitCode)
    }

    @Test
    fun `Elf64Support rejects oversized program header table without overflowing Int`(
        @TempDir tempDir: Path,
    ) {
        val file = tempDir.resolve("overflow.elf")
        val ehdr = ByteArray(64)
        ehdr[0] = 0x7f
        ehdr[1] = 'E'.code.toByte()
        ehdr[2] = 'L'.code.toByte()
        ehdr[3] = 'F'.code.toByte()
        ehdr[4] = 2 // ELFCLASS64
        ehdr[5] = 1 // ELFDATA2LSB
        val buf = ByteBuffer.wrap(ehdr).order(ByteOrder.LITTLE_ENDIAN)
        buf.putLong(32, 64L) // e_phoff
        buf.putShort(54, 65_535.toShort()) // e_phentsize
        buf.putShort(56, 65_534.toShort()) // e_phnum -> product overflows Int
        Files.write(file, ehdr)
        val err =
            assertThrows(SbobFailureException::class.java) {
                Elf64Support.inspect(file, null)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, err.exitCode)
    }

    @Test
    fun `ZipHygieneScanner readVerifiedEntries matches JarFile and rejects unreferenced pre-CD gaps`(
        @TempDir tempDir: Path,
    ) {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            val stored = "hello stored".toByteArray()
            val storedEntry = ZipEntry("stored.txt").apply {
                method = ZipEntry.STORED
                size = stored.size.toLong()
                compressedSize = stored.size.toLong()
                crc =
                    java.util.zip
                        .CRC32()
                        .apply { update(stored) }
                        .value
            }
            zos.putNextEntry(storedEntry)
            zos.write(stored)
            zos.closeEntry()

            val deflated = "hello deflated ".repeat(20).toByteArray()
            zos.putNextEntry(ZipEntry("deflated.txt"))
            zos.write(deflated)
            zos.closeEntry()
        }
        val zipBytes = baos.toByteArray()
        val jarPath = tempDir.resolve("diff.jar")
        Files.write(jarPath, zipBytes)

        val (_, extracted) = ZipHygieneScanner.readVerifiedEntries(zipBytes, jarPath.toString())
        JarFile(jarPath.toFile()).use { jf ->
            val jarEntries = linkedMapOf<String, ByteArray>()
            val entries = jf.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (!entry.isDirectory) {
                    jarEntries[entry.name] = jf.getInputStream(entry).use { it.readAllBytes() }
                }
            }
            assertEquals(jarEntries.keys, extracted.keys)
            for ((name, bytes) in jarEntries) {
                assertTrue(bytes.contentEquals(extracted.getValue(name)), "Content mismatch for $name")
            }
        }

        // Inject 16 bytes of junk before offset 0 and shift CD/EOCD offsets by +16 to simulate a polyglot gap.
        val gap = ByteArray(16) { 0x41 }
        val shifted = gap + zipBytes
        val buf = ByteBuffer.wrap(shifted).order(ByteOrder.LITTLE_ENDIAN)
        val eocd = shifted.size - 22
        val origCdOffset = buf.getInt(eocd + 16)
        buf.putInt(eocd + 16, origCdOffset + gap.size)
        var cdCursor = origCdOffset + gap.size
        val totalEntries = buf.getShort(eocd + 10).toInt() and 0xFFFF
        for (i in 0 until totalEntries) {
            buf.putInt(cdCursor + 42, buf.getInt(cdCursor + 42) + gap.size)
            val nLen = buf.getShort(cdCursor + 28).toInt() and 0xFFFF
            val eLen = buf.getShort(cdCursor + 30).toInt() and 0xFFFF
            val cLen = buf.getShort(cdCursor + 32).toInt() and 0xFFFF
            cdCursor += 46 + nLen + eLen + cLen
        }
        val gapErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.readVerifiedEntries(shifted, "polyglot-gap.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, gapErr.exitCode)
    }

    @Test
    fun `ZipHygieneScanner rejects forged prepended LFH polyglot where ZipInputStream and JarFile diverge`() {
        val realZip = minimalZipBytes("hello.txt", "real".toByteArray())
        val evilZip = minimalZipBytes("hello.txt", "evil".toByteArray())
        val evilEocd = evilZip.size - 22
        val evilCdOffset = ByteBuffer.wrap(evilZip).order(ByteOrder.LITTLE_ENDIAN).getInt(evilEocd + 16)
        // Take only the forged LFH + payload for "hello.txt" from evilZip and prepend it before realZip.
        val forgedPrefix = evilZip.copyOfRange(0, evilCdOffset)
        val polyglot = forgedPrefix + realZip
        val buf = ByteBuffer.wrap(polyglot).order(ByteOrder.LITTLE_ENDIAN)
        val eocd = polyglot.size - 22
        val realCdOffset = buf.getInt(eocd + 16)
        val shiftedCdOffset = realCdOffset + forgedPrefix.size
        buf.putInt(eocd + 16, shiftedCdOffset)
        // Point CD entry to the real LFH (after forgedPrefix), while ZipInputStream reads offset 0 ("evil").
        buf.putInt(shiftedCdOffset + 42, buf.getInt(shiftedCdOffset + 42) + forgedPrefix.size)

        val err =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.readVerifiedEntries(polyglot, "forged-lfh.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, err.exitCode)
    }

    @Test
    fun `ZipHygieneScanner rejects CD-to-EOCD gap, ZIP64 locator, and inner JAR inside EOCD comment`() {
        val good = minimalZipBytes("good.txt", "good".toByteArray())
        val evil = minimalZipBytes("evil.txt", "evil".toByteArray())

        // C1: Gap between CD and EOCD (e.g., [EVIL LFHs + CD_E] inserted between CD_G and EOCD)
        val goodBuf = ByteBuffer.wrap(good).order(ByteOrder.LITTLE_ENDIAN)
        val goodEocdOffset = good.size - 22
        val gapBytes = ByteArray(20) { 0x42 }
        val withGap = good.copyOfRange(0, goodEocdOffset) + gapBytes + good.copyOfRange(goodEocdOffset, good.size)
        val gapErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(withGap, "cd-eocd-gap.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, gapErr.exitCode)

        // C1: ZIP64 EOCD locator signature at eocdOffset - 20
        val withLoc = withGap.copyOf()
        ByteBuffer
            .wrap(withLoc)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(goodEocdOffset, 0x07064b50)
        val locErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(withLoc, "zip64-loc.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, locErr.exitCode)

        // C1: ZIP64 locator immediately before EOCD even when CD size matches eocdOffset
        val cdEndMatchesLoc = ByteArray(22 + 20)
        val locBuf = ByteBuffer.wrap(cdEndMatchesLoc).order(ByteOrder.LITTLE_ENDIAN)
        locBuf.putInt(0, 0x07064b50) // ZIP64_LOCSIG at eocdOffset - 20
        locBuf.putInt(20, 0x06054b50) // END_OF_CD_SIG at offset 20
        locBuf.putInt(20 + 12, 20) // cdSize = 20
        locBuf.putInt(20 + 16, 0) // cdOffset = 0 -> cdOffset + cdSize == eocdOffset
        locBuf.putShort(20 + 10, 1) // 1 entry
        locBuf.putShort(20 + 8, 1)
        val locMatchErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(cdEndMatchesLoc, "zip64-loc-adjacent.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, locMatchErr.exitCode)

        // C2: Complete inner JAR + 1 trailing byte inside outer EOCD comment
        val commentLen = evil.size + 1
        val polyglot = good.copyOf(good.size + commentLen)
        evil.copyInto(polyglot, good.size)
        ByteBuffer
            .wrap(polyglot)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putShort(goodEocdOffset + 20, commentLen.toShort())
        val innerErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(polyglot, "inner-jar-comment.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, innerErr.exitCode)

        // C2: Non-empty benign comment rejected when requireZeroComment = true, allowed when false
        val benignComment = "ok".toByteArray()
        val commented = good.copyOf(good.size + benignComment.size)
        benignComment.copyInto(commented, good.size)
        ByteBuffer
            .wrap(commented)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putShort(goodEocdOffset + 20, benignComment.size.toShort())
        assertEquals(listOf("good.txt"), ZipHygieneScanner.scanBytes(commented, "commented.jar", requireZeroComment = false).entryNames)
        val zeroCommentErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(commented, "commented.jar", requireZeroComment = true)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, zeroCommentErr.exitCode)
        assertEquals(goodBuf.getInt(goodEocdOffset), 0x06054b50)
    }

    @Test
    fun `ZipHygieneScanner enforces aggregate uncompressed cap and rejects negative budget`() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("a.bin"))
            zos.write(ByteArray(32) { 1 })
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("b.bin"))
            zos.write(ByteArray(32) { 2 })
            zos.closeEntry()
        }
        val zipBytes = baos.toByteArray()

        val ok = ZipHygieneScanner.readVerifiedEntries(zipBytes, "exact.jar", maxTotalUncompressedBytes = 64L)
        assertEquals(setOf("a.bin", "b.bin"), ok.second.keys)

        val capErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.readVerifiedEntries(zipBytes, "over.jar", maxTotalUncompressedBytes = 63L)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, capErr.exitCode)

        val negErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.readVerifiedEntries(zipBytes, "neg.jar", maxTotalUncompressedBytes = -1L)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, negErr.exitCode)
    }

    @Test
    fun `ZipHygieneScanner rejects directory payloads, Unix symlinks, file-dir collisions, and STORED data descriptors`() {
        // Directory entry with non-zero payload (STORED)
        val dirWithPayload =
            ByteArrayOutputStream()
                .also { baos ->
                    ZipOutputStream(baos).use { zos ->
                        val data = "smuggled".toByteArray()
                        val dirEntry = ZipEntry("dir/").apply {
                            method = ZipEntry.STORED
                            size = data.size.toLong()
                            compressedSize = data.size.toLong()
                            crc =
                                java.util.zip
                                    .CRC32()
                                    .apply { update(data) }
                                    .value
                        }
                        zos.putNextEntry(dirEntry)
                        zos.write(data)
                        zos.closeEntry()
                    }
                }.toByteArray()
        val dirPayloadErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(dirWithPayload, "dir-payload.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, dirPayloadErr.exitCode)

        // Standard empty DEFLATED directory entry (0 uncompressed, 2 compressed) remains accepted
        val emptyDeflateDir =
            ByteArrayOutputStream()
                .also { baos ->
                    ZipOutputStream(baos).use { zos ->
                        zos.putNextEntry(ZipEntry("empty-dir/"))
                        zos.closeEntry()
                    }
                }.toByteArray()
        assertEquals(listOf("empty-dir/"), ZipHygieneScanner.readVerifiedEntries(emptyDeflateDir, "ok-dir.jar").first.entryNames)

        // Unix symlink mode (S_IFLNK = 0xA000 shifted left by 16)
        val symlinkZip = minimalZipBytes("link.txt", "target".toByteArray()).copyOf()
        val symBuf = ByteBuffer.wrap(symlinkZip).order(ByteOrder.LITTLE_ENDIAN)
        val symCdOffset = symBuf.getInt(symlinkZip.size - 22 + 16)
        symBuf.putInt(symCdOffset + 38, 0xA1FF0000.toInt())
        val symlinkErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(symlinkZip, "symlink.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, symlinkErr.exitCode)

        // STORED with data descriptor flag (0x0008)
        val storedDdZip =
            ByteArrayOutputStream()
                .also { baos ->
                    ZipOutputStream(baos).use { zos ->
                        val data = "abc".toByteArray()
                        val e = ZipEntry("s.txt").apply {
                            method = ZipEntry.STORED
                            size = data.size.toLong()
                            compressedSize = data.size.toLong()
                            crc =
                                java.util.zip
                                    .CRC32()
                                    .apply { update(data) }
                                    .value
                        }
                        zos.putNextEntry(e)
                        zos.write(data)
                        zos.closeEntry()
                    }
                }.toByteArray()
        val ddBuf = ByteBuffer.wrap(storedDdZip).order(ByteOrder.LITTLE_ENDIAN)
        val ddCdOffset = ddBuf.getInt(storedDdZip.size - 22 + 16)
        ddBuf.putShort(ddCdOffset + 8, (ddBuf.getShort(ddCdOffset + 8).toInt() or 0x0008).toShort())
        val storedDdErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(storedDdZip, "stored-dd.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, storedDdErr.exitCode)

        // Direct file/dir collisions: foo vs foo/, foo vs foo/bar, foo/bar vs foo
        val directSeen = mutableSetOf("foo/")
        val directColErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.validateEntryName("foo", directSeen)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, directColErr.exitCode)

        val ancestorZip =
            ByteArrayOutputStream()
                .also { baos ->
                    ZipOutputStream(baos).use { zos ->
                        zos.putNextEntry(ZipEntry("foo"))
                        zos.write(byteArrayOf(1))
                        zos.closeEntry()
                        zos.putNextEntry(ZipEntry("foo/bar"))
                        zos.write(byteArrayOf(2))
                        zos.closeEntry()
                    }
                }.toByteArray()
        val ancestorErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(ancestorZip, "collision.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, ancestorErr.exitCode)

        val reverseZip =
            ByteArrayOutputStream()
                .also { baos ->
                    ZipOutputStream(baos).use { zos ->
                        zos.putNextEntry(ZipEntry("foo/bar"))
                        zos.write(byteArrayOf(2))
                        zos.closeEntry()
                        zos.putNextEntry(ZipEntry("foo"))
                        zos.write(byteArrayOf(1))
                        zos.closeEntry()
                    }
                }.toByteArray()
        val reverseErr =
            assertThrows(SbobFailureException::class.java) {
                ZipHygieneScanner.scanBytes(reverseZip, "reverse-collision.jar")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, reverseErr.exitCode)
    }

    @Test
    fun `Elf64Support masks e_shentsize for stripped binaries and rejects overlap with PT_DYNAMIC or program headers`(
        @TempDir tempDir: Path,
    ) {
        val stripped = ByteArray(128)
        val sBuf = ByteBuffer.wrap(stripped).order(ByteOrder.LITTLE_ENDIAN)
        stripped[0] = 0x7F
        stripped[1] = 'E'.code.toByte()
        stripped[2] = 'L'.code.toByte()
        stripped[3] = 'F'.code.toByte()
        stripped[4] = 2
        stripped[5] = 1
        sBuf.putLong(32, 64L) // e_phoff
        sBuf.putShort(54, 56) // e_phentsize
        sBuf.putShort(56, 1) // e_phnum
        sBuf.putShort(58, 0) // e_shentsize = 0 (section-stripped)
        sBuf.putInt(64, 1) // PT_LOAD
        sBuf.putLong(64 + 8, 0L)
        sBuf.putLong(64 + 32, 128L)

        val withShentsize = stripped.copyOf()
        ByteBuffer
            .wrap(withShentsize)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putShort(58, 64) // e_shentsize = 64

        val p1 = tempDir.resolve("stripped.elf")
        val p2 = tempDir.resolve("shentsize.elf")
        Files.write(p1, stripped)
        Files.write(p2, withShentsize)
        assertEquals(
            Elf64Support.inspect(p1, ".note.sbob").canonicalBinarySha256,
            Elf64Support.inspect(p2, ".note.sbob").canonicalBinarySha256,
        )

        // Section overlapping PT_DYNAMIC outside PT_LOAD must be rejected
        val shstr = "\u0000.shstrtab\u0000.note.sbob\u0000".toByteArray(Charsets.US_ASCII)
        val shoff = 256
        val dynOff = 192L
        val elf = ByteArray(shoff + 3 * 64)
        val eBuf = ByteBuffer.wrap(elf).order(ByteOrder.LITTLE_ENDIAN)
        elf[0] = 0x7F
        elf[1] = 'E'.code.toByte()
        elf[2] = 'L'.code.toByte()
        elf[3] = 'F'.code.toByte()
        elf[4] = 2
        elf[5] = 1
        eBuf.putLong(32, 64L)
        eBuf.putLong(40, shoff.toLong())
        eBuf.putShort(54, 56)
        eBuf.putShort(56, 2) // PT_LOAD + PT_DYNAMIC
        eBuf.putShort(58, 64)
        eBuf.putShort(60, 3)
        eBuf.putShort(62, 1)
        // PHDR 0: PT_LOAD covering [0..176)
        eBuf.putInt(64, 1)
        eBuf.putLong(64 + 8, 0L)
        eBuf.putLong(64 + 32, 176L)
        // PHDR 1: PT_DYNAMIC covering [192..208)
        eBuf.putInt(120, 2)
        eBuf.putLong(120 + 8, dynOff)
        eBuf.putLong(120 + 32, 16L)
        shstr.copyInto(elf, 216)
        // .shstrtab
        eBuf.putInt(shoff + 64, 1)
        eBuf.putInt(shoff + 64 + 4, 3)
        eBuf.putLong(shoff + 64 + 24, 216L)
        eBuf.putLong(shoff + 64 + 32, shstr.size.toLong())
        // .note.sbob overlapping PT_DYNAMIC at [192..200)
        eBuf.putInt(shoff + 128, 11)
        eBuf.putInt(shoff + 128 + 4, 1)
        eBuf.putLong(shoff + 128 + 24, dynOff)
        eBuf.putLong(shoff + 128 + 32, 8L)
        val dynElf = tempDir.resolve("dyn-overlap.elf")
        Files.write(dynElf, elf)
        val dynErr =
            assertThrows(SbobFailureException::class.java) {
                Elf64Support.inspect(dynElf, ".note.sbob")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, dynErr.exitCode)
    }

    private fun minimalZipBytes(
        name: String,
        content: ByteArray,
    ): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry(name))
            zos.write(content)
            zos.closeEntry()
        }
        return baos.toByteArray()
    }
}
