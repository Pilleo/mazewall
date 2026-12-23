package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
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

        val scan = ZipHygieneScanner.scanBytes(modified, "comment-spoof.jar")
        assertEquals(listOf("hello.txt"), scan.entryNames)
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
