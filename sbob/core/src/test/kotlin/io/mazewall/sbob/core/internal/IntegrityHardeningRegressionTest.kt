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
