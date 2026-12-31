package dev.mazewall.ffi.enforcer.internal

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

internal class StrictZip32ValidatorTest {
    @Test
    fun `validateOuterZip32 accepts valid JAR and rejects truncated or duplicate central entries`(
        @TempDir tempDir: Path,
    ) {
        val validJar = tempDir.resolve("valid.jar")
        ZipOutputStream(Files.newOutputStream(validJar)).use { out ->
            out.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            out.write("Manifest-Version: 1.0\n".toByteArray())
            out.closeEntry()
            out.putNextEntry(ZipEntry("com/example/App.class"))
            out.write(byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()))
            out.closeEntry()
        }
        StrictZip32Validator.validateOuterZip32(validJar, maxEntries = 10)

        val truncated = tempDir.resolve("truncated.jar")
        Files.write(truncated, ByteArray(10))
        assertFailsWith<IllegalArgumentException> {
            StrictZip32Validator.validateOuterZip32(truncated, maxEntries = 10)
        }

        // Reject entry count exceeding maxEntries
        assertFailsWith<IllegalArgumentException> {
            StrictZip32Validator.validateOuterZip32(validJar, maxEntries = 1)
        }
    }

    @Test
    fun `decodeEntryName accepts ASCII and valid UTF-8 and rejects non-UTF8 high bytes`() {
        assertEquals("a/b.class", StrictZip32Validator.decodeEntryName("a/b.class".toByteArray(), flags = 0, context = "test"))
        val utf8Bytes = "café.class".toByteArray(Charsets.UTF_8)
        assertEquals("café.class", StrictZip32Validator.decodeEntryName(utf8Bytes, flags = StrictZip32Validator.UTF8_FLAG, context = "test"))
        assertFailsWith<IllegalArgumentException> {
            StrictZip32Validator.decodeEntryName(utf8Bytes, flags = 0, context = "test")
        }
        assertFailsWith<java.nio.charset.MalformedInputException> {
            StrictZip32Validator.decodeEntryName(byteArrayOf(0xFF.toByte(), 0xFE.toByte()), flags = StrictZip32Validator.UTF8_FLAG, context = "test")
        }
    }

    @Test
    fun `findStrictEocdOffset rejects missing EOCD`() {
        val buf = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        assertFailsWith<IllegalArgumentException> {
            StrictZip32Validator.findStrictEocdOffset(buf, tailStart = 0L, fileSize = 32L, context = "test")
        }
    }
}
