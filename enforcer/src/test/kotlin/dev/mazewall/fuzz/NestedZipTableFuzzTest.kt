package dev.mazewall.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import dev.mazewall.ffi.enforcer.internal.NestedZipTable
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.nio.charset.CharacterCodingException
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals

class NestedZipTableFuzzTest {
    @FuzzTest(maxDuration = "5s")
    fun fuzzValidateRawBytes(data: ByteArray) {
        try {
            NestedZipTable(data).validate()
        } catch (_: IllegalArgumentException) {
            // Expected fail-closed rejection for malformed ZIP bytes.
        } catch (_: CharacterCodingException) {
            // Expected fail-closed rejection for invalid UTF-8 entry names.
        }
    }

    @FuzzTest(maxDuration = "5s")
    fun fuzzValidateMutatedZip(provider: FuzzedDataProvider) {
        val base = minimalStoredZip("entry.txt", "hello".toByteArray(Charsets.UTF_8))
        val mutateCount = provider.consumeInt(0, 8)
        repeat(mutateCount) {
            val offset = provider.consumeInt(0, base.lastIndex)
            base[offset] = provider.consumeByte()
        }
        try {
            NestedZipTable(base).validate()
        } catch (_: IllegalArgumentException) {
            // Expected fail-closed rejection for mutated ZIP structure.
        } catch (_: CharacterCodingException) {
            // Expected fail-closed rejection for invalid UTF-8 entry names.
        }
    }

    @Test
    fun `regression seeds validate minimal stored zip and reject truncated inputs`() {
        val valid = minimalStoredZip("a.txt", "mazewall".toByteArray(Charsets.UTF_8))
        val entries = NestedZipTable(valid).validate()
        assertEquals(setOf("a.txt"), entries.keys)

        assertThrows<IllegalArgumentException> { NestedZipTable(ByteArray(0)).validate() }
        assertThrows<IllegalArgumentException> { NestedZipTable(ByteArray(21)).validate() }
        assertThrows<IllegalArgumentException> { NestedZipTable(valid.copyOf(valid.size - 1)).validate() }
    }

    private fun minimalStoredZip(
        name: String,
        content: ByteArray,
    ): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zip ->
            zip.setMethod(ZipOutputStream.STORED)
            val entry = ZipEntry(name).apply {
                size = content.size.toLong()
                compressedSize = content.size.toLong()
                val crc = java.util.zip.CRC32()
                crc.update(content)
                this.crc = crc.value
            }
            zip.putNextEntry(entry)
            zip.write(content)
            zip.closeEntry()
        }
        return baos.toByteArray()
    }
}
