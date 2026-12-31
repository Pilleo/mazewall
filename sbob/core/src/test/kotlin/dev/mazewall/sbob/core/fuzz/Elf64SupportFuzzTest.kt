package dev.mazewall.sbob.core.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import dev.mazewall.sbob.core.internal.Elf64Support
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class Elf64SupportFuzzTest {
    private lateinit var tmpElf: Path

    @BeforeAll
    fun setupTempFile() {
        tmpElf = Files.createTempFile("mazewall-elf-fuzz-", ".bin")
    }

    @AfterAll
    fun cleanupTempFile() {
        if (::tmpElf.isInitialized) {
            Files.deleteIfExists(tmpElf)
        }
    }

    @FuzzTest(maxDuration = "5s")
    fun fuzzInspectElf(provider: FuzzedDataProvider) {
        val addMagic = provider.consumeBoolean()
        val raw = provider.consumeBytes(MAX_FUZZ_BYTES)
        val payload =
            if (addMagic) {
                ByteArray(ELF_PREFIX.size + raw.size).also { out ->
                    ELF_PREFIX.copyInto(out)
                    raw.copyInto(out, ELF_PREFIX.size)
                }
            } else {
                raw
            }
        Files.write(tmpElf, payload)
        try {
            Elf64Support.inspect(tmpElf, ".note.sbob")
        } catch (_: SbobFailureException) {
            // Expected fail-closed rejection for invalid ELF64 inputs.
        } catch (_: IOException) {
            // Expected I/O failure on malformed offsets.
        }
    }

    @Test
    fun `regression seeds reject truncated invalid magic and overflowing headers`() {
        Files.write(tmpElf, ByteArray(0))
        assertThrows<SbobFailureException> { Elf64Support.inspect(tmpElf, ".note.sbob") }

        Files.write(tmpElf, ByteArray(64))
        assertThrows<SbobFailureException> { Elf64Support.inspect(tmpElf, ".note.sbob") }

        val overflowing =
            ByteBuffer
                .allocate(64)
                .order(ByteOrder.LITTLE_ENDIAN)
                .apply {
                    put(ELF_PREFIX)
                    putLong(32, Long.MAX_VALUE)
                    putShort(54, 56)
                    putShort(56, 2)
                }.array()
        Files.write(tmpElf, overflowing)
        assertThrows<SbobFailureException> { Elf64Support.inspect(tmpElf, ".note.sbob") }
    }

    private companion object {
        const val MAX_FUZZ_BYTES = 65_536
        val ELF_PREFIX = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 2, 1)
    }
}
