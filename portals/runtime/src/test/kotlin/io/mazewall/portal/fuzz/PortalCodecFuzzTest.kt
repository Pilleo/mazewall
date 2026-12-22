package io.mazewall.portal.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import io.mazewall.portal.PortalCodec
import io.mazewall.portal.PortalMalformedPayloadException
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals

class PortalCodecFuzzTest {
    @FuzzTest(maxDuration = "5s")
    fun fuzzReaderOperations(provider: FuzzedDataProvider) {
        val opCount = provider.consumeInt(1, 12)
        val ops = IntArray(opCount) { provider.consumeInt(0, OP_COUNT - 1) }
        val payload = provider.consumeRemainingAsBytes()
        val reader = PortalCodec.Reader(payload, "fuzz")
        try {
            for (op in ops) {
                executeOp(reader, op)
            }
            reader.requireExhausted()
        } catch (_: PortalMalformedPayloadException) {
            // Expected fail-closed rejection for malformed portal payloads.
        } catch (_: IllegalArgumentException) {
            // Expected fail-closed rejection for invalid arguments.
        }
    }

    private fun executeOp(
        reader: PortalCodec.Reader,
        op: Int,
    ) {
        when (op) {
            0 -> reader.boolean()
            1 -> reader.byte()
            2 -> reader.short()
            3 -> reader.int()
            4 -> reader.long()
            5 -> reader.float()
            6 -> reader.double()
            7 -> reader.char()
            8 -> reader.bytes()
            9 -> reader.string()
            10 -> reader.uuid()
            11 -> reader.instant()
            12 -> reader.bigDecimal()
            13 -> reader.collectionCount()
            else -> reader.map(reader::string, reader::int)
        }
    }

    @Test
    fun `regression seeds validate canonical values and reject malformed payloads`() {
        val encoded = PortalCodec.concat(
            listOf(
                PortalCodec.encodeBoolean(true),
                PortalCodec.encodeInt(42),
                PortalCodec.encodeString("mazewall"),
            ),
        )
        val reader = PortalCodec.Reader(encoded)
        assertEquals(true, reader.boolean())
        assertEquals(42, reader.int())
        assertEquals("mazewall", reader.string())
        reader.requireExhausted()

        assertThrows<PortalMalformedPayloadException> { PortalCodec.Reader(byteArrayOf(2)).boolean() }
        assertThrows<PortalMalformedPayloadException> {
            PortalCodec.Reader(PortalCodec.encodeBytes(byteArrayOf(0xFF.toByte(), 0xFE.toByte()))).string()
        }
        assertThrows<PortalMalformedPayloadException> {
            PortalCodec.Reader(PortalCodec.encodeInt(PortalCodec.MAX_COLLECTION_ELEMENTS + 1)).collectionCount()
        }
        assertThrows<PortalMalformedPayloadException> { PortalCodec.Reader(byteArrayOf(0)).requireExhausted() }
    }

    private companion object {
        const val OP_COUNT = 15
    }
}
