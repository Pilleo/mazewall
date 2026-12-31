package dev.mazewall.portal.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.wire.PortalCodec
import org.junit.jupiter.api.Assertions.assertArrayEquals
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
        val reencodedParts = ArrayList<ByteArray>(opCount)
        var allCanonical = true
        try {
            for (op in ops) {
                val part = executeOp(reader, op)
                if (part == null) allCanonical = false else reencodedParts.add(part)
            }
            reader.requireExhausted()
        } catch (_: PortalMalformedPayloadException) {
            return
        } catch (_: IllegalArgumentException) {
            return
        }
        if (allCanonical) {
            assertArrayEquals(payload, PortalCodec.concat(reencodedParts))
        }
    }

    private fun executeOp(
        reader: PortalCodec.Reader,
        op: Int,
    ): ByteArray? =
        when (op) {
            0 -> PortalCodec.encodeBoolean(reader.boolean())
            1 -> PortalCodec.encodeByte(reader.byte())
            2 -> PortalCodec.encodeShort(reader.short())
            3 -> PortalCodec.encodeInt(reader.int())
            4 -> PortalCodec.encodeLong(reader.long())
            5 -> PortalCodec.encodeFloat(reader.float())
            6 -> PortalCodec.encodeDouble(reader.double())
            7 -> PortalCodec.encodeChar(reader.char())
            8 -> PortalCodec.encodeBytes(reader.bytes())
            9 -> PortalCodec.encodeString(reader.string())
            10 -> {
                reader.uuid()
                null
            }
            11 -> {
                reader.instant()
                null
            }
            12 -> {
                reader.bigDecimal()
                null
            }
            13 -> PortalCodec.encodeInt(reader.collectionCount())
            else -> {
                val decoded = reader.map(reader::string, reader::int)
                val entries = mutableListOf(PortalCodec.encodeInt(decoded.size))
                decoded.forEach { (k, v) ->
                    entries.add(PortalCodec.encodeString(k))
                    entries.add(PortalCodec.encodeInt(v))
                }
                PortalCodec.concat(entries)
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
