package dev.mazewall.platform.socket

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BoundedWireCodecTest {
    private fun frameBytes(block: (BoundedWireWriter) -> Unit): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            block(BoundedWireWriter(data))
            data.flush()
        }
        return out.toByteArray()
    }

    private fun readerOf(bytes: ByteArray): BoundedWireReader = BoundedWireReader(DataInputStream(ByteArrayInputStream(bytes)))

    @Test
    fun `round-trips bytes, strings, nullable strings, lists, and maps`() {
        val bytes = frameBytes { writer ->
            writer.writeBytes(byteArrayOf(1, 2, 3), maxBytes = 8)
            writer.writeUtf8("hello-world", maxBytes = 32)
            writer.writeNullableUtf8(null, maxBytes = 32)
            writer.writeNullableUtf8("", maxBytes = 32)
            writer.writeNullableUtf8("non-empty", maxBytes = 32)
            writer.writeList(listOf("a", "b"), maxItems = 4) { w, item -> w.writeUtf8(item, maxBytes = 8) }
            writer.writeStringMap(linkedMapOf("k1" to "v1", "k2" to "v2"), maxItems = 4, maxStringBytes = 8)
        }
        val reader = readerOf(bytes)
        assertContentEquals(byteArrayOf(1, 2, 3), reader.readBytes(maxBytes = 8))
        assertEquals("hello-world", reader.readUtf8(maxBytes = 32))
        assertNull(reader.readNullableUtf8(maxBytes = 32))
        assertEquals("", reader.readNullableUtf8(maxBytes = 32))
        assertEquals("non-empty", reader.readNullableUtf8(maxBytes = 32))
        assertEquals(listOf("a", "b"), reader.readList(maxItems = 4) { it.readUtf8(maxBytes = 8) })
        assertEquals(mapOf("k1" to "v1", "k2" to "v2"), reader.readStringMap(maxItems = 4, maxStringBytes = 8))
    }

    @Test
    fun `rejects out-of-bounds lengths and negative counts before allocation`() {
        val oversized = frameBytes { it.output.writeInt(100) }
        assertFailsWith<IOException> { readerOf(oversized).readBytes(maxBytes = 10) }
        assertFailsWith<IOException> { readerOf(oversized).readUtf8(maxBytes = 10) }
        assertFailsWith<IOException> { readerOf(oversized).readNullableUtf8(maxBytes = 10) }
        assertFailsWith<IOException> { readerOf(oversized).readList(maxItems = 10) { it.input.readInt() } }
        assertFailsWith<IOException> { readerOf(oversized).readStringMap(maxItems = 10, maxStringBytes = 10) }

        val negative = frameBytes { it.output.writeInt(-2) }
        assertFailsWith<IOException> { readerOf(negative).readBytes(maxBytes = 10) }
        assertFailsWith<IOException> { readerOf(negative).readNullableUtf8(maxBytes = 10) }
    }

    @Test
    fun `rejects malformed UTF-8 sequences`() {
        val badUtf8 = byteArrayOf(0xC0.toByte(), 0xAF.toByte())
        val framed = frameBytes { it.writeBytes(badUtf8, maxBytes = 8) }
        assertFailsWith<IOException> { readerOf(framed).readUtf8(maxBytes = 8, label = "test field") }
        assertFailsWith<IOException> { readerOf(framed).readNullableUtf8(maxBytes = 8, label = "test field") }
    }

    @Test
    fun `writer rejects oversized payloads and collections`() {
        frameBytes { writer ->
            assertFailsWith<IllegalArgumentException> { writer.writeBytes(ByteArray(9), maxBytes = 8) }
            assertFailsWith<IllegalArgumentException> { writer.writeUtf8("123456789", maxBytes = 8) }
            assertFailsWith<IllegalArgumentException> { writer.writeBoundedSize(5, maxItems = 4) }
            assertFailsWith<IllegalArgumentException> { writer.writeBoundedSize(-1, maxItems = 4) }
        }
    }

    @Test
    fun `readCanonicalBoolean accepts only 0 and 1 and rejects 2 through 255`() {
        assertFalse(readerOf(byteArrayOf(0)).readCanonicalBoolean())
        assertTrue(readerOf(byteArrayOf(1)).readCanonicalBoolean())
        for (raw in 2..255) {
            assertFailsWith<IOException> {
                readerOf(byteArrayOf(raw.toByte())).readCanonicalBoolean("flag")
            }
        }
    }

    @Test
    fun `readStringMap round-trips unique keys and rejects duplicate keys`() {
        val valid = frameBytes { writer ->
            writer.writeStringMap(linkedMapOf("a" to "1", "b" to "2"), 10, 32)
        }
        assertEquals(mapOf("a" to "1", "b" to "2"), readerOf(valid).readStringMap(10, 32))

        val duplicate = frameBytes { writer ->
            writer.writeBoundedSize(2, 10)
            writer.writeUtf8("k", 32)
            writer.writeUtf8("v1", 32)
            writer.writeUtf8("k", 32)
            writer.writeUtf8("v2", 32)
        }
        assertFailsWith<IOException> {
            readerOf(duplicate).readStringMap(10, 32)
        }
    }
}
