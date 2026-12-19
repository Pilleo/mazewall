package io.mazewall.platform.socket

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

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
}
