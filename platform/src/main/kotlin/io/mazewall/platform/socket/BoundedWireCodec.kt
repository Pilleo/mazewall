package io.mazewall.platform.socket

import io.mazewall.platform.lifecycle.MazewallInternal
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/**
 * Bounded binary wire reader over [DataInputStream]. Every variable-sized allocation is
 * range-checked before allocation and UTF-8 decoding rejects malformed sequences.
 */
@JvmInline
@MazewallInternal
public value class BoundedWireReader(
    public val input: DataInputStream,
) {
    public fun readCanonicalBoolean(label: String = "boolean"): Boolean =
        when (val raw = input.readUnsignedByte()) {
            0 -> false
            1 -> true
            else -> throw IOException("Noncanonical $label byte: $raw")
        }

    public fun readBoundedInt(
        range: IntRange,
        label: String,
    ): Int {
        val value = input.readInt()
        if (value !in range) throw IOException("Invalid $label: $value")
        return value
    }

    public fun readBytes(
        maxBytes: Int,
        label: String = "bytes",
    ): ByteArray {
        val length = readBoundedInt(0..maxBytes, "$label length")
        return ByteArray(length).also(input::readFully)
    }

    public fun readUtf8(
        maxBytes: Int,
        label: String = "string",
    ): String = decodeStrictUtf8(readBytes(maxBytes, label), label)

    public fun readNullableUtf8(
        maxBytes: Int,
        label: String = "string",
    ): String? {
        val length = readBoundedInt(-1..maxBytes, "$label length")
        if (length < 0) return null
        val bytes = ByteArray(length).also(input::readFully)
        return decodeStrictUtf8(bytes, label)
    }

    public inline fun <T> readList(
        maxItems: Int,
        label: String = "list",
        readItem: (BoundedWireReader) -> T,
    ): List<T> {
        val count = readBoundedInt(0..maxItems, "$label size")
        val result = ArrayList<T>(count)
        repeat(count) {
            result.add(readItem(this))
        }
        return result
    }

    public fun readStringMap(
        maxItems: Int,
        maxStringBytes: Int,
        label: String = "map",
    ): Map<String, String> {
        val count = readBoundedInt(0..maxItems, "$label size")
        val map = LinkedHashMap<String, String>(count)
        repeat(count) {
            val key = readUtf8(maxStringBytes, "$label key")
            val value = readUtf8(maxStringBytes, "$label value")
            if (map.put(key, value) != null) throw IOException("Duplicate key in $label")
        }
        return map
    }

    private companion object {
        fun decodeStrictUtf8(
            bytes: ByteArray,
            label: String,
        ): String =
            try {
                StrictUtf8.decode(bytes)
            } catch (failure: CharacterCodingException) {
                throw IOException("Invalid UTF-8 in $label", failure)
            }
    }
}

/**
 * Bounded binary wire writer over [DataOutputStream], matching [BoundedWireReader] length framing.
 */
@JvmInline
@MazewallInternal
public value class BoundedWireWriter(
    public val output: DataOutputStream,
) {
    public fun writeBoundedSize(
        size: Int,
        maxItems: Int,
        label: String = "collection",
    ) {
        require(size in 0..maxItems) { "$label size out of bounds: $size" }
        output.writeInt(size)
    }

    public fun writeBytes(
        bytes: ByteArray,
        maxBytes: Int,
        label: String = "bytes",
    ) {
        require(bytes.size <= maxBytes) { "$label exceeds $maxBytes bytes" }
        output.writeInt(bytes.size)
        output.write(bytes)
    }

    public fun writeUtf8(
        value: String,
        maxBytes: Int,
        label: String = "string",
    ) {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= maxBytes) { "$label exceeds $maxBytes UTF-8 bytes" }
        output.writeInt(bytes.size)
        output.write(bytes)
    }

    public fun writeNullableUtf8(
        value: String?,
        maxBytes: Int,
        label: String = "string",
    ) {
        if (value == null) {
            output.writeInt(-1)
        } else {
            writeUtf8(value, maxBytes, label)
        }
    }

    public inline fun <T> writeList(
        items: List<T>,
        maxItems: Int,
        label: String = "list",
        writeItem: (BoundedWireWriter, T) -> Unit,
    ) {
        writeBoundedSize(items.size, maxItems, label)
        for (item in items) {
            writeItem(this, item)
        }
    }

    public fun writeStringMap(
        map: Map<String, String>,
        maxItems: Int,
        maxStringBytes: Int,
        label: String = "map",
    ) {
        writeBoundedSize(map.size, maxItems, label)
        for ((key, value) in map) {
            writeUtf8(key, maxStringBytes, "$label key")
            writeUtf8(value, maxStringBytes, "$label value")
        }
    }

    public fun flush() {
        output.flush()
    }
}
