package io.mazewall.portal.wire
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.PortalMalformedPayloadException
import java.math.BigDecimal
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Collections
import java.util.LinkedHashSet
import java.util.UUID
import kotlin.math.abs

/**
 * Length-prefixed binary encoding for generated portal stubs.
 * Built-in ECHO/CHECKSUM frames stay raw; do not mix the two layouts.
 */
@MazewallInternal
public object PortalCodec {
    public const val MAX_PAYLOAD_BYTES: Int = 8 * 1024 * 1024
    public const val MAX_FDS: Int = 8
    public const val MAX_COLLECTION_ELEMENTS: Int = 16_384
    public const val MAX_DECIMAL_PRECISION: Int = 1_024
    public const val MAX_DECIMAL_SCALE: Int = 4_096
    public const val MAX_BIG_INTEGER_BYTES: Int = 4_096
    private const val SHORT_BYTES: Int = 2
    private const val INT_BYTES: Int = 4
    private const val LONG_BYTES: Int = 8
    private const val VARINT_BYTE_SHIFT: Int = 7
    private const val VARINT_MAX_SHIFT: Int = 28
    private const val VARINT_VALUE_MASK: Int = 0x7f
    private const val VARINT_CONT_BIT: Int = 0x80
    private const val NODE_CHARGE = 96L
    private const val COLLECTION_ENTRY_CHARGE = 192L
    private const val STRING_BYTE_CHARGE = 8L
    private const val MAX_DECIMAL_BYTES: Int = 4_096

    @JvmOverloads
    public fun <T> buildUniqueSet(
        items: List<() -> T>,
        context: String? = null,
    ): Set<T> {
        val out = LinkedHashSet<T>(items.size)
        for (item in items) {
            val value = item()
            if (!out.add(value)) {
                throw PortalMalformedPayloadException("duplicate set element", context)
            }
        }
        return Collections.unmodifiableSet(out)
    }

    @JvmOverloads
    public fun requireCapabilityCount(
        actual: Int,
        expected: Int,
        context: String? = null,
    ) {
        if (actual != expected) {
            throw PortalMalformedPayloadException("expected $expected granted capabilities, received $actual", context)
        }
    }

    public fun encodeBoolean(value: Boolean): ByteArray = byteArrayOf(if (value) 1 else 0)

    public fun encodeByte(value: Byte): ByteArray = byteArrayOf(value)

    public fun encodeShort(value: Short): ByteArray =
        ByteBuffer
        .allocate(SHORT_BYTES)
        .order(ByteOrder.BIG_ENDIAN)
        .putShort(value)
        .array()

    public fun encodeInt(value: Int): ByteArray =
        ByteBuffer
        .allocate(INT_BYTES)
        .order(ByteOrder.BIG_ENDIAN)
        .putInt(value)
        .array()

    public fun encodeLong(value: Long): ByteArray =
        ByteBuffer
        .allocate(LONG_BYTES)
        .order(ByteOrder.BIG_ENDIAN)
        .putLong(value)
        .array()

    public fun encodeFloat(value: Float): ByteArray = encodeInt(value.toRawBits())

    public fun encodeDouble(value: Double): ByteArray = encodeLong(value.toRawBits())

    public fun encodeChar(value: Char): ByteArray = encodeShort(value.code.toShort())

    public fun encodeString(value: String): ByteArray = encodeBytes(value.toByteArray(StandardCharsets.UTF_8))

    public fun encodeBytes(value: ByteArray): ByteArray {
        require(value.size <= Int.MAX_VALUE - INT_BYTES) {
            "byte array length ${value.size} overflows portal frame length"
        }
        val out = ByteBuffer.allocate(INT_BYTES + value.size).order(ByteOrder.BIG_ENDIAN)
        out.putInt(value.size)
        out.put(value)
        return out.array()
    }

    public fun concat(parts: List<ByteArray>): ByteArray {
        val totalSize = parts.sumOf { it.size.toLong() }
        require(totalSize in 0..Int.MAX_VALUE) { "total size $totalSize exceeds Int.MAX_VALUE" }
        val out = ByteArray(totalSize.toInt())
        var at = 0
        for (part in parts) {
            part.copyInto(out, at)
            at += part.size
        }
        return out
    }

    @MazewallInternal
    public class Reader
        @JvmOverloads
        constructor(
            private val buf: ByteArray,
            context: String? = null,
        ) {
        private var pos: Int = 0
        private var currentContext: String? = context
        private var remainingCollectionElements = PortalRequestWriter.DEFAULT_MAX_TOTAL_ELEMENTS
        private val replyMeter = PortalReplyBudget.current()

        public fun <T> inContext(
            segment: String,
            block: () -> T,
        ): T {
            val previous = currentContext
            charge(NODE_CHARGE + 2L * ((previous?.length ?: 0).toLong() + segment.length + 1))
            currentContext = if (previous.isNullOrBlank()) segment else "$previous.$segment"
            return try {
                block()
            } finally {
                currentContext = previous
            }
        }

        public fun boolean(): Boolean =
            when (byte().toInt()) {
                0 -> false
                1 -> true
                else -> throw malformed("noncanonical boolean byte")
            }

        public fun byte(): Byte {
            requireRemaining(1)
            return buf[pos++]
        }

        public fun short(): Short {
            requireRemaining(SHORT_BYTES)
            val v = ByteBuffer.wrap(buf, pos, SHORT_BYTES).order(ByteOrder.BIG_ENDIAN).short
            pos += SHORT_BYTES
            return v
        }

        public fun int(): Int {
            requireRemaining(INT_BYTES)
            val v = ByteBuffer.wrap(buf, pos, INT_BYTES).order(ByteOrder.BIG_ENDIAN).int
            pos += INT_BYTES
            return v
        }

        public fun varint(): Int {
            var result = 0
            var shift = 0
            while (shift <= VARINT_MAX_SHIFT) {
                val raw = byte().toInt() and 0xff
                validateVarintByte(this, shift, raw)
                result = result or ((raw and VARINT_VALUE_MASK) shl shift)
                if ((raw and VARINT_CONT_BIT) == 0) return result
                shift += VARINT_BYTE_SHIFT
            }
            throw malformed("varint exceeds maximum length")
        }

        public fun long(): Long {
            requireRemaining(LONG_BYTES)
            val v = ByteBuffer.wrap(buf, pos, LONG_BYTES).order(ByteOrder.BIG_ENDIAN).long
            pos += LONG_BYTES
            return v
        }

        public fun float(): Float = Float.fromBits(int())

        public fun double(): Double = Double.fromBits(long())

        public fun char(): Char {
            val decoded = short().toInt().toChar()
            if (decoded.isSurrogate()) {
                throw malformed("unpaired UTF-16 surrogate char")
            }
            return decoded
        }

        public fun bytes(): ByteArray = readBytes(MAX_PAYLOAD_BYTES, PayloadShape.BYTES)

        internal fun readBytes(
            maxBytes: Int,
            shape: PayloadShape,
        ): ByteArray {
            val n = int()
            if (n !in 0..MAX_PAYLOAD_BYTES || n > buf.size - pos) {
                throw malformed("portal codec underrun")
            }
            if (n > maxBytes) throw malformed("portal ${shape.label} exceeds $maxBytes bytes")
            val allocated = NODE_CHARGE + Math.multiplyExact(n.toLong(), shape.bytesPerInputByte)
            val work = if (shape == PayloadShape.DECIMAL) Math.addExact(allocated, Math.multiplyExact(n.toLong(), n.toLong())) else allocated
            charge(allocated, work)
            val slice = buf.copyOfRange(pos, pos + n)
            pos += n
            return slice
        }

        public fun string(): String = readString(MAX_PAYLOAD_BYTES, PayloadShape.STRING)

        private fun readString(
            maxBytes: Int,
            shape: PayloadShape,
        ): String {
            val raw = readBytes(maxBytes, shape)
            return try {
                io.mazewall.platform.socket.StrictUtf8
                    .decode(raw)
            } catch (invalid: CharacterCodingException) {
                throw malformed("malformed UTF-8 string", invalid)
            }
        }

        public fun uuid(): UUID =
            try {
                UUID.fromString(string())
            } catch (invalid: IllegalArgumentException) {
                throw malformed("malformed UUID value", invalid)
            }

        public fun instant(): Instant =
            try {
                Instant.parse(string())
            } catch (invalid: DateTimeParseException) {
                throw malformed("malformed Instant value", invalid)
            }

        internal fun readPrimitiveArraySlice(elementBytes: Int): Pair<Int, ByteBuffer> {
            val count = int()
            val error = validatePrimitiveArrayCount(count, elementBytes, remainingCollectionElements, buf.size - pos)
            if (error != null) throw malformed(error)
            val dataBytes = Math.multiplyExact(count.toLong(), elementBytes.toLong())
            charge(Math.addExact(NODE_CHARGE, dataBytes))
            remainingCollectionElements -= count
            val data = ByteBuffer.wrap(buf, pos, dataBytes.toInt()).order(ByteOrder.BIG_ENDIAN)
            pos += dataBytes.toInt()
            return count to data
        }

        public fun <T> set(decodeElement: () -> T): Set<T> = Collections.unmodifiableSet(mutableSet(decodeElement))

        public fun <T> mutableSet(decodeElement: () -> T): MutableSet<T> {
            val count = collectionCount()
            val out = LinkedHashSet<T>(count)
            repeat(count) {
                val element = decodeElement()
                if (!out.add(element)) throw malformed("duplicate set element")
            }
            return out
        }

        public fun bigDecimal(): BigDecimal {
            val parsed = readString(MAX_DECIMAL_BYTES, PayloadShape.DECIMAL).toBigDecimalOrNull() ?: throw malformed("malformed BigDecimal value")
            if (parsed.precision() > MAX_DECIMAL_PRECISION || abs(parsed.scale().toLong()) > MAX_DECIMAL_SCALE.toLong()) {
                throw malformed("BigDecimal exceeds precision/scale bounds")
            }
            return parsed
        }

        public fun <E : Enum<E>> enumValue(enumClass: Class<E>): E =
            try {
                java.lang.Enum.valueOf(enumClass, string())
            } catch (invalid: IllegalArgumentException) {
                throw malformed("unknown enum constant for ${enumClass.name}", invalid)
            }

        public fun <K, V> map(
            decodeKey: () -> K,
            decodeValue: () -> V,
        ): Map<K, V> = mutableMap(decodeKey, decodeValue)

        public fun <K, V> mutableMap(
            decodeKey: () -> K,
            decodeValue: () -> V,
        ): MutableMap<K, V> {
            val count = collectionCount()
            val out = LinkedHashMap<K, V>(count)
            repeat(count) {
                val key = decodeKey()
                if (out.containsKey(key)) throw malformed("duplicate map key")
                out[key] = decodeValue()
            }
            return out
        }

        /** Reads a bounded collection cardinality before decoding its members. */
        public fun collectionCount(): Int {
            val count = int()
            if (count !in 0..MAX_COLLECTION_ELEMENTS) {
                throw malformed("portal collection count $count exceeds $MAX_COLLECTION_ELEMENTS")
            }
            if (count > remainingCollectionElements) {
                throw malformed("portal aggregate collection count exceeds ${PortalRequestWriter.DEFAULT_MAX_TOTAL_ELEMENTS}")
            }
            // Includes intermediate and final lists/maps, boxing, iterators and deferred element closures.
            charge(NODE_CHARGE + Math.multiplyExact(count.toLong(), COLLECTION_ENTRY_CHARGE))
            remainingCollectionElements -= count
            return count
        }

        /** True only after a decoder has consumed this payload exactly. */
        public fun exhausted(): Boolean = pos == buf.size

        public fun requireExhausted() {
            if (pos != buf.size) {
                throw malformed("trailing payload bytes (${buf.size - pos} unconsumed)")
            }
        }

        private fun requireRemaining(size: Int) {
            if (size < 0 || size > buf.size - pos) {
                throw malformed("portal codec underrun")
            }
            charge(NODE_CHARGE)
        }

        private fun charge(
            bytes: Long,
            work: Long = bytes,
        ) {
            if (replyMeter?.tryCharge(bytes, work) == false) throw malformed("portal reply decode budget exhausted")
        }

        internal fun malformed(
            message: String,
            cause: Throwable? = null,
        ): PortalMalformedPayloadException = PortalMalformedPayloadException(message, currentContext, cause)
    }

    internal enum class PayloadShape(
        val label: String,
        val bytesPerInputByte: Long,
    ) {
        BYTES("byte array", 1),
        STRING("string", STRING_BYTE_CHARGE),
        DECIMAL("decimal", STRING_BYTE_CHARGE),
        BIG_INTEGER("BigInteger", STRING_BYTE_CHARGE),
    }
}

private const val VARINT_MAX_SHIFT_TOP: Int = 28
private const val VARINT_CONT_BIT_TOP: Int = 0x80
private const val VARINT_VALUE_MASK_TOP: Int = 0x7f
private const val VARINT_LAST_BYTE_MAX_TOP: Int = 0x07

private fun validateVarintByte(
    reader: PortalCodec.Reader,
    shift: Int,
    raw: Int,
) {
    val reason =
        when {
            shift == VARINT_MAX_SHIFT_TOP && (raw and VARINT_CONT_BIT_TOP) != 0 -> "varint exceeds 32-bit unsigned range"
            shift == VARINT_MAX_SHIFT_TOP && (raw and VARINT_VALUE_MASK_TOP) > VARINT_LAST_BYTE_MAX_TOP -> "varint overflows non-negative Int"
            shift > 0 && raw == 0 -> "noncanonical overlong varint"
            else -> null
        }
    if (reason != null) throw reader.malformed(reason)
}

private fun validatePrimitiveArrayCount(
    count: Int,
    elementBytes: Int,
    remainingCollectionElements: Int,
    availableBytes: Int,
): String? =
    when {
        count !in 0..PortalCodec.MAX_COLLECTION_ELEMENTS ->
            "portal collection count $count exceeds ${PortalCodec.MAX_COLLECTION_ELEMENTS}"
        count > remainingCollectionElements ->
            "portal aggregate collection count exceeds ${PortalRequestWriter.DEFAULT_MAX_TOTAL_ELEMENTS}"
        Math.multiplyExact(count.toLong(), elementBytes.toLong()) > PortalCodec.MAX_PAYLOAD_BYTES.toLong() ||
            Math.multiplyExact(count.toLong(), elementBytes.toLong()) > availableBytes.toLong() ->
            "portal codec underrun"
        else -> null
    }
