package dev.mazewall.portal.wire
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalMalformedPayloadException
import java.math.BigDecimal
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets
import java.time.Instant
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
    private const val UUID_BYTES: Int = 16
    private const val INSTANT_BYTES: Int = 12
    private const val MAX_INSTANT_NANO: Int = 999_999_999
    private const val BYTE_MASK: Int = 0xff
    private const val SHORT_HIGH_SHIFT: Int = 8
    private const val INT_SHIFT_24: Int = 24
    private const val INT_SHIFT_16: Int = 16
    private const val INT_SHIFT_8: Int = 8
    private const val INT_LAST_BYTE_OFFSET: Int = 3
    private const val LONG_HIGH_SHIFT: Int = 32
    private const val UINT_MASK: Long = 0xffff_ffffL
    private const val INITIAL_CONTEXT_DEPTH: Int = 8
    private val EMPTY_CONTEXT_SEGMENTS: Array<String?> = arrayOfNulls(0)
    private const val VARINT_BYTE_SHIFT: Int = 7
    private const val VARINT_MAX_SHIFT: Int = 28
    private const val VARINT_VALUE_MASK: Int = 0x7f
    private const val VARINT_CONT_BIT: Int = 0x80
    private const val NODE_CHARGE = 96L
    private const val COLLECTION_ENTRY_CHARGE = 192L
    private const val STRING_BYTE_CHARGE = 8L
    private const val MAX_DECIMAL_BYTES: Int = 4_096

    internal class EnumWireTable(
        enumClass: Class<*>,
    ) {
        val byWireOrdinal: Array<Enum<*>>
        val wireOrdinalByDeclOrdinal: IntArray

        init {
            val rawConstants = requireNotNull(enumClass.enumConstants) { "${enumClass.name} is not an enum class" }
            val constants = rawConstants.map { it as Enum<*> }
            val sorted = constants.sortedBy { it.name }
            byWireOrdinal = sorted.toTypedArray()
            wireOrdinalByDeclOrdinal = IntArray(constants.size)
            sorted.forEachIndexed { wireOrdinal, constant ->
                wireOrdinalByDeclOrdinal[constant.ordinal] = wireOrdinal
            }
        }
    }

    private val ENUM_TABLES: ClassValue<EnumWireTable> =
        object : ClassValue<EnumWireTable>() {
            override fun computeValue(type: Class<*>): EnumWireTable = EnumWireTable(type)
        }

    internal fun enumTableFor(enumClass: Class<*>): EnumWireTable = ENUM_TABLES.get(enumClass)

    internal fun readIntAt(
        buf: ByteArray,
        offset: Int,
    ): Int =
        ((buf[offset].toInt() and BYTE_MASK) shl INT_SHIFT_24) or
            ((buf[offset + 1].toInt() and BYTE_MASK) shl INT_SHIFT_16) or
            ((buf[offset + 2].toInt() and BYTE_MASK) shl INT_SHIFT_8) or
            (buf[offset + INT_LAST_BYTE_OFFSET].toInt() and BYTE_MASK)

    internal fun readLongAt(
        buf: ByteArray,
        offset: Int,
    ): Long =
        (readIntAt(buf, offset).toLong() shl LONG_HIGH_SHIFT) or
            (readIntAt(buf, offset + INT_BYTES).toLong() and UINT_MASK)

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

    @JvmOverloads
    public fun requireMinCapabilityCount(
        actual: Int,
        expectedCapabilities: Int,
        context: String? = null,
    ) {
        if (actual < expectedCapabilities || actual > MAX_FDS) {
            throw PortalMalformedPayloadException(
                "expected between $expectedCapabilities and $MAX_FDS descriptors, received $actual",
                context,
            )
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
        ) : PortalPrimitiveReader {
        private var pos: Int = 0
        private val baseContext: String? = context
        private var contextSegments: Array<String?> = EMPTY_CONTEXT_SEGMENTS
        private var contextDepth: Int = 0
        private var contextLen: Long = if (context.isNullOrBlank()) 0L else context.length.toLong()
        private var remainingCollectionElements = PortalRequestWriter.DEFAULT_MAX_TOTAL_ELEMENTS
        private val replyMeter = PortalReplyBudget.current()
        internal val auxiliaryState: ReaderAuxiliaryState = ReaderAuxiliaryState()

        public fun <T> inContext(
            segment: String,
            block: () -> T,
        ): T {
            val prevLen = contextLen
            val addedLen = if (prevLen == 0L) segment.length.toLong() else segment.length.toLong() + 1L
            charge(NODE_CHARGE + 2L * (prevLen + addedLen))
            if (contextDepth == contextSegments.size) {
                val nextSize = if (contextSegments.isEmpty()) INITIAL_CONTEXT_DEPTH else contextSegments.size * 2
                contextSegments = contextSegments.copyOf(nextSize)
            }
            val slot = contextDepth++
            contextSegments[slot] = segment
            contextLen = prevLen + addedLen
            return try {
                block()
            } finally {
                contextSegments[slot] = null
                contextDepth = slot
                contextLen = prevLen
            }
        }

        public override fun boolean(): Boolean =
            when (byte().toInt()) {
                0 -> false
                1 -> true
                else -> throw malformed("noncanonical boolean byte")
            }

        public override fun byte(): Byte {
            requireRemaining(1)
            return buf[pos++]
        }

        public override fun short(): Short {
            requireRemaining(SHORT_BYTES)
            val v = (((buf[pos].toInt() and BYTE_MASK) shl SHORT_HIGH_SHIFT) or (buf[pos + 1].toInt() and BYTE_MASK)).toShort()
            pos += SHORT_BYTES
            return v
        }

        public override fun int(): Int {
            requireRemaining(INT_BYTES)
            val v = readIntAt(buf, pos)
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

        public override fun long(): Long {
            requireRemaining(LONG_BYTES)
            val v = readLongAt(buf, pos)
            pos += LONG_BYTES
            return v
        }

        public override fun float(): Float = Float.fromBits(int())

        public override fun double(): Double = Double.fromBits(long())

        public override fun char(): Char {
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
                val detail =
                    if (n > MAX_PAYLOAD_BYTES) {
                        "portal codec underrun: ${shape.label} length $n exceeds limit of $MAX_PAYLOAD_BYTES bytes (consider using PortalBlob for payloads > 8 MiB)"
                    } else {
                        "portal codec underrun"
                    }
                throw malformed(detail)
            }
            if (n > maxBytes) {
                val hint = if (maxBytes >= MAX_PAYLOAD_BYTES) " (consider using PortalBlob for payloads > 8 MiB)" else ""
                throw malformed("portal ${shape.label} exceeds $maxBytes bytes$hint")
            }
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
                dev.mazewall.platform.socket.StrictUtf8
                    .decode(raw)
            } catch (invalid: CharacterCodingException) {
                throw malformed("malformed UTF-8 string", invalid)
            }
        }

        public fun uuid(): UUID {
            requireRemaining(UUID_BYTES)
            val msb = readLongAt(buf, pos)
            val lsb = readLongAt(buf, pos + LONG_BYTES)
            pos += UUID_BYTES
            return UUID(msb, lsb)
        }

        public fun instant(): Instant {
            requireRemaining(INSTANT_BYTES)
            val epochSecond = readLongAt(buf, pos)
            val nano = readIntAt(buf, pos + LONG_BYTES)
            pos += INSTANT_BYTES
            return decodeInstant(this, epochSecond, nano, MAX_INSTANT_NANO)
        }

        internal fun readPrimitiveArrayRange(elementBytes: Int): Pair<Int, Int> {
            val count = int()
            val error = validatePrimitiveArrayCount(count, elementBytes, remainingCollectionElements, buf.size - pos)
            if (error != null) throw malformed(error)
            val dataBytes = Math.multiplyExact(count.toLong(), elementBytes.toLong())
            charge(Math.addExact(NODE_CHARGE, dataBytes))
            remainingCollectionElements -= count
            val start = pos
            pos += dataBytes.toInt()
            return count to start
        }

        internal fun backingBytes(): ByteArray = buf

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

        public fun <E : Enum<E>> enumValue(enumClass: Class<E>): E {
            val ordinal = varint()
            val constants = enumTableFor(enumClass).byWireOrdinal
            if (ordinal !in constants.indices) {
                throw malformed("unknown enum constant ordinal for ${enumClass.name}")
            }
            return enumClass.cast(constants[ordinal])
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
            auxiliaryState.requireAllConsumed(this)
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
        ): PortalMalformedPayloadException = PortalMalformedPayloadException(message, formatContext(baseContext, contextSegments, contextDepth, contextLen), cause)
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

private fun formatContext(
    baseContext: String?,
    segments: Array<String?>,
    depth: Int,
    contextLen: Long,
): String? {
    if (depth == 0) return baseContext
    val sb = StringBuilder(minOf(contextLen, Int.MAX_VALUE.toLong()).toInt())
    if (!baseContext.isNullOrBlank()) sb.append(baseContext)
    for (index in 0 until depth) {
        val segment = segments[index] ?: continue
        if (sb.isNotEmpty()) sb.append('.')
        sb.append(segment)
    }
    return sb.toString()
}

private fun decodeInstant(
    reader: PortalCodec.Reader,
    epochSecond: Long,
    nano: Int,
    maxNano: Int,
): Instant {
    if (nano !in 0..maxNano || epochSecond < Instant.MIN.epochSecond || epochSecond > Instant.MAX.epochSecond) {
        throw reader.malformed("noncanonical or out-of-range Instant value")
    }
    return Instant.ofEpochSecond(epochSecond, nano.toLong())
}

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
        Math.multiplyExact(count.toLong(), elementBytes.toLong()) > PortalCodec.MAX_PAYLOAD_BYTES.toLong() ->
            "portal codec underrun: primitive array exceeds ${PortalCodec.MAX_PAYLOAD_BYTES} bytes (consider using PortalBlob for payloads > 8 MiB)"
        Math.multiplyExact(count.toLong(), elementBytes.toLong()) > availableBytes.toLong() ->
            "portal codec underrun"
        else -> null
    }
