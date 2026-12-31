package dev.mazewall.portal.wire
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import java.io.InputStream
import java.math.BigInteger
import java.time.Instant
import java.util.Optional
import java.util.UUID

/**
 * Bounded single-buffer binary encoder matching [PortalCodec] layouts.
 * Enforces byte, collection-cardinality, and aggregate traversal budgets using checked
 * arithmetic before buffer allocation, growth, or unnecessary element traversal.
 */
@MazewallInternal
public class PortalRequestWriter
    @JvmOverloads
    constructor(
        public val maxBytes: Int = PortalCodec.MAX_PAYLOAD_BYTES,
        public val maxCollectionElements: Int = PortalCodec.MAX_COLLECTION_ELEMENTS,
        public val maxTotalElements: Int = DEFAULT_MAX_TOTAL_ELEMENTS,
    ) : PortalPrimitiveWriter {
    init {
        require(maxBytes in 0..PortalCodec.MAX_PAYLOAD_BYTES) {
            "portal writer maxBytes $maxBytes exceeds protocol bound ${PortalCodec.MAX_PAYLOAD_BYTES}$BLOB_PAYLOAD_HINT"
        }
        require(maxCollectionElements in 0..PortalCodec.MAX_COLLECTION_ELEMENTS) {
            "portal writer maxCollectionElements $maxCollectionElements exceeds ${PortalCodec.MAX_COLLECTION_ELEMENTS}"
        }
        require(maxTotalElements >= 0) { "portal writer maxTotalElements $maxTotalElements must not be negative" }
    }

    private var buffer: ByteArray = EMPTY_BYTES
    private var position: Int = 0
    private var finished: Boolean = false
    private var highWaterCapacity: Int = 0
    private var growths: Int = 0
    private var peakBytes: Long = 0L
    private var totalElementsVisited: Int = 0
    private var reserveCapacity: ((targetCapacity: Int) -> Unit)? = null
    internal val auxiliaryState: WriterAuxiliaryState = WriterAuxiliaryState()
    internal val isFinished: Boolean
        get() = finished

    internal fun withCapacityReservation(reserve: (targetCapacity: Int) -> Unit): PortalRequestWriter {
        check(position == 0 && buffer.isEmpty()) { "capacity reservation must be attached before encoding" }
        reserveCapacity = reserve
        return this
    }

    public val writtenBytes: Int
        get() = position

    internal val bufferCapacity: Int
        get() = highWaterCapacity

    internal val growthCount: Int
        get() = growths

    internal val peakAllocatedBytes: Long
        get() = peakBytes

    internal val visitedElements: Int
        get() = totalElementsVisited

    public override fun boolean(value: Boolean) {
        byte(if (value) 1 else 0)
    }

    public override fun byte(value: Byte) {
        ensureCapacity(1)
        buffer[position++] = value
    }

    public override fun short(value: Short) {
        ensureCapacity(SHORT_BYTES)
        writeShortAt(buffer, position, value)
        position += SHORT_BYTES
    }

    public override fun int(value: Int) {
        ensureCapacity(INT_BYTES)
        writeIntAt(buffer, position, value)
        position += INT_BYTES
    }

    public fun varint(value: Int) {
        checkWriterOpen(finished)
        if (value < 0) {
            invalidInput("encoded varint cannot be negative: $value")
        }
        var remaining = value
        while ((remaining and VARINT_HIGH_MASK) != 0) {
            byte(((remaining and VARINT_VALUE_MASK) or VARINT_CONT_BIT).toByte())
            remaining = remaining ushr VARINT_BYTE_SHIFT
        }
        byte(remaining.toByte())
    }

    public override fun long(value: Long) {
        ensureCapacity(LONG_BYTES)
        writeLongAt(buffer, position, value)
        position += LONG_BYTES
    }

    public fun uuid(value: UUID) {
        ensureCapacity(UUID_BYTES)
        writeLongAt(buffer, position, value.mostSignificantBits)
        writeLongAt(buffer, position + LONG_BYTES, value.leastSignificantBits)
        position += UUID_BYTES
    }

    public fun instant(value: Instant) {
        ensureCapacity(INSTANT_BYTES)
        writeLongAt(buffer, position, value.epochSecond)
        writeIntAt(buffer, position + LONG_BYTES, value.nano)
        position += INSTANT_BYTES
    }

    public fun enumValue(value: Enum<*>) {
        val rawClass = value.javaClass
        val enumClass = if (rawClass.isEnum) rawClass else rawClass.superclass
        val table = PortalCodec.enumTableFor(enumClass)
        varint(table.wireOrdinalByDeclOrdinal[value.ordinal])
    }

    public override fun float(value: Float) {
        int(value.toRawBits())
    }

    public override fun double(value: Double) {
        long(value.toRawBits())
    }

    public override fun char(value: Char) {
        checkWriterOpen(finished)
        if (value.isSurrogate()) {
            invalidInput("encoded char cannot be an unpaired UTF-16 surrogate")
        }
        short(value.code.toShort())
    }

    public fun bytes(value: ByteArray) {
        checkWriterOpen(finished)
        val total = INT_BYTES.toLong() + value.size.toLong()
        if (total > remainingBytes.toLong()) {
            limitExceeded("encoded byte array requires $total bytes, exceeding remaining budget of $remainingBytes bytes$BLOB_PAYLOAD_HINT")
        }
        ensureCapacity(total.toInt())
        writeIntAt(buffer, position, value.size)
        position += INT_BYTES
        value.copyInto(buffer, position)
        position += value.size
    }

    public fun bigInteger(value: BigInteger) {
        checkWriterOpen(finished)
        val estimatedBytes = value.bitLength() / Byte.SIZE_BITS + 1
        if (estimatedBytes > PortalCodec.MAX_BIG_INTEGER_BYTES) {
            limitExceeded("encoded BigInteger requires $estimatedBytes bytes, exceeding limit ${PortalCodec.MAX_BIG_INTEGER_BYTES}")
        }
        bytes(value.toByteArray())
    }

    public fun intArray(value: IntArray) {
        val count = beginCollection(value.size, minBytesPerElement = INT_BYTES.toLong(), kindLabel = "int[]")
        totalElementsVisited += count
        ensureCapacity(INT_BYTES + count * INT_BYTES)
        writeIntAt(buffer, position, count)
        position += INT_BYTES
        for (element in value) {
            writeIntAt(buffer, position, element)
            position += INT_BYTES
        }
    }

    public fun longArray(value: LongArray) {
        val count = beginCollection(value.size, minBytesPerElement = LONG_BYTES.toLong(), kindLabel = "long[]")
        totalElementsVisited += count
        ensureCapacity(INT_BYTES + count * LONG_BYTES)
        writeIntAt(buffer, position, count)
        position += INT_BYTES
        for (element in value) {
            writeLongAt(buffer, position, element)
            position += LONG_BYTES
        }
    }

    public fun floatArray(value: FloatArray) {
        val count = beginCollection(value.size, minBytesPerElement = INT_BYTES.toLong(), kindLabel = "float[]")
        totalElementsVisited += count
        ensureCapacity(INT_BYTES + count * INT_BYTES)
        writeIntAt(buffer, position, count)
        position += INT_BYTES
        for (element in value) {
            writeIntAt(buffer, position, element.toRawBits())
            position += INT_BYTES
        }
    }

    public fun doubleArray(value: DoubleArray) {
        val count = beginCollection(value.size, minBytesPerElement = LONG_BYTES.toLong(), kindLabel = "double[]")
        totalElementsVisited += count
        ensureCapacity(INT_BYTES + count * LONG_BYTES)
        writeIntAt(buffer, position, count)
        position += INT_BYTES
        for (element in value) {
            writeLongAt(buffer, position, element.toRawBits())
            position += LONG_BYTES
        }
    }

    public fun string(value: String) {
        checkWriterOpen(finished)
        val lowerBound = INT_BYTES.toLong() + value.length.toLong()
        if (lowerBound > remainingBytes.toLong()) {
            limitExceeded("encoded string requires at least $lowerBound bytes, exceeding remaining budget of $remainingBytes bytes$BLOB_PAYLOAD_HINT")
        }
        val maxDataBytes = remainingBytes - INT_BYTES
        val utf8Bytes = measureUtf8Bytes(value, maxDataBytes)
        if (utf8Bytes < 0) {
            limitExceeded("encoded string UTF-8 length exceeds remaining budget of $maxDataBytes bytes$BLOB_PAYLOAD_HINT")
        }
        ensureCapacity(INT_BYTES + utf8Bytes)
        writeIntAt(buffer, position, utf8Bytes)
        position += INT_BYTES
        val written = writeUtf8(value, buffer, position)
        check(written == utf8Bytes) { "UTF-8 encoded length mismatch: expected $utf8Bytes, wrote $written" }
        position += utf8Bytes
    }

    public fun inputSnapshot(
        source: InputStream,
        maximumBytes: Int,
    ) {
        require(maximumBytes >= 0) { "portal input snapshot maximumBytes must not be negative" }
        checkWriterOpen(finished)
        if (auxiliaryState.canUpgradeSnapshot(maximumBytes)) {
            writeProbeableInputSnapshot(this, source, maximumBytes)
            return
        }
        byte(SNAPSHOT_MODE_INLINE)
        ensureCapacity(INT_BYTES)
        val lengthOffset = position
        position += INT_BYTES
        val remainingForData = remainingBytes
        val chunk = ByteArray(minOf(maxOf(minOf(maximumBytes, remainingForData), 1), SNAPSHOT_SCRATCH_BYTES))
        peakBytes = maxOf(peakBytes, buffer.size.toLong() + chunk.size.toLong())
        var written = 0
        while (true) {
            val readLimit = minOf(chunk.size.toLong(), maximumBytes.toLong() - written.toLong() + 1L).toInt()
            val read = source.read(chunk, 0, readLimit)
            if (read < 0) break
            if (read > 0) {
                checkSnapshotInlineBounds(written, read, maximumBytes, remainingForData)
                ensureCapacity(read)
                peakBytes = maxOf(peakBytes, buffer.size.toLong() + chunk.size.toLong())
                chunk.copyInto(buffer, position, 0, read)
                position += read
                written += read
            }
        }
        writeIntAt(buffer, lengthOffset, written)
    }

    public fun <T> nullable(
        value: T?,
        encodeValue: (T) -> Unit,
    ) {
        if (value == null) {
            boolean(false)
        } else {
            boolean(true)
            encodeValue(value)
        }
    }

    public fun <T : Any> optional(
        value: Optional<T>,
        encodeValue: (T) -> Unit,
    ) {
        if (value.isPresent) {
            boolean(true)
            encodeValue(value.get())
        } else {
            boolean(false)
        }
    }

    public fun <T> list(
        values: List<T>,
        encodeElement: (T) -> Unit,
    ) {
        writeCollection(values, "list", encodeElement)
    }

    public fun <T> set(
        values: Set<T>,
        encodeElement: (T) -> Unit,
    ) {
        writeCollection(values, "set", encodeElement)
    }

    private fun <T> writeCollection(
        values: Collection<T>,
        kindLabel: String,
        encodeElement: (T) -> Unit,
    ) {
        val declaredSize = beginCollection(values.size, minBytesPerElement = 1L, kindLabel = kindLabel)
        int(declaredSize)
        var actual = 0
        val iterator = values.iterator()
        while (iterator.hasNext()) {
            if (actual >= declaredSize) {
                limitExceeded("$kindLabel grew past declared size $declaredSize during portal encoding")
            }
            if (totalElementsVisited >= maxTotalElements) {
                limitExceeded("portal aggregate element count exceeds budget $maxTotalElements")
            }
            actual++
            totalElementsVisited++
            encodeElement(iterator.next())
        }
        if (actual != declaredSize) {
            limitExceeded("$kindLabel yielded $actual elements, expected declared size $declaredSize")
        }
    }

    public fun <K, V> map(
        values: Map<K, V>,
        encodeKey: (K) -> Unit,
        encodeValue: (V) -> Unit,
    ) {
        val declaredSize = beginCollection(values.size, minBytesPerElement = MIN_MAP_ENTRY_BYTES, kindLabel = "map")
        int(declaredSize)
        var actual = 0
        val iterator = values.entries.iterator()
        while (iterator.hasNext()) {
            if (actual >= declaredSize) {
                limitExceeded("map grew past declared size $declaredSize during portal encoding")
            }
            if (totalElementsVisited >= maxTotalElements) {
                limitExceeded("portal aggregate element count exceeds budget $maxTotalElements")
            }
            actual++
            totalElementsVisited++
            val entry = iterator.next()
            encodeKey(entry.key)
            encodeValue(entry.value)
        }
        if (actual != declaredSize) {
            limitExceeded("map yielded $actual entries, expected declared size $declaredSize")
        }
    }

    public fun toByteArray(): ByteArray {
        checkWriterOpen(finished)
        finished = true
        if (position == 0) {
            buffer = EMPTY_BYTES
            return EMPTY_BYTES
        }
        if (position == buffer.size) {
            val exact = buffer
            buffer = EMPTY_BYTES
            return exact
        }
        peakBytes = maxOf(peakBytes, buffer.size.toLong() + position.toLong())
        val trimmed = buffer.copyOf(position)
        buffer = EMPTY_BYTES
        return trimmed
    }

    private fun beginCollection(
        declaredSize: Int,
        minBytesPerElement: Long,
        kindLabel: String,
    ): Int {
        checkWriterOpen(finished)
        if (declaredSize !in 0..maxCollectionElements) {
            limitExceeded("portal $kindLabel count $declaredSize exceeds limit $maxCollectionElements")
        }
        val remainingElements = (maxTotalElements - totalElementsVisited).toLong()
        if (declaredSize.toLong() > remainingElements) {
            limitExceeded("portal aggregate element count would exceed budget $maxTotalElements")
        }
        val minBytesRequired = INT_BYTES.toLong() + declaredSize.toLong() * minBytesPerElement
        if (minBytesRequired > remainingBytes.toLong()) {
            limitExceeded("encoded $kindLabel requires at least $minBytesRequired bytes, exceeding remaining budget of $remainingBytes bytes$BLOB_PAYLOAD_HINT")
        }
        return declaredSize
    }

    private fun ensureCapacity(additional: Int) {
        checkWriterOpen(finished)
        require(additional >= 0) { "negative encoded length $additional" }
        val required = position.toLong() + additional.toLong()
        if (required > maxBytes.toLong()) {
            limitExceeded("encoded portal payload requires $required bytes, exceeding limit of $maxBytes bytes$BLOB_PAYLOAD_HINT")
        }
        if (required > buffer.size.toLong()) {
            val doubled = buffer.size.toLong() * 2L
            val target = minOf(maxBytes.toLong(), maxOf(required, maxOf(doubled, DEFAULT_INITIAL_CAPACITY.toLong()))).toInt()
            reserveCapacity?.invoke(target)
            peakBytes = maxOf(peakBytes, buffer.size.toLong() + target.toLong())
            buffer = if (buffer.isEmpty()) ByteArray(target) else buffer.copyOf(target)
            highWaterCapacity = maxOf(highWaterCapacity, target)
            growths++
        }
    }

    private val remainingBytes: Int get() = maxBytes - position

    @MazewallInternal
    public companion object {
        public const val DEFAULT_MAX_TOTAL_ELEMENTS: Int = 262_144
        public const val INLINE_SNAPSHOT_THRESHOLD_BYTES: Int = 64 * 1024
        internal const val SNAPSHOT_MODE_INLINE: Byte = 0
        internal const val SNAPSHOT_MODE_MEMFD: Byte = 1
        internal const val BLOB_MODE_INLINE: Byte = 0
        internal const val BLOB_MODE_MEMFD: Byte = 1
        internal const val BLOB_MODE_DEV_FILE: Byte = 2
        private const val BLOB_PAYLOAD_HINT: String = " (consider using PortalBlob for payloads > 8 MiB)"
        private const val DEFAULT_INITIAL_CAPACITY: Int = 256
        private const val SNAPSHOT_SCRATCH_BYTES: Int = 8_192
        private const val SHORT_BYTES: Int = 2
        private const val INT_BYTES: Int = 4
        private const val LONG_BYTES: Int = 8
        private const val UUID_BYTES: Int = 16
        private const val INSTANT_BYTES: Int = 12
        private const val MIN_MAP_ENTRY_BYTES: Long = 2L
        private val EMPTY_BYTES: ByteArray = ByteArray(0)
        private val replyByteLimit: ScopedValue<Int> = ScopedValue.newInstance()

        @JvmStatic
        public fun forReply(): PortalRequestWriter = PortalRequestWriter(maxBytes = replyByteLimit.orElse(PortalCodec.MAX_PAYLOAD_BYTES))

        internal fun currentReplyByteLimit(): Int = replyByteLimit.orElse(PortalCodec.MAX_PAYLOAD_BYTES)

        public fun <T> withReplyLimit(
            maxBytes: Int,
            block: () -> T,
        ): T {
            require(maxBytes in 0..PortalCodec.MAX_PAYLOAD_BYTES) {
                "portal reply limit $maxBytes exceeds protocol bound ${PortalCodec.MAX_PAYLOAD_BYTES}$BLOB_PAYLOAD_HINT"
            }
            return ScopedValue.where(replyByteLimit, maxBytes).call<T, Throwable> { block() }
        }
    }
}

private const val BYTE_MASK: Int = 0xff
private const val VARINT_BYTE_SHIFT: Int = 7
private const val VARINT_VALUE_MASK: Int = 0x7f
private const val VARINT_CONT_BIT: Int = 0x80
private const val VARINT_HIGH_MASK: Int = 0x7f.inv()
private const val SHORT_HIGH_SHIFT: Int = 8
private const val INT_SHIFT_24: Int = 24
private const val INT_SHIFT_16: Int = 16
private const val INT_SHIFT_8: Int = 8
private const val LONG_HIGH_SHIFT: Int = 32
private const val UTF8_1_BYTE_MAX: Int = 0x7f
private const val UTF8_2_BYTE_MAX: Int = 0x7ff
private const val UTF8_3_BYTE_LEN: Int = 3
private const val UTF8_4_BYTE_LEN: Int = 4
private const val UTF8_2_PREFIX: Int = 0xc0
private const val UTF8_3_PREFIX: Int = 0xe0
private const val UTF8_4_PREFIX: Int = 0xf0
private const val UTF8_CONT_PREFIX: Int = 0x80
private const val UTF8_CONT_MASK: Int = 0x3f
private const val UTF8_SHIFT_6: Int = 6
private const val UTF8_SHIFT_12: Int = 12
private const val UTF8_SHIFT_18: Int = 18

private fun checkWriterOpen(finished: Boolean) {
    check(!finished) { "portal request writer is already finished" }
}

private fun limitExceeded(message: String): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED)

private fun invalidInput(message: String): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED)

private fun checkSnapshotInlineBounds(
    written: Int,
    read: Int,
    maximumBytes: Int,
    remainingForData: Int,
) {
    if (written > maximumBytes - read) {
        limitExceeded("portal input snapshot exceeds configured limit of $maximumBytes bytes")
    }
    if (written > remainingForData - read) {
        limitExceeded(
            "encoded input snapshot exceeds remaining transport budget of $remainingForData bytes",
        )
    }
}

private fun writeShortAt(
    target: ByteArray,
    offset: Int,
    value: Short,
) {
    val raw = value.toInt()
    target[offset] = ((raw ushr SHORT_HIGH_SHIFT) and BYTE_MASK).toByte()
    target[offset + 1] = (raw and BYTE_MASK).toByte()
}

private fun writeIntAt(
    target: ByteArray,
    offset: Int,
    value: Int,
) {
    var index = offset
    target[index++] = ((value ushr INT_SHIFT_24) and BYTE_MASK).toByte()
    target[index++] = ((value ushr INT_SHIFT_16) and BYTE_MASK).toByte()
    target[index++] = ((value ushr INT_SHIFT_8) and BYTE_MASK).toByte()
    target[index] = (value and BYTE_MASK).toByte()
}

private fun writeLongAt(
    target: ByteArray,
    offset: Int,
    value: Long,
) {
    writeIntAt(target, offset, (value ushr LONG_HIGH_SHIFT).toInt())
    writeIntAt(target, offset + Long.SIZE_BYTES / 2, value.toInt())
}

private fun measureUtf8Bytes(
    value: String,
    maxDataBytes: Int,
): Int {
    var total = 0
    var i = 0
    val len = value.length
    while (i < len) {
        val ch = value[i]
        val delta = when {
            ch.code <= UTF8_1_BYTE_MAX -> {
                i++
                1
            }
            ch.code <= UTF8_2_BYTE_MAX -> {
                i++
                2
            }
            Character.isHighSurrogate(ch) && i + 1 < len && Character.isLowSurrogate(value[i + 1]) -> {
                i += 2
                UTF8_4_BYTE_LEN
            }
            ch.isSurrogate() -> invalidInput("encoded string contains an unpaired UTF-16 surrogate")
            else -> {
                i++
                UTF8_3_BYTE_LEN
            }
        }
        if (delta > maxDataBytes - total) return -1
        total += delta
    }
    return total
}

private fun writeUtf8(
    value: String,
    target: ByteArray,
    startOffset: Int,
): Int {
    var out = startOffset
    var i = 0
    val len = value.length
    while (i < len) {
        val ch = value[i]
        when {
            ch.code <= UTF8_1_BYTE_MAX -> {
                target[out++] = ch.code.toByte()
                i++
            }
            ch.code <= UTF8_2_BYTE_MAX -> {
                val code = ch.code
                target[out++] = (UTF8_2_PREFIX or (code ushr UTF8_SHIFT_6)).toByte()
                target[out++] = (UTF8_CONT_PREFIX or (code and UTF8_CONT_MASK)).toByte()
                i++
            }
            Character.isHighSurrogate(ch) && i + 1 < len && Character.isLowSurrogate(value[i + 1]) -> {
                val cp = Character.toCodePoint(ch, value[i + 1])
                target[out++] = (UTF8_4_PREFIX or (cp ushr UTF8_SHIFT_18)).toByte()
                target[out++] = (UTF8_CONT_PREFIX or ((cp ushr UTF8_SHIFT_12) and UTF8_CONT_MASK)).toByte()
                target[out++] = (UTF8_CONT_PREFIX or ((cp ushr UTF8_SHIFT_6) and UTF8_CONT_MASK)).toByte()
                target[out++] = (UTF8_CONT_PREFIX or (cp and UTF8_CONT_MASK)).toByte()
                i += 2
            }
            ch.isSurrogate() -> invalidInput("encoded string contains an unpaired UTF-16 surrogate")
            else -> {
                val code = ch.code
                target[out++] = (UTF8_3_PREFIX or (code ushr UTF8_SHIFT_12)).toByte()
                target[out++] = (UTF8_CONT_PREFIX or ((code ushr UTF8_SHIFT_6) and UTF8_CONT_MASK)).toByte()
                target[out++] = (UTF8_CONT_PREFIX or (code and UTF8_CONT_MASK)).toByte()
                i++
            }
        }
    }
    return out - startOffset
}
