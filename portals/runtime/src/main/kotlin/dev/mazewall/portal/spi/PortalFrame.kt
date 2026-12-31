package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Wire kinds for the process-portal Unix RPC. */
@MazewallInternal
public sealed class PortalKind(
    public val wire: Byte,
) {
    @MazewallInternal
    public data object Request : PortalKind(1)

    @MazewallInternal
    public data object Response : PortalKind(2)

    @MazewallInternal
    public data object Error : PortalKind(WIRE_ERROR)

    @MazewallInternal
    public data object CallbackYield : PortalKind(WIRE_CALLBACK_YIELD)

    @MazewallInternal
    public data object CallbackReply : PortalKind(WIRE_CALLBACK_REPLY)

    @MazewallInternal
    public companion object {
        private const val WIRE_ERROR: Byte = 3
        private const val WIRE_CALLBACK_YIELD: Byte = 4
        private const val WIRE_CALLBACK_REPLY: Byte = 5

        public fun fromWire(wire: Byte): PortalKind =
            when (wire) {
                Request.wire -> Request
                Response.wire -> Response
                Error.wire -> Error
                CallbackYield.wire -> CallbackYield
                CallbackReply.wire -> CallbackReply
                else -> throw IllegalArgumentException("unknown portal kind $wire")
            }
    }
}

/**
 * Fixed 24-byte big-endian header plus payload. File descriptors travel in
 * a following `SCM_RIGHTS` burst, never in the payload.
 */
@MazewallInternal
public class PortalFrame(
    public val kind: PortalKind,
    public val requestId: Int,
    public val method: PortalMethod,
    public val payload: PortalPayload,
    public val fdCount: Int,
) {
    public constructor(kind: PortalKind, requestId: Int, method: PortalMethod, payload: ByteArray, fdCount: Int) :
        this(kind, requestId, method, PortalPayload(payload), fdCount)

    init {
        require(payload.size <= MAX_PAYLOAD) {
            "payload ${payload.size} exceeds $MAX_PAYLOAD (consider using PortalBlob for payloads > 8 MiB)"
        }
        require(fdCount in 0..MAX_FDS) { "fdCount $fdCount not in 0..$MAX_FDS" }
        validateFdCount(kind, fdCount)
    }

    public fun headerBytes(): ByteArray {
        val buf = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN)
        buf.put(MAGIC)
        buf.put(kind.wire)
        buf.put(0)
        buf.putShort(0)
        buf.putInt(requestId)
        buf.putInt(method.wire)
        buf.putInt(payload.size)
        buf.put(fdCount.toByte())
        buf.put(0)
        buf.put(0)
        buf.put(0)
        return buf.array()
    }

    override fun equals(other: Any?): Boolean =
        other is PortalFrame &&
            kind == other.kind &&
            requestId == other.requestId &&
            method == other.method &&
            payload == other.payload &&
        fdCount == other.fdCount

    override fun hashCode(): Int = listOf(kind, requestId, method, payload, fdCount).hashCode()

    override fun toString(): String = "PortalFrame(kind=$kind, requestId=$requestId, method=$method, payload=$payload, fdCount=$fdCount)"

    @MazewallInternal
    public companion object {
        public const val HEADER_SIZE: Int = 24
        public const val MAX_PAYLOAD: Int = PortalCodec.MAX_PAYLOAD_BYTES
        public const val MAX_FDS: Int = PortalCodec.MAX_FDS
        private const val UNSIGNED_BYTE_MASK = 0xFF
        internal val MAGIC: ByteArray = byteArrayOf('M'.code.toByte(), 'W'.code.toByte(), 'P'.code.toByte(), '1'.code.toByte())

        public fun parseHeader(bytes: ByteArray): ParsedHeader {
            require(bytes.size == HEADER_SIZE) { "header must be $HEADER_SIZE bytes" }
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val magic = ByteArray(MAGIC.size)
            buf.get(magic)
            require(magic.contentEquals(MAGIC)) { "bad portal magic" }
            val kind = PortalKind.fromWire(buf.get())
            val reserved5 = buf.get()
            val reserved6to7 = buf.short
            require(reserved5 == 0.toByte() && reserved6to7 == 0.toShort()) { "non-zero portal frame header reserved bytes" }
            val requestId = buf.int
            val method = PortalMethod.fromWire(buf.int)
            val payloadLen = buf.int
            val fdCount = buf.get().toInt() and UNSIGNED_BYTE_MASK
            val reserved21 = buf.get()
            val reserved22 = buf.get()
            val reserved23 = buf.get()
            require(reserved21 == 0.toByte() && reserved22 == 0.toByte() && reserved23 == 0.toByte()) {
                "non-zero portal frame header reserved bytes"
            }
            require(payloadLen in 0..MAX_PAYLOAD) { "payloadLen $payloadLen" }
            require(fdCount in 0..MAX_FDS) { "fdCount $fdCount" }
            validateFdCount(kind, fdCount)
            return ParsedHeader(kind, requestId, method, payloadLen, fdCount)
        }

        private fun validateFdCount(
            kind: PortalKind,
            fdCount: Int,
        ) {
            when (kind) {
                PortalKind.Request -> Unit
                PortalKind.Response,
                PortalKind.Error,
                PortalKind.CallbackYield,
                -> require(fdCount == 0) { "worker→broker FDs are forbidden" }
                PortalKind.CallbackReply -> require(fdCount == 0) { "callback replies cannot carry FDs" }
            }
        }
    }

    @MazewallInternal
    public data class ParsedHeader(
        val kind: PortalKind,
        val requestId: Int,
        val method: PortalMethod,
        val payloadLen: Int,
        val fdCount: Int,
    )
}
