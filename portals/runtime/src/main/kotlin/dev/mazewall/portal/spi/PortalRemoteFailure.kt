package dev.mazewall.portal.spi

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalCodec

/** Bounded, non-serializing representation of a worker-side exception. */
@MazewallInternal
public data class PortalRemoteFailure(
    val type: String,
    val message: String,
    val stackSummary: List<String> = emptyList(),
    val declaredIndex: Int = PortalRemoteFailureCodec.UNDECLARED_INDEX,
) {
    public constructor(
        type: String,
        message: String,
        stackSummary: List<String>,
    ) : this(type, message, stackSummary, PortalRemoteFailureCodec.UNDECLARED_INDEX)

    init {
        require(declaredIndex in PortalRemoteFailureCodec.UNDECLARED_INDEX..PortalRemoteFailureCodec.MAX_DECLARED_INDEX) {
            "invalid remote exception declared index: $declaredIndex"
        }
    }
}

/** Wire format for completed worker exceptions. It deliberately does not serialize arbitrary Throwable graphs. */
@MazewallInternal
public object PortalRemoteFailureCodec {
    private const val MAX_FIELD_LENGTH: Int = 4_096
    public const val MAX_STACK_FRAMES: Int = 16
    public const val MAX_FRAME_LENGTH: Int = 512
    public const val UNDECLARED_INDEX: Int = -1
    public const val MAX_DECLARED_INDEX: Int = 1_024

    private val cachedHostAbortAckPayload: ByteArray =
        encode(
            PortalRemoteFailure(
                type = PortalCallbackWire.HOST_ABORT_ACK_TYPE,
                message = PortalCallbackWire.HOST_ABORT_ACK_MESSAGE,
                stackSummary = emptyList(),
                declaredIndex = UNDECLARED_INDEX,
            ),
        )

    /** Returns the canonical encoded `PortalRemoteFailure` payload sent by workers to ack `HOST_ABORT`. */
    @JvmStatic
    public fun hostAbortAckPayload(): ByteArray = cachedHostAbortAckPayload.copyOf()

    public fun encode(failure: PortalRemoteFailure): ByteArray {
        require(failure.type.isNotBlank() && failure.type.length <= MAX_FIELD_LENGTH) { "invalid remote exception type" }
        require(failure.message.length <= MAX_FIELD_LENGTH) { "remote exception message is too long" }
        require(failure.stackSummary.size <= MAX_STACK_FRAMES) { "remote exception stack summary exceeds $MAX_STACK_FRAMES frames" }
        require(failure.declaredIndex in UNDECLARED_INDEX..MAX_DECLARED_INDEX) {
            "invalid remote exception declared index: ${failure.declaredIndex}"
        }
        val encodedFrames =
            failure.stackSummary.map { frame ->
                validateFrame(frame)
                PortalCodec.encodeString(frame)
            }
        return PortalCodec.concat(
            listOf(
                PortalCodec.encodeString(failure.type),
                PortalCodec.encodeString(failure.message),
                PortalCodec.encodeInt(encodedFrames.size),
            ) + encodedFrames + listOf(PortalCodec.encodeInt(failure.declaredIndex)),
        )
    }

    public fun decode(payload: ByteArray): PortalRemoteFailure {
        val reader = PortalCodec.Reader(payload)
        val type = reader.string().also { require(it.isNotBlank() && it.length <= MAX_FIELD_LENGTH) { "invalid remote exception type" } }
        val message = reader.string().also { require(it.length <= MAX_FIELD_LENGTH) { "remote exception message is too long" } }
        val frameCount = reader.int()
        require(frameCount in 0..MAX_STACK_FRAMES) { "invalid remote exception stack frame count: $frameCount" }
        val stackSummary = List(frameCount) { reader.string().also(::validateFrame) }
        val declaredIndex = reader.int()
        require(declaredIndex in UNDECLARED_INDEX..MAX_DECLARED_INDEX) {
            "invalid remote exception declared index: $declaredIndex"
        }
        require(reader.exhausted()) { "remote exception payload has trailing bytes" }
        return PortalRemoteFailure(type, message, stackSummary, declaredIndex)
    }

    private fun validateFrame(frame: String) {
        require(frame.isNotBlank() && frame.length <= MAX_FRAME_LENGTH && frame.none(Char::isISOControl)) {
            "invalid remote exception stack frame"
        }
    }
}
