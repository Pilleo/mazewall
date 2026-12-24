package io.mazewall.portal.spi

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.wire.PortalCodec

/** Bounded, non-serializing representation of a worker-side exception. */
@MazewallInternal
public data class PortalRemoteFailure(
    val type: String,
    val message: String,
)

/** Wire format for completed worker exceptions. It deliberately does not serialize arbitrary Throwable graphs. */
@MazewallInternal
public object PortalRemoteFailureCodec {
    private const val MAX_FIELD_LENGTH: Int = 4_096

    public fun encode(failure: PortalRemoteFailure): ByteArray {
        require(failure.type.isNotBlank() && failure.type.length <= MAX_FIELD_LENGTH) { "invalid remote exception type" }
        require(failure.message.length <= MAX_FIELD_LENGTH) { "remote exception message is too long" }
        return PortalCodec.concat(listOf(PortalCodec.encodeString(failure.type), PortalCodec.encodeString(failure.message)))
    }

    public fun decode(payload: ByteArray): PortalRemoteFailure {
        val reader = PortalCodec.Reader(payload)
        val type = reader.string().also { require(it.isNotBlank() && it.length <= MAX_FIELD_LENGTH) { "invalid remote exception type" } }
        val message = reader.string().also { require(it.length <= MAX_FIELD_LENGTH) { "remote exception message is too long" } }
        require(reader.exhausted()) { "remote exception payload has trailing bytes" }
        return PortalRemoteFailure(type, message)
    }
}
