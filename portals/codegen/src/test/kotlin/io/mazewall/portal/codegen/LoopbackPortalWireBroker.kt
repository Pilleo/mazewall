package io.mazewall.portal.codegen

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker

/**
 * In-memory loopback [PortalWireBroker] for sub-millisecond codec/wire bounds tests
 * without booting Gradle TestKit daemons or OS socket subprocesses.
 */
@OptIn(MazewallInternal::class)
internal class LoopbackPortalWireBroker(
    private val dispatch: (method: PortalMethod, payload: ByteArray, granted: List<Capability.ReadFd>) -> ByteArray,
) : PortalWireBroker {
    override fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        decodeReply: (ByteArray) -> T,
    ): T {
        val reply = dispatch(method, payload, granted.toList())
        return decodeReply(reply)
    }

    override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T {
        val writer = PortalRequestWriter()
        encode(writer)
        val reply = dispatch(method, writer.toByteArray(), granted.toList())
        return decodeReply(reply)
    }

    override fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T {
        val payload = if (encode == null) {
            ByteArray(0)
        } else {
            val writer = PortalRequestWriter()
            encode(writer)
            writer.toByteArray()
        }
        val reply = dispatch(method, payload, granted.toList())
        return decodeReply(reply)()
    }
}
