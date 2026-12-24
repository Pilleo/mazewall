package io.mazewall.portal.wire

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability

/**
 * Generated host-stub transport hook.
 *
 * Isolates generated stubs from broker lifecycle and process management types.
 */
@MazewallInternal
public interface PortalWireBroker {
    public fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        decodeReply: (ByteArray) -> T,
    ): T

    public fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T

    public fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        decodeReply: (ByteArray) -> (() -> T),
    ): T
}
