package io.mazewall.portal.wire

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob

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

    public fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        decodeReply: (ByteArray) -> T,
    ): T = invokeValidated(method, payload, *granted, decodeReply = decodeReply)

    public fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T

    public fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = invokeEncoded(method, *granted, encode = encode, decodeReply = decodeReply)

    public fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        decodeReply: (ByteArray) -> (() -> T),
    ): T

    @MazewallExperimental
    public fun invokeOutboundBlob(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        maxBulkOutputBytes: Long = DEFAULT_MAX_BULK_OUTPUT_BYTES,
    ): PortalBlob = throw UnsupportedOperationException("PortalWireBroker does not support outbound PortalBlob")

    @MazewallInternal
    public companion object {
        public const val DEFAULT_MAX_BULK_OUTPUT_BYTES: Long = 256L * 1024L * 1024L
    }
}
