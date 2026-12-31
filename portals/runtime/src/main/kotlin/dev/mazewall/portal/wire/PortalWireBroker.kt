package dev.mazewall.portal.wire

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalHandlePin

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

    public fun <T> invokeWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        callbacks: PortalCallbackSpec,
        decodeReply: (ByteArray) -> T,
    ): T = throw UnsupportedOperationException("PortalWireBroker does not support @PortalCallback invocations")

    @MazewallExperimental
    public fun invokeOutboundBlobWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        maxBulkOutputBytes: Long = DEFAULT_MAX_BULK_OUTPUT_BYTES,
        callbacks: PortalCallbackSpec,
    ): PortalBlob = throw UnsupportedOperationException("PortalWireBroker does not support outbound PortalBlob with @PortalCallback")

    public fun <H : AutoCloseable> invokeHandleOpen(
        method: PortalMethod,
        handleTypeId: Int,
        handleContractName: String,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        factory: PortalHandleStubFactory<H>,
    ): H = throw UnsupportedOperationException("PortalWireBroker does not support @PortalHandle open")

    public fun <T> invokePinnedValidated(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        decodeReply: (ByteArray) -> T,
    ): T = throw UnsupportedOperationException("PortalWireBroker does not support pinned @PortalHandle calls")

    public fun <T> invokePinnedEncoded(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = throw UnsupportedOperationException("PortalWireBroker does not support pinned @PortalHandle calls")

    public fun <T> invokePinnedReconstructed(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        decodeReply: (ByteArray) -> (() -> T),
    ): T = throw UnsupportedOperationException("PortalWireBroker does not support pinned @PortalHandle calls")

    @MazewallExperimental
    public fun invokePinnedOutboundBlob(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        maxBulkOutputBytes: Long = DEFAULT_MAX_BULK_OUTPUT_BYTES,
    ): PortalBlob = throw UnsupportedOperationException("PortalWireBroker does not support pinned outbound PortalBlob")

    @MazewallInternal
    public companion object {
        public const val DEFAULT_MAX_BULK_OUTPUT_BYTES: Long = 256L * 1024L * 1024L
    }
}
