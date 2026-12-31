// @ref: docs/architecture/portals.md
@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.internal

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalGrantRootId
import dev.mazewall.portal.PortalHandlePin
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.spi.PortalGrantIssuer
import dev.mazewall.portal.spi.PortalGrantTransfer
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalHandleStubFactory
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.util.concurrent.ConcurrentHashMap

/**
 * Shared [PortalWireBroker] delegation skeleton that runs every root, callback, and handle method
 * through a subclass-provided [withCallScope] boundary (deadline clamping, stateful gate, and
 * `@PortalGrantFrom` transfer validation — H-5).
 */
internal abstract class ScopedWireBroker : PortalWireBroker {
    protected abstract fun <T> withCallScope(
        method: PortalMethod,
        action: (ProcessBroker) -> T,
    ): T

    override fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        decodeReply: (ByteArray) -> T,
    ): T = invokeValidated(method, payload, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, decodeReply = decodeReply)

    override fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        decodeReply: (ByteArray) -> T,
    ): T =
        withCallScope(method) { broker ->
            broker.invokeValidated(method, payload, *granted, replyProfile = replyProfile, decodeReply = decodeReply)
        }

    override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = invokeEncoded(method, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, encode = encode, decodeReply = decodeReply)

    override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T =
        withCallScope(method) { broker ->
            broker.invokeEncoded(method, *granted, replyProfile = replyProfile, encode = encode, decodeReply = decodeReply)
        }

    override fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T =
        withCallScope(method) { broker ->
            broker.invokeReconstructed(method, *granted, encode = encode, decodeReply = decodeReply)
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    override fun invokeOutboundBlob(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
    ): PortalBlob =
        withCallScope(method) { broker ->
            broker.invokeOutboundBlob(method, *granted, encode = encode, maxBulkOutputBytes = maxBulkOutputBytes)
        }

    override fun <T> invokeWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: ((PortalRequestWriter) -> Unit)?,
        callbacks: PortalCallbackSpec,
        decodeReply: (ByteArray) -> T,
    ): T =
        withCallScope(method) { broker ->
            broker.invokeWithCallbacks(
                method = method,
                granted = granted,
                replyProfile = replyProfile,
                encode = encode,
                callbacks = callbacks,
                decodeReply = decodeReply,
            )
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    override fun invokeOutboundBlobWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
        callbacks: PortalCallbackSpec,
    ): PortalBlob =
        withCallScope(method) { broker ->
            broker.invokeOutboundBlobWithCallbacks(
                method = method,
                granted = granted,
                encode = encode,
                maxBulkOutputBytes = maxBulkOutputBytes,
                callbacks = callbacks,
            )
        }

    override fun <H : AutoCloseable> invokeHandleOpen(
        method: PortalMethod,
        handleTypeId: Int,
        handleContractName: String,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        factory: PortalHandleStubFactory<H>,
    ): H =
        withCallScope(method) { broker ->
            broker.invokeHandleOpen(
                method = method,
                handleTypeId = handleTypeId,
                handleContractName = handleContractName,
                granted = granted,
                encode = encode,
                factory = PortalHandleStubFactory { _, pin -> factory.create(this, pin) },
            )
        }

    override fun <T> invokePinnedValidated(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        decodeReply: (ByteArray) -> T,
    ): T =
        withCallScope(method) { broker ->
            broker.invokePinnedValidated(pin, method, *granted, replyProfile = replyProfile, decodeReply = decodeReply)
        }

    override fun <T> invokePinnedEncoded(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T =
        withCallScope(method) { broker ->
            broker.invokePinnedEncoded(pin, method, *granted, replyProfile = replyProfile, encode = encode, decodeReply = decodeReply)
        }

    override fun <T> invokePinnedReconstructed(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T =
        withCallScope(method) { broker ->
            broker.invokePinnedReconstructed(pin, method, *granted, encode = encode, decodeReply = decodeReply)
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    override fun invokePinnedOutboundBlob(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
    ): PortalBlob =
        withCallScope(method) { broker ->
            broker.invokePinnedOutboundBlob(pin, method, *granted, encode = encode, maxBulkOutputBytes = maxBulkOutputBytes)
        }
}

/**
 * [PortalWireBroker] facade used by [dev.mazewall.portal.PortalRuntime.get] so both root service
 * methods and returned `@PortalHandle` stubs enforce `PortalRuntime` open state, deadline clamping,
 * `PortalStatefulInvocationGate`, and `@PortalGrantFrom` validation uniformly (H-5).
 */
internal class RuntimeServiceWireBroker(
    private val manifest: PortalServiceManifest,
    private val limits: PortalRuntimeLimits,
    private val statefulGate: PortalStatefulInvocationGate,
    private val grantIssuer: PortalGrantIssuer,
    private val requireScopedRecipient: Boolean,
    private val scopedSlotsByMethodId: Map<Int, List<PortalGrantRootId?>>,
    private val ensureOpen: () -> Unit,
    private val acquireBroker: () -> ProcessBroker,
) : ScopedWireBroker() {
    private val transfers = ConcurrentHashMap<Int, PortalGrantTransfer>()

    override fun <T> withCallScope(
        method: PortalMethod,
        action: (ProcessBroker) -> T,
    ): T {
        val deadline = PortalCallDeadline.effectiveDeadline(limits.callTimeoutMs)
        val transfer =
            (method as? PortalMethod.Generated)?.let { generated ->
                transfers.computeIfAbsent(generated.wire) {
                    PortalGrantTransfer.forRuntimeMethod(
                        issuer = grantIssuer,
                        recipient = manifest.serviceId,
                        method = generated,
                        scopedSlots = scopedSlotsByMethodId[generated.wire].orEmpty(),
                        requireProvenance = true,
                        requireScopedRecipient = requireScopedRecipient,
                    )
                }
            }
        return PortalCallDeadline.withDeadline(deadline) {
            statefulGate.invoke(manifest, deadline) {
                ensureOpen()
                val broker = acquireBroker()
                if (transfer != null) {
                    transfer.run { action(broker) }
                } else {
                    action(broker)
                }
            }
        }
    }
}
