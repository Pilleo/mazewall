package dev.mazewall.portal.codegen

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.drainAuxiliaryDescriptors
import dev.mazewall.portal.wire.withAuxiliaryFdBudget
import java.util.Locale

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

    @MazewallExperimental
    override fun invokeOutboundBlob(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
    ): PortalBlob {
        val isLinux = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")
        val writer = PortalRequestWriter().withAuxiliaryFdBudget(if (isLinux) maxOf(0, PortalFrame.MAX_FDS - granted.size - 1) else 0)
        encode?.invoke(writer)
        val aux = writer.drainAuxiliaryDescriptors()
        val payload = writer.toByteArray()
        return AutoCloseable { PortalAuxiliaryDescriptors.closeTemporary(aux) }.use {
            if (!isLinux) {
                val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = false)
                val reply =
                    try {
                        PortalAuxiliaryDescriptors.withScope(scope) {
                            dispatch(method, payload, granted.toList())
                        }
                    } finally {
                        scope.close()
                    }
                RuntimePortalSynthesizer.wrapInlineBlobForLoopback(reply, maxBulkOutputBytes)
            } else {
                RuntimePortalSynthesizer.openOutboundMemfdForLoopback().use { outbound ->
                    val workerGrants = ArrayList<Capability.ReadFd>(granted.size + aux.size + 1)
                    workerGrants.addAll(granted)
                    aux.forEach { workerGrants.add(RuntimePortalSynthesizer.duplicateBlobForLoopback(it.blob)) }
                    val slot = outbound.duplicateWorkerSlot()
                    workerGrants.add(slot)
                    val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = true)
                    val reply =
                        try {
                            PortalAuxiliaryDescriptors.withScope(scope) {
                                dispatch(method, payload, workerGrants)
                            }
                        } finally {
                            scope.close()
                            Capability.closeAll(workerGrants.drop(granted.size))
                        }
                    outbound.seal(reply, maxBulkOutputBytes)
                }
            }
        }
    }
}
