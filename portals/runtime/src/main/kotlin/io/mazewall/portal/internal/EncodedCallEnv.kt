// @ref: docs/architecture/portals.md
package io.mazewall.portal.internal

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.wire.PortalAuxiliaryDescriptors
import io.mazewall.portal.wire.PortalAuxiliaryEntry
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.ReplyBudgetProfile
import io.mazewall.portal.wire.drainAuxiliaryDescriptors
import io.mazewall.portal.wire.reserveBlobSlots
import io.mazewall.portal.wire.withAuxiliaryFdBudget

internal class EncodedCallEnv(
    val admission: PortalCallAdmission,
    val requestBytes: PortalRequestByteBudget.Group,
    val ownedWireCopies: Long,
    val maxCapabilities: Int,
    val newWriter: () -> PortalRequestWriter,
    val reservedBlobSlots: Int = 0,
    val allowAuxiliaryFds: Boolean = PortalAuxiliaryDescriptors.isLinuxHost,
    val extraReservedFds: Int = 0,
    val isBrokerRunning: () -> Boolean,
)

@OptIn(MazewallExperimental::class)
internal fun <D, T> invokeEncodedWithAuxiliary(
    env: EncodedCallEnv,
    granted: Array<out Capability.ReadFd>,
    ownedDeadline: Deadline?,
    encode: (PortalRequestWriter) -> Unit,
    callAdmitted: (ByteArray, List<Capability.ReadFd>, List<PortalBlob>, Deadline, PortalReplyBudget.ReplyLease) -> D,
    replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
    finish: (D) -> T,
): T =
    env.admission.withAdmission(0, granted.size + env.extraReservedFds, ownedDeadline) { deadline ->
        env.requestBytes.reserve(0L).retireAfter { reservation ->
            val maxAuxFds =
                if (env.allowAuxiliaryFds) {
                    maxOf(0, minOf(env.maxCapabilities, PortalFrame.MAX_FDS) - granted.size - env.extraReservedFds)
                } else {
                    0
                }
            val writer =
                env
                    .newWriter()
                    .withCapacityReservation { reservation.expandTo(env.ownedWireCopies * it.toLong()) }
                    .withAuxiliaryFdBudget(maxAuxFds)
                    .apply {
                        if (env.reservedBlobSlots > 0) {
                            val _ = reserveBlobSlots(env.reservedBlobSlots)
                        }
                    }
            val auxiliary =
                encodeAndValidateAuxiliary(
                    writer = writer,
                    grantedCount = granted.size,
                    extraReservedFds = env.extraReservedFds,
                    maxCapabilities = env.maxCapabilities,
                    deadline = deadline,
                    isBrokerRunning = env.isBrokerRunning,
                    encode = encode,
                )
            dispatchWithTemporaryAuxiliary(writer, auxiliary, reservation, env.ownedWireCopies, env.admission, granted, deadline, replyProfile, callAdmitted, finish)
        }
    }

// SUPPRESSION-RATIONALE: [cleanup-boundary] Ensure broker-minted temporary memfds close on any encoding failure without masking the primary Throwable.
@Suppress("TooGenericExceptionCaught")
private fun encodeAndValidateAuxiliary(
    writer: PortalRequestWriter,
    grantedCount: Int,
    extraReservedFds: Int,
    maxCapabilities: Int,
    deadline: Deadline,
    isBrokerRunning: () -> Boolean,
    encode: (PortalRequestWriter) -> Unit,
): List<PortalAuxiliaryEntry> =
    try {
        encode(writer)
        if (deadline.isExpired() || !isBrokerRunning()) {
            throw PortalCallException("Portal request expired or broker stopped during encoding", PortalInvocationEvidence.NOT_STARTED)
        }
        val aux = writer.drainAuxiliaryDescriptors()
        val totalFds = grantedCount + aux.size + extraReservedFds
        if (totalFds > maxCapabilities || totalFds > PortalFrame.MAX_FDS) {
            PortalAuxiliaryDescriptors.closeTemporary(aux)
            throw PortalCallException(
                "Portal request requires $totalFds descriptors (grants=$grantedCount, auxiliary=${aux.size}, reserved=$extraReservedFds), exceeding limit $maxCapabilities",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        aux
    } catch (failure: Throwable) {
        PortalAuxiliaryDescriptors.closeTemporarySafely(writer.drainAuxiliaryDescriptors(), failure)
        throw failure
    }

// SUPPRESSION-RATIONALE: [cleanup-boundary] Close temporary broker-minted memfds in finally while suppressing secondary close failures onto an active Throwable.
@Suppress("TooGenericExceptionCaught")
@OptIn(MazewallExperimental::class)
private fun <D, T> dispatchWithTemporaryAuxiliary(
    writer: PortalRequestWriter,
    auxiliary: List<PortalAuxiliaryEntry>,
    reservation: PortalRequestByteBudget.Reservation,
    ownedWireCopies: Long,
    admission: PortalCallAdmission,
    granted: Array<out Capability.ReadFd>,
    deadline: Deadline,
    replyProfile: ReplyBudgetProfile,
    callAdmitted: (ByteArray, List<Capability.ReadFd>, List<PortalBlob>, Deadline, PortalReplyBudget.ReplyLease) -> D,
    finish: (D) -> T,
): T {
    var primaryFailure: Throwable? = null
    return try {
        val payload = writer.toByteArray()
        reservation.shrinkTo(ownedWireCopies * payload.size.toLong())
        val blobs = if (auxiliary.isEmpty()) emptyList() else auxiliary.map { it.blob }
        admission.withReplyLease(profile = replyProfile, deadline = deadline) { lease ->
            val decoded = callAdmitted(payload, granted.toList(), blobs, deadline, lease)
            lease.runWithMeter { finish(decoded) }
        }
    } catch (failure: Throwable) {
        primaryFailure = failure
        throw failure
    } finally {
        val active = primaryFailure
        if (active == null) {
            PortalAuxiliaryDescriptors.closeTemporary(auxiliary)
        } else {
            PortalAuxiliaryDescriptors.closeTemporarySafely(auxiliary, active)
        }
    }
}
