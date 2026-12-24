package io.mazewall.portal.internal
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.Capability
import io.mazewall.portal.spi.PortalFrame

/** Request resources acquired before dispatch and retired together after their last user. */
internal class PortalSnapshotResources(
    val bytes: PortalRequestByteBudget.Reservation,
    private val deadline: Deadline,
) {
    private val duplicates = ArrayList<Capability.ReadFd>(PortalFrame.MAX_FDS)
    val grants: List<Capability.ReadFd> get() = duplicates

    fun duplicate(
        originals: List<Capability.ReadFd>,
        cancelled: () -> Boolean,
    ) {
        originals.forEach { original -> duplicates.add(original.duplicateUntil(deadline, cancelled)) }
    }

    fun retire(): PortalAdmissionRetirement {
        val outcome = Capability.retireAll(duplicates)
        duplicates.clear()
        duplicates.addAll(outcome.retained)
        if (duplicates.isEmpty()) bytes.retire()
        return PortalAdmissionRetirement(duplicates.isEmpty(), outcome.failureOrNull())
    }
}
