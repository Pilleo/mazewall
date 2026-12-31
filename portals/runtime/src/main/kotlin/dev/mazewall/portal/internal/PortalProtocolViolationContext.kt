// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.portal.spi.PortalProtocolViolationScope

/**
 * Broker-specific specialization of [PortalProtocolViolationScope] binding the active broker
 * call's `(slot, workerEpoch, quarantineHook)` frame during reply decoding/validation and
 * `CallbackYield` handling.
 */
internal object PortalProtocolViolationContext {
    internal class ActiveFrame(
        val slot: WorkerSlot,
        workerEpoch: Int,
        quarantineHook: (String) -> Unit,
    ) : PortalProtocolViolationScope.Frame(workerEpoch, quarantineHook)

    fun currentOrNull(): ActiveFrame? = PortalProtocolViolationScope.currentOrNull() as? ActiveFrame

    fun report(reason: String) {
        PortalProtocolViolationScope.report(reason)
    }

    fun <T> withFrame(
        frame: ActiveFrame,
        action: () -> T,
    ): T = PortalProtocolViolationScope.withFrame(frame, action)
}
