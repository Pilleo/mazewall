// @ref: docs/architecture/portals.md
package io.mazewall.portal.internal

import java.util.concurrent.atomic.AtomicReference

/**
 * `ScopedValue`-backed carrier binding the active broker call's `(slot, workerEpoch, quarantineHook)`
 * frame during reply decoding/validation and `CallbackYield` handling.
 */
internal object PortalProtocolViolationContext {
    internal class ActiveFrame(
        val slot: WorkerSlot,
        val workerEpoch: Long,
        private val quarantineHook: (String) -> Unit,
    ) {
        val reportedReason = AtomicReference<String?>()

        fun markReported(reason: String) {
            if (reportedReason.compareAndSet(null, reason)) {
                quarantineHook(reason)
            }
        }
    }

    private val activeFrame: ScopedValue<ActiveFrame> = ScopedValue.newInstance()

    fun currentOrNull(): ActiveFrame? = if (activeFrame.isBound) activeFrame.get() else null

    fun report(reason: String) {
        check(activeFrame.isBound) {
            "PortalProtocolViolation.report() called outside an active broker verification or callback frame"
        }
        activeFrame.get().markReported(reason)
    }

    fun <T> withFrame(
        frame: ActiveFrame,
        action: () -> T,
    ): T = ScopedValue.where(activeFrame, frame).call<T, Throwable>(action)
}
