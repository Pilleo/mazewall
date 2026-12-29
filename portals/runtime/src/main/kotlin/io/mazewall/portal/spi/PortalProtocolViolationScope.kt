// @ref: docs/architecture/portals.md
package io.mazewall.portal.spi

import java.util.concurrent.atomic.AtomicReference

/**
 * `ScopedValue`-backed carrier binding an active broker or loopback reply-validation frame so
 * `PortalProtocolViolation.report(...)` records the reason and invokes the frame's quarantine hook.
 */
internal object PortalProtocolViolationScope {
    internal open class Frame(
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

    private val activeFrame: ScopedValue<Frame> = ScopedValue.newInstance()

    fun currentOrNull(): Frame? = if (activeFrame.isBound) activeFrame.get() else null

    fun report(reason: String) {
        check(activeFrame.isBound) {
            "PortalProtocolViolation.report() called outside an active broker verification or callback frame"
        }
        activeFrame.get().markReported(reason)
    }

    fun <T> withFrame(
        frame: Frame,
        action: () -> T,
    ): T = ScopedValue.where(activeFrame, frame).call<T, Throwable>(action)
}
