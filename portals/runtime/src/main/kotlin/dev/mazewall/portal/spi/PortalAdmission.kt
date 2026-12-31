package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.Deadline
import java.io.IOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/** Thrown when channel admission exhausts its caller RPC deadline before acquiring send/receive locks. */
internal class PortalAdmissionTimeoutException : IOException("portal admission timed out")

/** Admission is part of the RPC budget, and cancellation is independent of the lock owner. */
internal object PortalAdmission {
    private const val CANCELLATION_SLICE_MS = 50L

    fun acquire(
        lock: ReentrantLock,
        deadline: Deadline,
        cancelled: () -> Boolean,
    ) {
        while (true) {
            if (cancelled()) fail("cancelled")
            val remaining = deadline.remainingMillis().toLong()
            if (remaining <= 0) throw PortalAdmissionTimeoutException()
            if (lock.tryLock(minOf(remaining, CANCELLATION_SLICE_MS), TimeUnit.MILLISECONDS)) {
                if (cancelled()) {
                    lock.unlock()
                    fail("cancelled")
                }
                if (deadline.isExpired()) {
                    lock.unlock()
                    throw PortalAdmissionTimeoutException()
                }
                return
            }
        }
    }

    private fun fail(reason: String): Nothing = throw IOException("portal admission $reason")
}
