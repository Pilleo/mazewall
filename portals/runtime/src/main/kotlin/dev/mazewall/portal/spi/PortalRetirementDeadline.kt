package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal fun Deadline?.retirementWaitMillis(maximum: Long): Long = this?.remainingMillis()?.toLong()?.coerceAtMost(maximum) ?: maximum

/** Close can retry an owner whose retirement is already running on another thread. */
internal inline fun <T : Any> ReentrantLock.withRetirementDeadline(
    deadline: Deadline?,
    action: () -> T,
): T? {
    if (deadline == null) return withLock(action)
    if (!tryLock()) {
        val acquired = try {
            tryLock(deadline.remainingMillis().toLong(), TimeUnit.MILLISECONDS)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        }
        if (!acquired) return null
    }
    return try {
        action()
    } finally {
        unlock()
    }
}
