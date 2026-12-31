package dev.mazewall.kernelhound.internal.testing

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

// @ref: docs/architecture/proposal-testing-profiler.md

internal object InternalSnapshotGuard {
    private val activeDepths = ConcurrentHashMap<Long, AtomicInteger>()
    private val activePlatformTids = ConcurrentHashMap<Int, AtomicInteger>()

    fun isActive(
        logicalThreadId: Long,
        tid: Int = -1,
    ): Boolean {
        val logicalActive = logicalThreadId > 0L && (activeDepths[logicalThreadId]?.get() ?: 0) > 0
        val tidActive = tid > 0 && (activePlatformTids[tid]?.get() ?: 0) > 0
        return logicalActive || tidActive
    }

    fun <T> guarded(block: () -> T): T {
        val logicalId = Thread.currentThread().threadId()
        val osTid = ActiveTaskRegistry.currentPlatformTidOrNull()
        val logicalCounter = activeDepths.computeIfAbsent(logicalId) { AtomicInteger(0) }
        logicalCounter.incrementAndGet()
        val tidEntry = osTid?.let { it to activePlatformTids.computeIfAbsent(it) { AtomicInteger(0) } }
        tidEntry?.second?.incrementAndGet()
        return try {
            block()
        } finally {
            if (tidEntry != null && tidEntry.second.decrementAndGet() <= 0) {
                activePlatformTids.remove(tidEntry.first, tidEntry.second)
            }
            if (logicalCounter.decrementAndGet() <= 0) {
                activeDepths.remove(logicalId, logicalCounter)
            }
        }
    }
}
