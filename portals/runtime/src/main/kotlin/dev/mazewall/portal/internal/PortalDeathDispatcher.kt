// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.portal.PortalDeathEvent
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.function.Consumer
import java.util.logging.Level
import java.util.logging.Logger

/**
 * Dispatches broker-authoritative [PortalDeathEvent] notifications onto a bounded daemon
 * executor off the `PortalIo` thread, isolating listener exceptions and shutting down cleanly
 * when the owning broker closes.
 */
@OptIn(MazewallExperimental::class)
internal class PortalDeathDispatcher(
    private val logger: Logger,
    queueCapacity: Int = DEFAULT_QUEUE_CAPACITY,
) {
    private val listeners = CopyOnWriteArrayList<Consumer<PortalDeathEvent>>()
    private val closed = AtomicBoolean(false)
    private val threadSeq = AtomicInteger(1)
    private val executor =
        ThreadPoolExecutor(
            0,
            1,
            30L,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(queueCapacity),
            { runnable ->
                Thread(runnable, "portal-death-notifier-${threadSeq.getAndIncrement()}").apply {
                    isDaemon = true
                }
            },
            ThreadPoolExecutor.DiscardOldestPolicy(),
        )

    fun register(listener: Consumer<PortalDeathEvent>): AutoCloseable {
        if (closed.get()) return AutoCloseable {}
        listeners.add(listener)
        return AutoCloseable {
            listeners.remove(listener)
        }
    }

    fun publish(event: PortalDeathEvent) {
        if (closed.get() || listeners.isEmpty()) return
        val snapshot = listeners.toList()
        if (snapshot.isEmpty()) return
        executor.execute {
            for (listener in snapshot) {
                dispatchSingle(listener, event)
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [observer-boundary] Isolate listener failures so one bad consumer cannot block remaining death notifications.
    private fun dispatchSingle(
        listener: Consumer<PortalDeathEvent>,
        event: PortalDeathEvent,
    ) {
        try {
            listener.accept(event)
        } catch (failure: Exception) {
            logger.log(Level.WARNING, "portal death listener threw an exception for pid=${event.workerPid}", failure)
        }
    }

    fun shutdown() {
        if (!closed.compareAndSet(false, true)) return
        listeners.clear()
        executor.shutdown()
        try {
            if (!executor.awaitTermination(SHUTDOWN_WAIT_MS, TimeUnit.MILLISECONDS)) {
                executor.shutdownNow()
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            executor.shutdownNow()
        }
    }

    private companion object {
        const val DEFAULT_QUEUE_CAPACITY = 256
        const val SHUTDOWN_WAIT_MS = 1_000L
    }
}
