package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.TraceEvent
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicLong

/**
 * Bounded USER_NOTIF event buffer backed by a private monitor and semaphore wakeup. Never blocks
 * the ACK thread: a full queue drops the newest event and records [droppedCount] so the kernel is
 * still CONTINUEd, while [close] wakes consumers and drains all buffered events.
 */
internal class TraceEventQueue(
    private val capacity: Int = DEFAULT_CAPACITY,
) {
    init {
        require(capacity > 0) { "TraceEventQueue capacity must be positive: $capacity" }
    }

    private val monitor = Any()
    private val buffer = ArrayDeque<TraceEvent>(capacity)
    private var closed = false
    private val dropped = AtomicLong(0)
    private val signals = Semaphore(0)

    val droppedCount: Long get() = dropped.get()

    fun offer(event: TraceEvent): Boolean {
        val added =
            synchronized(monitor) {
                when {
                    closed -> false
                    buffer.size >= capacity -> {
                        dropped.incrementAndGet()
                        false
                    }
                    else -> {
                        buffer.addLast(event)
                        true
                    }
                }
            }
        if (added) signals.release()
        return added
    }

    fun takeOrNull(): TraceEvent? {
        signals.acquire()
        synchronized(monitor) {
            val next = buffer.removeFirstOrNull()
            if (next != null) return next
            // Queue is closed and drained; re-release so any additional consumer/call also returns null immediately.
            signals.release()
            return null
        }
    }

    fun close() {
        val newlyClosed =
            synchronized(monitor) {
                if (closed) {
                    false
                } else {
                    closed = true
                    true
                }
            }
        if (newlyClosed) signals.release()
    }

    companion object {
        const val DEFAULT_CAPACITY: Int = 1024
    }
}
