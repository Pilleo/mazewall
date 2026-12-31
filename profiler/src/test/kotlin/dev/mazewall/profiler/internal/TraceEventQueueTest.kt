package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.TraceEvent
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TraceEventQueueTest {
    @Test
    fun `bounded queue drops newest events instead of growing`() {
        val queue = TraceEventQueue(capacity = 4)
        repeat(4) { i ->
            assertTrue(queue.offer(event(i)))
        }
        assertEquals(0, queue.droppedCount)
        assertFalse(queue.offer(event(99)))
        assertEquals(1, queue.droppedCount)
        assertFalse(queue.offer(event(100)))
        assertEquals(2, queue.droppedCount)
        queue.close()
    }

    @Test
    fun `close while full drains all buffered events and closed offer does not increment droppedCount`() {
        val queue = TraceEventQueue(capacity = 2)
        val first = event(1)
        val second = event(2)
        assertTrue(queue.offer(first))
        assertTrue(queue.offer(second))
        assertFalse(queue.offer(event(3)))
        assertEquals(1, queue.droppedCount)

        queue.close()
        assertFalse(queue.offer(event(4)))
        assertEquals(1, queue.droppedCount)

        assertTrue(queue.takeOrNull() === first)
        assertTrue(queue.takeOrNull() === second)
        assertNull(queue.takeOrNull())
    }

    @Test
    fun `repeated fast-path offer and take cycles followed by close return null cleanly`() {
        val queue = TraceEventQueue(capacity = 4)
        repeat(100) { i ->
            val e = event(i)
            assertTrue(queue.offer(e))
            assertTrue(queue.takeOrNull() === e)
        }
        queue.close()
        repeat(5) {
            assertNull(queue.takeOrNull())
        }
    }

    private fun event(n: Int): TraceEvent =
        TraceEvent(
            tidValue = n,
            syscallName = "openat",
            args = longArrayOf(),
            paths = emptyList(),
            stackTrace = null,
        )
}
