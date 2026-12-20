@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.scoped

import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.profiler.api.ScopeOptions
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ScopedProfilerFailClosedTest {
    @Test
    fun `non-Linux platform fails closed across isSupported and beginScope`() {
        val nonLinux = ScopedBehaviorEngine(isLinux = { false })
        assertFalse(nonLinux.isSupported())
        assertThrows<UnsupportedPlatformException> { nonLinux.beginScope("mac", ScopeOptions.defaults()) }
    }

    @Test
    fun `JfrFenceFilter slices strictly by ScopeFenceEvent and handles first-scope delay and DataLoss`() {
        val t0 = Instant.parse("2026-12-20T00:00:00.000Z")
        val begin1 = t0
        val write1 = t0.plusMillis(120) // > 50ms after begin1; must NOT falsely report ringWrapped!
        val end1 = t0.plusMillis(130)
        val writeOutside = t0.plusMillis(131) // 1ms after end1: must NOT bleed into scope 1!

        val events = listOf(
            RawJfrEvent(JfrFenceFilter.FENCE_EVENT_NAME, begin1, begin1, fenceSeq = 1L, fencePhase = JfrFenceFilter.PHASE_BEGIN),
            RawJfrEvent(
                typeName = JfrFenceFilter.SOCKET_WRITE_EVENT_NAME,
                startTime = write1,
                endTime = write1.plusMillis(1),
                socketWrite = JfrSocketWriteEvent(write1, write1.plusMillis(1), "127.0.0.1", 5432, 42L, "main", listOf("App.query:10")),
            ),
            RawJfrEvent(JfrFenceFilter.FENCE_EVENT_NAME, end1, end1, fenceSeq = 1L, fencePhase = JfrFenceFilter.PHASE_END),
            RawJfrEvent(
                typeName = JfrFenceFilter.SOCKET_WRITE_EVENT_NAME,
                startTime = writeOutside,
                endTime = writeOutside.plusMillis(1),
                socketWrite = JfrSocketWriteEvent(writeOutside, writeOutside.plusMillis(1), "127.0.0.1", 8080, 99L, "main", listOf("App.http:20")),
            ),
        )

        val dump = JfrFenceFilter.filter(events, scopeSeq = 1L)
        assertFalse(dump.ringWrapped)
        assertEquals(1, dump.events.size)
        assertEquals(5432, dump.events.single().port)

        // Missing BEGIN fence (evicted from ring) fails closed with ringWrapped = true.
        val evicted = JfrFenceFilter.filter(events.drop(1), scopeSeq = 1L)
        assertTrue(evicted.ringWrapped)
        assertTrue(evicted.events.isEmpty())

        // DataLoss event fails closed with ringWrapped = true.
        val withLoss = events + RawJfrEvent(JfrFenceFilter.DATA_LOSS_EVENT_NAME, write1, write1)
        val lossDump = JfrFenceFilter.filter(withLoss, scopeSeq = 1L)
        assertTrue(lossDump.ringWrapped)
        assertTrue(lossDump.events.isEmpty())
    }
}
