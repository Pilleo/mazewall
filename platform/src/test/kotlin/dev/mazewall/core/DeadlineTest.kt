package dev.mazewall.platform.lifecycle

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class DeadlineTest {
    @Test
    fun `afterMillis handles large duration without overflow`() {
        val now = 1_000_000_000L
        val deadline = Deadline.afterMillis(Long.MAX_VALUE, now)
        assertEquals(Long.MAX_VALUE, deadline.nanoTime - now)
        assertFalse(deadline.isExpired(now))
        assertEquals(Int.MAX_VALUE, deadline.remainingMillis(now))
    }

    @Test
    fun `a negative clock origin can cross zero without shortening the budget`() {
        val now = -1_000_000_000L
        val deadline = Deadline.afterMillis(30_000L, now)
        assertEquals(29_000_000_000L, deadline.nanoTime)
        assertEquals(30_000, deadline.remainingMillis(now))
        assertFalse(deadline.isExpired(0L))
        assertTrue(deadline.isExpired(deadline.nanoTime))
    }

    @Test
    fun `deadline expires at the target when the clock wraps`() {
        val now = Long.MAX_VALUE - 100L
        val deadline = Deadline.afterMillis(10L, now)
        assertEquals(10, deadline.remainingMillis(now))
        assertFalse(deadline.isExpired(now))
        val justBefore = deadline.nanoTime - 1L
        assertEquals(1, deadline.remainingMillis(justBefore))
        assertFalse(deadline.isExpired(justBefore))
        assertTrue(deadline.isExpired(deadline.nanoTime))
        assertTrue(deadline.isExpired(deadline.nanoTime + 1L))
    }

    @Test
    fun `zero duration expires immediately and negative duration is rejected`() {
        val now = Long.MIN_VALUE
        val deadline = Deadline.afterMillis(0L, now)
        assertEquals(0, deadline.remainingMillis(now))
        assertTrue(deadline.isExpired(now))
        assertThrows<IllegalArgumentException> { Deadline.afterMillis(-1L, now) }
    }

    @Test
    fun `afterDuration handles zero, positive, overflow saturation, and rejects negative`() {
        val now = 10_000L
        val zero = Deadline.afterDuration(java.time.Duration.ZERO, now)
        assertEquals(0L, zero.remainingNanos(now))
        assertTrue(zero.isExpired(now))

        val positive = Deadline.afterDuration(java.time.Duration.ofMillis(250), now)
        assertEquals(250_000_000L, positive.remainingNanos(now))
        assertFalse(positive.isExpired(now))

        val overflow = Deadline.afterDuration(java.time.Duration.ofSeconds(Long.MAX_VALUE), now)
        assertEquals(Long.MAX_VALUE, overflow.remainingNanos(now))
        assertFalse(overflow.isExpired(now))

        val edgeSeconds = Long.MAX_VALUE / 1_000_000_000L
        val edgeNanos = Long.MAX_VALUE % 1_000_000_000L
        val exactMax = Deadline.afterDuration(java.time.Duration.ofSeconds(edgeSeconds, edgeNanos), now)
        assertEquals(Long.MAX_VALUE, exactMax.remainingNanos(now))
        val justOverMax = Deadline.afterDuration(java.time.Duration.ofSeconds(edgeSeconds, edgeNanos + 1L), now)
        assertEquals(Long.MAX_VALUE, justOverMax.remainingNanos(now))

        assertThrows<IllegalArgumentException> { Deadline.afterDuration(java.time.Duration.ofNanos(-1L), now) }
    }

    @Test
    fun `join waits for thread completion within deadline`() {
        val started = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val worker = Thread.ofPlatform().start {
            started.countDown()
            release.await()
        }
        assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS))
        release.countDown()
        val deadline = Deadline.afterDuration(java.time.Duration.ofSeconds(5))
        deadline.join(worker)
        assertFalse(worker.isAlive)

        // Joining an already-terminated thread or expired deadline returns immediately.
        Deadline.afterDuration(java.time.Duration.ZERO).join(worker)
        assertFalse(worker.isAlive)
    }
}
