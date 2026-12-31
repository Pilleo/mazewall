package dev.mazewall.platform.lifecycle

import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DeadlineBoundaryTest {
    @ParameterizedTest(name = "remainingNanos={0} -> remainingMillis={1}")
    @CsvSource(
        "-5, 0",
        "0, 0",
        "1, 1",
        "500000, 1",
        "999999, 1",
        "1000000, 1",
        "1000001, 2",
        "2500000, 3",
    )
    fun `remainingMillis rounds positive sub-millisecond remainders up to prevent busy-spin`(
        remainingNanos: Long,
        expectedMillis: Int,
    ) {
        val now = 1_000_000_000L
        val deadline = Deadline(now + remainingNanos)
        assertEquals(expectedMillis, deadline.remainingMillis(now))
        assertEquals(remainingNanos <= 0L, deadline.isExpired(now))
    }

    @Test
    fun `remainingMillis and isExpired handle Long MAX_VALUE wraparound safely`() {
        val now = Long.MAX_VALUE - 500_000L
        val deadline = Deadline.afterDuration(Duration.ofMillis(2), nowNanoTime = now)
        assertFalse(deadline.isExpired(now))
        assertEquals(2, deadline.remainingMillis(now))

        val afterWrap = now + 1_000_000L // wraps past Long.MAX_VALUE to negative
        assertFalse(deadline.isExpired(afterWrap))
        assertEquals(1, deadline.remainingMillis(afterWrap))

        val expired = now + 2_000_000L
        assertTrue(deadline.isExpired(expired))
        assertEquals(0, deadline.remainingMillis(expired))
    }
}
