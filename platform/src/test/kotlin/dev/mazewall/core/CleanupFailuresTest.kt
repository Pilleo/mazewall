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
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CleanupFailuresTest {
    @Test
    fun `failure fold preserves identities and deduplicates aliases`() {
        val first = IllegalStateException("first")
        val second = IllegalArgumentException("second")
        assertSame(first, CleanupFailures.merge(null, first))
        assertSame(first, CleanupFailures.merge(first, first))
        repeat(2) { assertSame(first, CleanupFailures.merge(first, second)) }
        assertEquals(listOf(second), first.suppressed.toList())
    }

    @Test
    fun `fatal errors take precedence and first fatal identity wins`() {
        val ordinary = IllegalStateException("ordinary")
        val fatal = LinkageError("fatal")
        val laterFatal = AssertionError("later")
        assertSame(fatal, CleanupFailures.merge(ordinary, fatal))
        assertSame(fatal, CleanupFailures.merge(fatal, laterFatal))
        assertEquals(listOf(ordinary, laterFatal), fatal.suppressed.toList())
    }

    @Test
    fun `fold does not alter caller interruption policy`() {
        Thread.interrupted()
        try {
            CleanupFailures.merge(null, InterruptedException("cleanup"))
            assertFalse(Thread.currentThread().isInterrupted)
            Thread.currentThread().interrupt()
            CleanupFailures.merge(null, IllegalStateException("cleanup"))
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `runWithCleanup runs all steps when an earlier cleanup step throws on happy path`() {
        var secondStepRan = false
        val thrown =
            org.junit.jupiter.api.assertThrows<IllegalStateException> {
                ResourceRetirement.runWithCleanup(
                    action = {},
                    cleanup = {
                        attempt { throw IllegalStateException("first cleanup failure") }
                        attempt { secondStepRan = true }
                    },
                )
            }
        assertTrue(secondStepRan)
        assertEquals("first cleanup failure", thrown.message)
    }

    @Test
    fun `runWithCleanup promotes fatal cleanup Error over action failure and runs remaining steps`() {
        var secondStepRan = false
        val fatal = AssertionError("fatal cleanup")
        val thrown =
            org.junit.jupiter.api.assertThrows<AssertionError> {
                ResourceRetirement.runWithCleanup(
                    action = { throw java.io.IOException("action failure") },
                    cleanup = {
                        attempt { throw fatal }
                        attempt { secondStepRan = true }
                    },
                )
            }
        assertTrue(secondStepRan)
        assertSame(fatal, thrown)
        assertTrue(thrown.suppressed.any { it is java.io.IOException && it.message == "action failure" })
    }

    @Test
    fun `runWithCleanup does not clear a pre-existing interrupt flag before action executes`() {
        Thread.interrupted()
        Thread.currentThread().interrupt()
        try {
            val seenInterruptedInAction =
                ResourceRetirement.runWithCleanup(
                    action = { Thread.currentThread().isInterrupted },
                    cleanup = {},
                )
            assertTrue(seenInterruptedInAction)
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `ResourceRetirement promotes fatal Error over earlier Exception and runs all steps`() {
        var thirdStepRan = false
        val first = IllegalStateException("first")
        val fatal = AssertionError("fatal")
        val retirement = ResourceRetirement()
        retirement.record(first)
        retirement.attempt { throw fatal }
        retirement.attempt { thirdStepRan = true }
        val thrown = org.junit.jupiter.api
            .assertThrows<AssertionError> { retirement.finish() }
        assertTrue(thirdStepRan)
        assertSame(fatal, thrown)
        assertEquals(listOf(first), fatal.suppressed.toList())
    }

    @Test
    fun `ResourceRetirement defers InterruptedException until finish so subsequent steps run clear`() {
        Thread.interrupted()
        var interruptedDuringSecondStep = true
        try {
            val retirement = ResourceRetirement()
            retirement.attempt { throw InterruptedException("step 1") }
            retirement.attempt { interruptedDuringSecondStep = Thread.currentThread().isInterrupted }
            assertFalse(interruptedDuringSecondStep)
            assertFalse(Thread.currentThread().isInterrupted)
            org.junit.jupiter.api
                .assertThrows<InterruptedException> { retirement.finish() }
            assertTrue(Thread.currentThread().isInterrupted)
            // Subsequent finishFailure must not re-set interrupt after it has been restored once.
            Thread.interrupted()
            retirement.finishFailure()
            assertFalse(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }
}
