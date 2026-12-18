package io.mazewall.enforcer.internal.supervisor

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class SocketCleanupTest {
    @Test
    fun `interrupted exception in step 1 leaves step 2 un-interrupted and restores flag on rethrow`() {
        Thread.interrupted()
        var interruptedInStep2 = true
        try {
            val cleanup = SocketCleanup()
            cleanup.attempt { throw InterruptedException("step 1") }
            cleanup.attempt { interruptedInStep2 = Thread.currentThread().isInterrupted }
            assertFalse(interruptedInStep2)
            assertFalse(Thread.currentThread().isInterrupted)
            assertThrows<InterruptedException> { cleanup.rethrow() }
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `fatal cleanup Error promotes over earlier Exception`() {
        val ordinary = IllegalStateException("ordinary")
        val fatal = AssertionError("fatal")
        val cleanup = SocketCleanup(ordinary)
        cleanup.attempt { throw fatal }
        val thrown = assertThrows<AssertionError> { cleanup.rethrow() }
        assertSame(fatal, thrown)
        assertEquals(listOf(ordinary), fatal.suppressed.toList())
    }
}
