package dev.mazewall.platform.fd

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class FailureBoundaryTest {
    @Test
    fun `captureThrowable returns null on success and preserves Error without clearing interrupt`() {
        assertNull(FailureBoundary.captureThrowable {})

        val error = AssertionError("fatal")
        try {
            Thread.currentThread().interrupt()
            val captured = FailureBoundary.captureThrowable { throw error }
            assertSame(error, captured)
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
        assertFalse(Thread.currentThread().isInterrupted)
    }

    @Test
    fun `foldFailure preserves prior fatal Error over secondary Exception`() {
        val fatal = AssertionError("primary fatal")
        val secondary = IllegalStateException("secondary")
        val merged = FailureBoundary.foldFailure(fatal) { throw secondary }
        assertSame(fatal, merged)
        assertEquals(listOf<Throwable>(secondary), fatal.suppressed.toList())
    }

    @Test
    fun `captureNonFatal and runCatchingNonFatal let Error propagate unwrapped`() {
        val error = AssertionError("must propagate")
        assertSame(error, assertThrows(AssertionError::class.java) { FailureBoundary.captureNonFatal { throw error } })
        assertSame(
            error,
            assertThrows(AssertionError::class.java) {
                val result = FailureBoundary.runCatchingNonFatal(action = { throw error }, onFailure = { "swallowed" })
                assertEquals("unreachable", result)
            },
        )
        val failure = IllegalStateException("non-fatal")
        assertSame(failure, FailureBoundary.captureNonFatal { throw failure })
        assertEquals(
            "handled",
            FailureBoundary.runCatchingNonFatal(action = { throw failure }, onFailure = { "handled" }),
        )
    }
}
