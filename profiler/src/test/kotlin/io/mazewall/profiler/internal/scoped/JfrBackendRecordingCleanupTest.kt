package io.mazewall.profiler.internal.scoped

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

class JfrBackendRecordingCleanupTest {
    @Test
    fun `configureAndStartRecording returns recording on success without closing`() {
        var closed = false
        val fake = AutoCloseable { closed = true }
        val result = configureAndStartRecording(fake) { /* configured */ }
        assertSame(fake, result)
        assertEquals(false, closed)
    }

    @Test
    fun `configureAndStartRecording closes recording when configure or start throws`() {
        var closed = false
        val failure = IllegalStateException("start failed")
        val fake = AutoCloseable { closed = true }
        val thrown = assertFailsWith<IllegalStateException> {
            configureAndStartRecording(fake) { throw failure }
        }
        assertSame(failure, thrown)
        assertTrue(closed)
    }
}
