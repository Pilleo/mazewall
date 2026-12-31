package dev.mazewall.kernelhound.internal.scoped

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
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

    @Test
    fun `dumpScope deletes PID-prefixed temp JFR file inside supplied temp dir`(
        @TempDir tempDir: Path,
    ) {
        val backend = createJfrBackend { tempDir }
        try {
            backend.enterScope(1L)
            backend.markScopeEnd(1L)
            val dump = backend.dumpScope(1L)
            backend.releaseScope()
            assertNotNull(dump)
            Files.list(tempDir).use { entries ->
                assertTrue(entries.toList().isEmpty(), "Expected zero leftover JFR temp files in $tempDir")
            }
        } finally {
            backend.retire()
        }
    }
}
