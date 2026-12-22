package io.mazewall.sbob.core.internal

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.Closeable
import java.io.IOException
import java.net.URLClassLoader
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path

class JdkRuntimeIndexCleanupTest {
    @Test
    fun `openJrtWithLoader closes loader if newFileSystem throws`() {
        var loaderClosed = false
        val primary = IOException("newFileSystem failed")
        val loader = object : URLClassLoader(emptyArray(), null) {
            override fun close() {
                loaderClosed = true
            }
        }
        val thrown = assertThrows(IOException::class.java) {
            JdkRuntimeIndex.openJrtWithLoader(loader) { _, _, _ -> throw primary }
        }
        assertSame(primary, thrown)
        assertTrue(loaderClosed)
    }

    @Test
    fun `openJrtWithLoader promotes fatal Error from loader close during rollback`() {
        val primary = IOException("newFileSystem failed")
        val fatal = OutOfMemoryError("loader close fatal")
        val loader = object : URLClassLoader(emptyArray(), null) {
            override fun close() {
                throw fatal
            }
        }
        val thrown = assertThrows(OutOfMemoryError::class.java) {
            JdkRuntimeIndex.openJrtWithLoader(loader) { _, _, _ -> throw primary }
        }
        assertSame(fatal, thrown)
        assertEquals(listOf(primary), thrown.suppressed.toList())
    }

    @Test
    fun `closeIndependently always closes second resource and promotes fatal Error`() {
        var secondClosed = false
        val firstFailure = IOException("fs close failed")
        val secondFailure = IOException("loader close failed")
        val thrown = assertThrows(IOException::class.java) {
            JdkRuntimeIndex.closeIndependently(
                Closeable { throw firstFailure },
                Closeable {
                    secondClosed = true
                    throw secondFailure
                },
            )
        }
        assertTrue(secondClosed)
        assertSame(firstFailure, thrown)
        assertEquals(listOf(secondFailure), thrown.suppressed.toList())

        val fatal = AssertionError("loader fatal")
        val fatalThrown = assertThrows(AssertionError::class.java) {
            JdkRuntimeIndex.closeIndependently(
                Closeable { throw firstFailure },
                Closeable { throw fatal },
            )
        }
        assertSame(fatal, fatalThrown)
        assertEquals(listOf(firstFailure), fatalThrown.suppressed.toList())
    }

    @Test
    fun `openWithJrtOpener closes opened jrt filesystem when initialization fails`(
        @TempDir tempDir: Path,
    ) {
        var closed = false
        val fs = FileSystems.getDefault()
        val missingHome = tempDir.resolve("missing")
        Files.createDirectories(missingHome)
        assertThrows(Throwable::class.java) {
            JdkRuntimeIndex.openWithJrtOpener(missingHome, tempDir) { _, _ ->
                fs to Closeable { closed = true }
            }
        }
        assertTrue(closed, "Opened JRT closeable must be closed when initialization throws")
    }
}
