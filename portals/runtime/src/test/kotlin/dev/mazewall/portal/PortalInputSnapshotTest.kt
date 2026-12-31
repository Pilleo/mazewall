package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.file.DirectoryNotEmptyException
import java.nio.file.Files
import java.nio.file.Path

class PortalInputSnapshotTest {
    @TempDir
    lateinit var spillDirectory: Path

    @Test
    fun `captures bounded input without closing caller stream`() {
        val source = CloseTrackingStream("hello".encodeToByteArray())
        val snapshot = PortalInputSnapshot.capture(source, 5)

        assertEquals(5, snapshot.size)
        assertArrayEquals("hello".encodeToByteArray(), snapshot.bytes())
        assertDoesNotThrow { source.read() }
        assertEquals(false, source.closed)
    }

    @Test
    fun `rejects input beyond configured limit`() {
        val failure =
            assertThrows(PortalCallException::class.java) {
                PortalInputSnapshot.capture(ByteArrayInputStream(byteArrayOf(1, 2, 3)), 2)
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
    }

    @Suppress("DEPRECATION") // SUPPRESSION-RATIONALE: [legacy-compat] Verifies deprecated disk-spilling option stays intact until removal.
    @Test
    fun `spilled snapshot deletes its owned temporary file on close`() {
        val snapshot =
            PortalInputSnapshot.capture(
                ByteArrayInputStream("hello".encodeToByteArray()),
                PortalInputSnapshot.Options(maximumBytes = 5, inMemoryThreshold = 2, spillDirectory = spillDirectory),
            )

        assertEquals("hello", snapshot.useStream { it.readBytes().decodeToString() })
        assertEquals(1, Files.list(spillDirectory).use { it.count() })

        snapshot.close()

        assertEquals(0, Files.list(spillDirectory).use { it.count() })
    }

    @Suppress("DEPRECATION") // SUPPRESSION-RATIONALE: [legacy-compat] Verifies deprecated disk-spilling error handling stays intact until removal.
    @Test
    fun `failed capture retains the original read error and reports spill deletion failure`() {
        val original = IOException("caller read failed")
        val source = object : ByteArrayInputStream(byteArrayOf(1)) {
            override fun read(
                buffer: ByteArray,
                offset: Int,
                length: Int,
            ): Int {
                val count = super.read(buffer, offset, length)
                if (count >= 0) return count
                val spill = Files.list(spillDirectory).use { it.findFirst().orElseThrow() }
                Files.delete(spill)
                Files.createDirectory(spill)
                Files.writeString(spill.resolve("owned-fixture"), "blocks deletion")
                throw original
            }
        }

        val observed = assertThrows(IOException::class.java) {
            PortalInputSnapshot.capture(source, PortalInputSnapshot.Options(1, 0, spillDirectory))
        }

        assertSame(original, observed)
        assertTrue(observed.suppressed.singleOrNull() is DirectoryNotEmptyException)
    }

    @Suppress("DEPRECATION") // SUPPRESSION-RATIONALE: [legacy-compat] Verifies deprecated disk-spilling close failure handling stays intact until removal.
    @ParameterizedTest
    @ValueSource(booleans = [false, true])
    fun `spill close failure preserves failure priority and still deletes the spill`(fatal: Boolean) {
        val original = IOException("spill write failed")
        val close = if (fatal) AssertionError("spill close failed") else IOException("spill close failed")
        val expected = if (fatal) close else original
        val suppressed = if (fatal) original else close
        var closeCalls = 0

        val observed = assertThrows(expected.javaClass) {
            PortalInputSnapshot.capture(ByteArrayInputStream(byteArrayOf(1)), PortalInputSnapshot.Options(1, 0, spillDirectory)) {
                object : OutputStream() {
                    override fun write(value: Int): Unit = throw original

                    override fun close() {
                        closeCalls++
                        throw close
                    }
                }
            }
        }

        assertSame(expected, observed)
        assertSame(suppressed, observed.suppressed.single())
        assertEquals(1, closeCalls)
        assertEquals(0, Files.list(spillDirectory).use { it.count() })
    }

    private class CloseTrackingStream(
        bytes: ByteArray,
    ) : ByteArrayInputStream(bytes) {
        var closed = false

        override fun close() {
            closed = true
            super.close()
        }
    }
}
