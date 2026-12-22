package io.mazewall.platform.fd

import org.junit.jupiter.api.Test
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ResourceRetirementTest {
    @Test
    fun `applyOrClose returns configured resource on success`() {
        var closed = false
        val resource = AutoCloseable { closed = true }
        val configured = ResourceRetirement.applyOrClose(resource) { /* ok */ }
        assertSame(resource, configured)
        assertEquals(false, closed)
    }

    @Test
    fun `applyOrClose closes resource and preserves primary or fatal failure`() {
        var closed = false
        val primary = IllegalStateException("configure failed")
        val resource = AutoCloseable {
            closed = true
            throw IOException("close failed")
        }
        val thrown = assertFailsWith<IllegalStateException> {
            ResourceRetirement.applyOrClose(resource) { throw primary }
        }
        assertSame(primary, thrown)
        assertTrue(closed)
        assertEquals(1, thrown.suppressed.size)

        val fatalClose = OutOfMemoryError("fatal close")
        val resourceWithFatal = AutoCloseable { throw fatalClose }
        val fatalThrown = assertFailsWith<OutOfMemoryError> {
            ResourceRetirement.applyOrClose(resourceWithFatal) { throw primary }
        }
        assertSame(fatalClose, fatalThrown)
    }

    @Test
    fun `transaction commits without closing and rolls back in LIFO order on failure`() {
        val events = mutableListOf<String>()
        val result = ResourceRetirement.transaction {
            bind(AutoCloseable { events += "close-1" })
            bind(AutoCloseable { events += "close-2" })
            "ok"
        }
        assertEquals("ok", result)
        assertTrue(events.isEmpty())

        val failure = IllegalStateException("boom")
        val thrown = assertFailsWith<IllegalStateException> {
            ResourceRetirement.transaction {
                bind(AutoCloseable { events += "close-1" })
                bindCleanup { events += "cleanup-2" }
                bind(AutoCloseable { events += "close-3" })
                throw failure
            }
        }
        assertSame(failure, thrown)
        assertEquals(listOf("close-3", "cleanup-2", "close-1"), events)
    }

    @Test
    fun `RollbackScope asCloseable is idempotent and closes all independently`() {
        val calls = AtomicInteger(0)
        val firstFailure = IOException("first")
        lateinit var closer: java.io.Closeable
        val result = ResourceRetirement.transaction {
            bind(
                AutoCloseable {
                calls.incrementAndGet()
                throw firstFailure
            },
            )
            bind(AutoCloseable { calls.incrementAndGet() })
            closer = asCloseable()
            "committed"
        }
        assertEquals("committed", result)
        val thrown = assertFailsWith<IOException> { closer.close() }
        assertSame(firstFailure, thrown)
        assertEquals(2, calls.get())
        closer.close()
        assertEquals(2, calls.get())
    }

    @Test
    fun `closeAll closes every non-null resource and promotes fatal Error`() {
        val closed = mutableListOf<String>()
        val nonFatal = IOException("non-fatal")
        val fatal = AssertionError("fatal")
        val thrown = assertFailsWith<AssertionError> {
            ResourceRetirement.closeAll(
                null,
                AutoCloseable {
                    closed += "a"
                    throw nonFatal
                },
                AutoCloseable {
                    closed += "b"
                    throw fatal
                },
                AutoCloseable { closed += "c" },
            )
        }
        assertSame(fatal, thrown)
        assertEquals(listOf("a", "b", "c"), closed)
    }

    @Test
    fun `FdEpoch snapshotOwned tracks adopted descriptor with allocation site and removes on retire`() {
        val prev = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        try {
            val syntheticFd = 999_123
            val gen = FdEpoch.adoptKernelReuse(syntheticFd)
            try {
                val found = FdEpoch.snapshotOwned().firstOrNull { it.fd == syntheticFd && it.generation == gen }
                assertNotNull(found)
                assertNotNull(found.allocationSite)
            } finally {
                assertTrue(FdEpoch.retire(syntheticFd, gen))
            }
            assertTrue(FdEpoch.snapshotOwned().none { it.fd == syntheticFd && it.generation == gen })
        } finally {
            if (prev == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prev)
        }
    }
}
