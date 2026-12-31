package dev.mazewall.ffi.memory

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import java.lang.foreign.ValueLayout
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NativeArenaTest {
    @Test
    fun `test NativeArena ofConfined lifecycle`() {
        val arena = NativeArena.ofConfined()
        assertTrue(arena.isAlive)

        val segment = arena.allocate(16)
        assertEquals(16L, segment.byteSize())
        assertTrue(segment is ConfinedSegment)

        arena.close()
        assertFalse(arena.isAlive)
        arena.close()
        assertFalse(arena.isAlive)
    }

    @Test
    fun `test NativeArena ofShared lifecycle`() {
        val arena = NativeArena.ofShared()
        assertTrue(arena.isAlive)

        val segment = arena.allocate(ValueLayout.JAVA_INT)
        assertEquals(4L, segment.byteSize())
        assertTrue(segment is SharedSegment)

        arena.close()
        assertFalse(arena.isAlive)
    }

    @Test
    fun `test NativeArena global lifecycle`() {
        val arena = NativeArena.global()
        assertTrue(arena.isAlive)

        val segment = arena.allocate(ValueLayout.JAVA_LONG, 2)
        assertEquals(16L, segment.byteSize())
        assertTrue(segment is SharedSegment)

        // Global allocator must not implement AutoCloseable so callers cannot close it.
        assertFalse(arena is AutoCloseable)
        assertTrue(arena.isAlive)
    }

    @Test
    fun `test NativeArena withConfined closes on normal return and exception`() {
        lateinit var captured: NativeAllocator
        val value = NativeArena.withConfined { allocator ->
            captured = allocator
            assertTrue(allocator.isAlive)
            allocator.allocate(8L).byteSize()
        }
        assertEquals(8L, value)
        assertFalse(captured.isAlive)

        lateinit var failing: NativeAllocator
        assertFailsWith<IllegalStateException> {
            NativeArena.withConfined { allocator ->
                failing = allocator
                throw IllegalStateException("boom")
            }
        }
        assertFalse(failing.isAlive)
    }

    @Test
    fun `test NativeArena snapshotLive tracks open arenas when leakAudit enabled`() {
        val prev = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        try {
            val before = NativeArena.snapshotLive().map { it.id }.toSet()
            val arena = NativeArena.ofConfined()
            try {
                val added = NativeArena.snapshotLive().filter { it.id !in before }
                assertEquals(1, added.size)
                assertFalse(added.single().isShared)
                assertTrue(added.single().allocationSite != null)
            } finally {
                arena.close()
            }
            val remaining = NativeArena.snapshotLive().filter { it.id !in before }
            assertTrue(remaining.isEmpty())
        } finally {
            if (prev == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prev)
        }
    }

    @Test
    fun `test NativeArena allocateFrom String`() {
        NativeArena.ofConfined().use { arena ->
            val segment = arena.allocateFrom("Hello")
            assertEquals(6L, segment.byteSize()) // Including null terminator for C-string allocation from String

            val dest = ByteArray(5)
            ManagedSegment.copy(segment, 0L, dest, 0, 5)
            assertEquals("Hello", String(dest))
        }
    }
}
