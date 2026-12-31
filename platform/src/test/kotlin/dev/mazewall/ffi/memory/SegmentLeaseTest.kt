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
import kotlin.test.assertNotEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

class SegmentLeaseTest {
    @Test
    fun `stale lease cannot release a later rental of the same buffer`() {
        SegmentPool.owned(16L, poolSize = 1).retireAfter { pool ->
            val stale = pool.rent()
            val first = stale.segment
            stale.retire()
            pool.rent().retireAfter { current ->
                assertSame(first, current.segment)
                assertNotEquals(stale.generation, current.generation)
                stale.retire()
                assertFailsWith<IllegalStateException> { stale.segment }
                pool.rent().retireAfter { concurrent ->
                    assertNotEquals(current.segment.address(), concurrent.segment.address())
                }
            }
        }
    }

    @Test
    fun `outstanding close rejects atomically and permits retry`() {
        val pool = SegmentPool.owned(16L, poolSize = 1)
        val lease = pool.rent()
        val segment = lease.segment
        try {
            assertFailsWith<IllegalStateException> { pool.retire() }
            segment.writeInt(0, 7)
            pool.rent().retireAfter { assertEquals(0, it.segment.readInt(0)) }
            assertEquals(7, lease.segment.readInt(0))
        } finally {
            lease.retire()
            pool.retire()
        }
        pool.retire()
        lease.retire()
        assertFailsWith<IllegalStateException> { segment.readInt(0) }
        assertFailsWith<IllegalStateException> { pool.rent() }
        assertFailsWith<IllegalStateException> { lease.segment }
    }

    @Test
    fun `borrowed pool closes without closing its arena`() {
        NativeArena.ofConfined().use { arena ->
            val pool = SegmentPool.borrowed(16L, arena, poolSize = 1)
            val lease = pool.rent()
            assertFailsWith<IllegalStateException> { pool.retire() }
            lease.retire()
            pool.retire()
            assertTrue(arena.isAlive)
            arena.allocate(8).writeLong(0, 42)
            assertFailsWith<IllegalStateException> { pool.rent() }
        }
        NativeArena.ofShared().use { arena ->
            SegmentPool.borrowed(ValueLayout.JAVA_LONG, arena).retireAfter { pool ->
                pool.rent().retireAfter { assertEquals(8L, it.segment.byteSize()) }
            }
            assertTrue(arena.isAlive)
        }
    }

    @Test
    fun `foreign and wrong sized leases cannot be returned to another pool`() {
        SegmentPool.owned(16L).retireAfter { owner ->
            SegmentPool.owned(16L).retireAfter { other ->
                SegmentPool.owned(8L).retireAfter { wrongSize ->
                    owner.rent().retireAfter { lease ->
                        assertFailsWith<IllegalArgumentException> { other.returnLease(lease) }
                        assertFailsWith<IllegalArgumentException> { wrongSize.returnLease(lease) }
                        lease.segment.writeInt(0, 19)
                        assertEquals(19, lease.segment.readInt(0))
                    }
                }
            }
        }
    }

    @Test
    fun `raw releases and ambiguous constructors are absent`() {
        assertTrue(
            SegmentPool::class.java.constructors
            .filterNot { it.isSynthetic }
            .isEmpty(),
        )
        assertFalse(
            SegmentPool::class.java.methods.any { method ->
            method.parameterTypes.any { it == ManagedSegment::class.java }
        },
        )
    }

    @Test
    fun `borrowed arena closed externally rejects new rent`() {
        val arena = NativeArena.ofShared()
        val pool = SegmentPool.borrowed(8L, arena)
        arena.close()
        assertFailsWith<IllegalStateException> { pool.rent() }
        pool.retire()
    }

    @Test
    fun `invalid dimensions reject before taking arena ownership`() {
        assertFailsWith<IllegalArgumentException> { SegmentPool.owned(0L) }
        assertFailsWith<IllegalArgumentException> { SegmentPool.owned(-1L) }
        assertFailsWith<IllegalArgumentException> { SegmentPool.owned(8L, poolSize = -1) }
        NativeArena.ofShared().use { arena ->
            assertFailsWith<IllegalArgumentException> { SegmentPool.borrowed(0L, arena) }
            assertTrue(arena.isAlive)
        }
    }
}
