package dev.mazewall.ffi.memory

import dev.mazewall.platform.fd.retireAfter
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SegmentPoolContractTest {
    @Test
    fun `owned pool zeroes reused segments, rejects double-close corruption, and guards close atomically`() {
        SegmentPool.owned(byteSize = 64L, poolSize = 1).retireAfter { pool ->
            val first = pool.rent()
            first.segment.writeByte(0L, 0x7A.toByte())
            first.segment.writeByte(63L, 0x3C.toByte())

            assertFailsWith<IllegalStateException> { pool.retire() }

            first.retire()
            first.retire() // idempotent double-close must not double-enqueue

            assertFailsWith<IllegalStateException> { pool.checkedSegment(first) }

            val reused = pool.rent()
            try {
                assertEquals(0.toByte(), reused.segment.readByte(0L))
                assertEquals(0.toByte(), reused.segment.readByte(63L))
                val overflow = pool.rent()
                try {
                    overflow.segment.writeByte(0L, 1.toByte())
                    assertEquals(1.toByte(), overflow.segment.readByte(0L))
                } finally {
                    overflow.retire()
                }
            } finally {
                reused.retire()
            }
        }
    }

    @Test
    fun `cross-pool lease operations are rejected`() {
        SegmentPool.owned(byteSize = 32L, poolSize = 1).retireAfter { poolA ->
            SegmentPool.owned(byteSize = 32L, poolSize = 1).retireAfter { poolB ->
                poolA.rent().retireAfter { leaseA ->
                    assertFailsWith<IllegalArgumentException> { poolB.checkedSegment(leaseA) }
                    assertFailsWith<IllegalArgumentException> { poolB.returnLease(leaseA) }
                }
            }
        }
    }

    @Test
    fun `borrowed pool respects caller arena lifetime and fails closed after arena close`() {
        val arena = NativeArena.ofShared()
        val pool = SegmentPool.borrowed(byteSize = 32L, arena = arena, poolSize = 1)
        try {
            val lease = pool.rent()
            lease.segment.writeByte(0L, 42.toByte())
            lease.retire()
            pool.retire()
            assertTrue(arena.isAlive, "closing a borrowed pool must not close caller arena")

            SegmentPool.borrowed(byteSize = 32L, arena = arena, poolSize = 1).retireAfter { second ->
                val held = second.rent()
                try {
                    arena.close()
                    assertFailsWith<IllegalStateException> { second.checkedSegment(held) }
                    assertFailsWith<IllegalStateException> { second.rent() }
                } finally {
                    held.retire()
                }
            }
        } finally {
            if (arena.isAlive) arena.close()
        }
    }
}
