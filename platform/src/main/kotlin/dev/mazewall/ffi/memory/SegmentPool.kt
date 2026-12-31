package dev.mazewall.ffi.memory

import dev.mazewall.ffi.Layouts
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemoryLayout
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Reuses fixed-size native buffers under generation-specific leases.
 *
 * [owned] pools own a shared arena. [borrowed] pools leave arena lifetime and thread confinement
 * to the caller. Closing either pool with outstanding leases fails without changing its state.
 * Overflow allocations are retained: [poolSize] is a preallocation count, not a retention limit.
 */
@MazewallInternal
public class SegmentPool private constructor(
    private val layout: MemoryLayout?,
    public val byteSize: Long,
    private val poolSize: Int,
    private val allocator: NativeAllocator,
    private val arenaForOwnership: NativeArena?,
) : Retireable {
    private val queue = ConcurrentLinkedQueue<ManagedSegment>()
    private val checkedOut = mutableMapOf<Long, SegmentLease>()
    private var generation = 0L
    private var closed = false

    init {
        repeat(poolSize) { queue.offer(allocate()) }
    }

    /** Returns an exclusive, zeroed rental. Close the lease, never return a raw segment. */
    @Synchronized
    public fun rent(): SegmentLease {
        check(!closed) { "SegmentPool is closed" }
        check(allocator.isAlive) { "SegmentPool arena is closed" }
        val nextGeneration = Math.incrementExact(generation)
        val buffer = queue.poll() ?: allocate()
        buffer.fill(0)
        val lease = SegmentLease(this, nextGeneration, buffer)
        generation = nextGeneration
        checkedOut[nextGeneration] = lease
        return lease
    }

    @Synchronized
    public fun checkedSegment(lease: SegmentLease): ManagedSegment {
        require(lease.owner === this) { "Segment lease belongs to another pool" }
        check(checkedOut[lease.generation] === lease) { "Segment lease is closed" }
        check(allocator.isAlive) { "SegmentPool arena is closed" }
        return lease.buffer
    }

    @Synchronized
    public fun returnLease(lease: SegmentLease) {
        require(lease.owner === this && lease.buffer.byteSize() == byteSize) {
            "Segment lease does not belong to this pool or has the wrong size"
        }
        // Exact lease identity, not the reusable native address, is the authority to return.
        if (checkedOut[lease.generation] !== lease) return
        checkedOut.remove(lease.generation)
        queue.offer(lease.buffer)
    }

    /** Rejects outstanding leases atomically; callers may close them and retry. */
    @Synchronized
    override fun retire() {
        if (closed) return
        check(checkedOut.isEmpty()) { "Cannot close SegmentPool with ${checkedOut.size} outstanding lease(s)" }
        arenaForOwnership?.close()
        queue.clear()
        closed = true
    }

    private fun allocate(): ManagedSegment = layout?.let(allocator::allocate) ?: allocator.allocate(byteSize)

    public companion object {
        public fun owned(
            layout: MemoryLayout,
            poolSize: Int = 16,
        ): SegmentPool = ownedPool(layout, layout.byteSize(), poolSize)

        public fun owned(
            byteSize: Long,
            poolSize: Int = 16,
        ): SegmentPool = ownedPool(null, byteSize, poolSize)

        public fun borrowed(
            layout: MemoryLayout,
            arena: NativeArena,
            poolSize: Int = 16,
        ): SegmentPool = borrowedPool(layout, layout.byteSize(), poolSize, arena)

        public fun borrowed(
            byteSize: Long,
            arena: NativeArena,
            poolSize: Int = 16,
        ): SegmentPool = borrowedPool(null, byteSize, poolSize, arena)

        private fun validate(
            byteSize: Long,
            poolSize: Int,
        ) {
            require(byteSize > 0) { "SegmentPool byteSize must be positive" }
            require(poolSize >= 0) { "SegmentPool poolSize must not be negative" }
        }

        private fun ownedPool(
            layout: MemoryLayout?,
            byteSize: Long,
            poolSize: Int,
        ): SegmentPool {
            validate(byteSize, poolSize)
            // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back on failure via ResourceRetirement; otherwise owned by returned SegmentPool.
            @Suppress("MissingUseCall")
            val arena = NativeArena.ofShared()
            return dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = { SegmentPool(layout, byteSize, poolSize, arena, arenaForOwnership = arena) },
                rollback = arena::close,
            )
        }

        private fun borrowedPool(
            layout: MemoryLayout?,
            byteSize: Long,
            poolSize: Int,
            arena: NativeArena,
        ): SegmentPool {
            validate(byteSize, poolSize)
            return SegmentPool(layout, byteSize, poolSize, arena, arenaForOwnership = null)
        }

        private fun globalPool(
            layout: MemoryLayout,
            poolSize: Int = 16,
        ): SegmentPool {
            val byteSize = layout.byteSize()
            validate(byteSize, poolSize)
            return SegmentPool(layout, byteSize, poolSize, NativeArena.global(), arenaForOwnership = null)
        }

        /** Process-lifetime daemon pool backed by [NativeArena.global]; individual sessions close leases only. */
        public val SECCOMP_NOTIF_POOL: SegmentPool = globalPool(Layouts.SECCOMP_NOTIF)

        /** Process-lifetime daemon pool backed by [NativeArena.global]; individual sessions close leases only. */
        public val SECCOMP_NOTIF_RESP_POOL: SegmentPool = globalPool(Layouts.SECCOMP_NOTIF_RESP)
    }
}
