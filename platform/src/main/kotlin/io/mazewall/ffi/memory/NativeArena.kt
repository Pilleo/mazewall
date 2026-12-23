package io.mazewall.ffi.memory

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.OpenFlags
import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlin.contracts.ExperimentalContracts
import kotlin.contracts.InvocationKind
import kotlin.contracts.contract

/**
 * Non-owning allocation view over a native [Arena].
 *
 * Separating allocation from ownership prevents non-owners (including [NativeArena.global])
 * from calling `close()` on arenas they do not own. Do NOT widen transient
 * `context(arena: NativeArena)` helpers to [NativeAllocator], because [NativeArena.global]
 * implements [NativeAllocator] and would allow permanent off-heap leaks (see `.agents/CODE_QUALITY.md`).
 */
@MazewallInternal
public interface NativeAllocator {
    public val isAlive: Boolean

    public fun allocate(byteSize: Long): ManagedSegment

    public fun allocate(
        byteSize: Long,
        byteAlignment: Long,
    ): ManagedSegment

    public fun allocate(layout: MemoryLayout): ManagedSegment

    public fun allocate(
        layout: MemoryLayout,
        count: Long,
    ): ManagedSegment

    public fun allocateFrom(value: String): ManagedSegment

    public fun allocatePointerArray(elements: List<ManagedSegment>): ManagedSegment
}

private class GlobalNativeAllocator(
    private val arena: Arena,
) : NativeAllocator {
    override val isAlive: Boolean get() = arena.scope().isAlive

    override fun allocate(byteSize: Long): ManagedSegment = SharedSegment(arena.allocate(byteSize))

    override fun allocate(
        byteSize: Long,
        byteAlignment: Long,
    ): ManagedSegment = SharedSegment(arena.allocate(byteSize, byteAlignment))

    override fun allocate(layout: MemoryLayout): ManagedSegment = SharedSegment(arena.allocate(layout))

    override fun allocate(
        layout: MemoryLayout,
        count: Long,
    ): ManagedSegment = SharedSegment(arena.allocate(layout, count))

    override fun allocateFrom(value: String): ManagedSegment = SharedSegment(arena.allocateFrom(value))

    override fun allocatePointerArray(elements: List<ManagedSegment>): ManagedSegment {
        val ptrSize = ValueLayout.ADDRESS.byteSize()
        val array = arena.allocate(Math.multiplyExact((elements.size + 1).toLong(), ptrSize), ptrSize)
        elements.forEachIndexed { index, element ->
            array.set(ValueLayout.ADDRESS, index.toLong() * ptrSize, element.native)
        }
        array.set(ValueLayout.ADDRESS, elements.size.toLong() * ptrSize, MemorySegment.NULL)
        return SharedSegment(array)
    }
}

/**
 * An opaque wrapper for [java.lang.foreign.Arena] to isolate FFM from domain logic.
 */
@MazewallInternal
public class NativeArena internal constructor(
    public val arena: Arena,
    public val isShared: Boolean,
    private val trackingId: Long,
) : NativeAllocator,
    AutoCloseable {
    internal constructor(
        arena: Arena,
        isShared: Boolean,
    ) : this(arena, isShared, trackingId = 0L)

    override fun close() {
        try {
            if (!arena.scope().isAlive) return
            arena.close()
        } finally {
            if (trackingId != 0L && !arena.scope().isAlive) {
                liveArenas.remove(trackingId)
            }
        }
    }

    override val isAlive: Boolean get() = arena.scope().isAlive

    private fun wrap(segment: MemorySegment): ManagedSegment = if (isShared) SharedSegment(segment) else ConfinedSegment(segment)

    override fun allocate(byteSize: Long): ManagedSegment = wrap(arena.allocate(byteSize))

    override fun allocate(
        byteSize: Long,
        byteAlignment: Long,
    ): ManagedSegment = wrap(arena.allocate(byteSize, byteAlignment))

    override fun allocate(layout: MemoryLayout): ManagedSegment = wrap(arena.allocate(layout))

    override fun allocate(
        layout: MemoryLayout,
        count: Long,
    ): ManagedSegment = wrap(arena.allocate(layout, count))

    override fun allocateFrom(value: String): ManagedSegment = wrap(arena.allocateFrom(value))

    override fun allocatePointerArray(elements: List<ManagedSegment>): ManagedSegment {
        val ptrSize = ValueLayout.ADDRESS.byteSize()
        val array = arena.allocate(Math.multiplyExact((elements.size + 1).toLong(), ptrSize), ptrSize)
        elements.forEachIndexed { index, element ->
            array.set(ValueLayout.ADDRESS, index.toLong() * ptrSize, element.native)
        }
        array.set(ValueLayout.ADDRESS, elements.size.toLong() * ptrSize, MemorySegment.NULL)
        return wrap(array)
    }

    @MazewallInternal
    public data class LiveArena(
        public val id: Long,
        public val isShared: Boolean,
        public val allocationSite: Throwable?,
    )

    public companion object {
        private val sequence = AtomicLong()
        private val liveArenas = ConcurrentHashMap<Long, LiveArena>()

        private val leakAuditEnabled: Boolean
            get() = System.getProperty("mazewall.leakAudit")?.equals("true", ignoreCase = true) == true

        private fun createTracked(
            arena: Arena,
            isShared: Boolean,
        ): NativeArena {
            if (!leakAuditEnabled) return NativeArena(arena, isShared)
            val id = sequence.incrementAndGet()
            liveArenas[id] = LiveArena(id, isShared, Throwable("NativeArena allocation (id=$id, isShared=$isShared)"))
            return NativeArena(arena, isShared, trackingId = id)
        }

        public fun ofConfined(): NativeArena = createTracked(Arena.ofConfined(), isShared = false)

        public fun ofShared(): NativeArena = createTracked(Arena.ofShared(), isShared = true)

        public fun global(): NativeAllocator = GlobalNativeAllocator(Arena.global())

        /**
         * Loans a confined [NativeArena] for the duration of [block] and deterministically closes it fatal-first on exit.
         *
         * SUPPRESSION-RATIONALE: [cleanup-boundary] Preserves primary failure and promotes fatal close Error via CleanupFailures.merge.
         */
        @OptIn(ExperimentalContracts::class)
        @Suppress("TooGenericExceptionCaught")
        public inline fun <T> withConfined(block: (NativeArena) -> T): T {
            contract {
                callsInPlace(block, InvocationKind.EXACTLY_ONCE)
            }
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Closed in finally on all exit paths including non-local returns.
            @Suppress("MissingUseCall")
            val arena = ofConfined()
            var primary: Throwable? = null
            try {
                return block(arena)
            } catch (failure: Throwable) {
                primary = failure
                throw failure
            } finally {
                io.mazewall.platform.fd.ResourceRetirement
                    .closeMerging(arena, primary)
            }
        }

        /** Returns currently open tracked arenas when `-Dmazewall.leakAudit=true` is enabled. */
        @MazewallInternal
        public fun snapshotLive(): List<LiveArena> = liveArenas.values.sortedBy { it.id }
    }
}

@MazewallInternal
context(arena: NativeArena)
public fun openPath(
    path: String,
    flags: io.mazewall.platform.lifecycle.OpenFlags,
    native: io.mazewall.platform.engine.NativeEngine = io.mazewall.platform.engine.LinuxNative
        .snapshot(),
): io.mazewall.platform.engine.LinuxNative.SyscallResult<Long, *> {
    val segment = arena.allocateFrom(path)
    return native.fileSystem
        .open(segment, flags)
}

@MazewallInternal
context(arena: NativeArena)
public fun allocateBpfProgram(filters: List<io.mazewall.platform.seccomp.BpfInstruction>): ManagedSegment {
    return io.mazewall.platform.engine.LinuxNative.memory
        .newSockFProg(filters)
}
