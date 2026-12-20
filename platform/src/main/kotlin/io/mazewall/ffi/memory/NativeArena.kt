package io.mazewall.ffi.memory

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.OpenFlags
import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout

/**
 * An opaque wrapper for [java.lang.foreign.Arena] to isolate FFM from domain logic.
 */
@MazewallInternal
public class NativeArena internal constructor(
    public val arena: Arena,
    public val isShared: Boolean,
) : AutoCloseable {
    override fun close() {
        if (!arena.scope().isAlive) return
        arena.close()
    }

    public val isAlive: Boolean get() = arena.scope().isAlive

    private fun wrap(segment: MemorySegment): ManagedSegment = if (isShared) SharedSegment(segment) else ConfinedSegment(segment)

    public fun allocate(byteSize: Long): ManagedSegment = wrap(arena.allocate(byteSize))

    public fun allocate(
        byteSize: Long,
        byteAlignment: Long,
    ): ManagedSegment = wrap(arena.allocate(byteSize, byteAlignment))

    public fun allocate(layout: MemoryLayout): ManagedSegment = wrap(arena.allocate(layout))

    public fun allocate(
        layout: MemoryLayout,
        count: Long,
    ): ManagedSegment = wrap(arena.allocate(layout, count))

    public fun allocateFrom(value: String): ManagedSegment = wrap(arena.allocateFrom(value))

    public fun allocatePointerArray(elements: List<ManagedSegment>): ManagedSegment {
        val ptrSize = ValueLayout.ADDRESS.byteSize()
        val array = arena.allocate(Math.multiplyExact((elements.size + 1).toLong(), ptrSize), ptrSize)
        elements.forEachIndexed { index, element ->
            array.set(ValueLayout.ADDRESS, index.toLong() * ptrSize, element.native)
        }
        array.set(ValueLayout.ADDRESS, elements.size.toLong() * ptrSize, MemorySegment.NULL)
        return wrap(array)
    }

    public companion object {
        public fun ofConfined(): NativeArena = NativeArena(Arena.ofConfined(), isShared = false)

        public fun ofShared(): NativeArena = NativeArena(Arena.ofShared(), isShared = true)

        public fun global(): NativeArena = NativeArena(Arena.global(), isShared = true)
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
