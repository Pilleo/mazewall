package dev.mazewall.ffi.memory

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.VarHandle
import java.nio.ByteBuffer

private val LONG_VH: VarHandle = ValueLayout.JAVA_LONG.varHandle()
private val INT_VH: VarHandle = ValueLayout.JAVA_INT.varHandle()

/**
 * Models ownership and confinement of a native memory segment.
 *
 * ARCHITECTURAL INVARIANT: ManagedSegment ensures that FFM interactions are type-safe
 * and scope-aware. It prevents passing segments with incorrect layouts or invalid
 * lifecycles to native system calls, mitigating memory corruption risks at the JVM boundary.
 */
@MazewallInternal
public sealed interface ManagedSegment {
    /**
     * Returns the raw native address of this segment.
     */
    public fun address(): Long

    /**
     * Returns the size of this segment in bytes.
     */
    public fun byteSize(): Long

    /**
     * Returns a slice of this segment.
     */
    public fun asSlice(
        offset: Long,
        newSize: Long,
    ): ManagedSegment

    public companion object {
        /**
         * Represents a NULL memory segment.
         */
        public val NULL: ManagedSegment = SharedSegment(MemorySegment.NULL)

        /**
         * Wraps a raw native address and size into a ManagedSegment.
         */
        public fun ofAddress(
            address: Long,
            size: Long,
        ): ManagedSegment = SharedSegment(MemorySegment.ofAddress(address).reinterpret(size))

        /**
         * Wraps a raw native address and size into a [ManagedSegment] bounded by [arena]'s lifetime
         * so closing [arena] deterministically invalidates derived views before unmapping.
         */
        public fun ofAddress(
            address: Long,
            size: Long,
            arena: NativeArena,
        ): ManagedSegment {
            val segment = MemorySegment.ofAddress(address).reinterpret(size, arena.arena, null)
            return if (arena.isShared) SharedSegment(segment) else ConfinedSegment(segment)
        }

        /**
         * Copies a byte array into a managed segment.
         */
        public fun copy(
            src: ByteArray,
            srcOffset: Int,
            dest: ManagedSegment,
            destOffset: Long,
            size: Int,
        ) {
            MemorySegment.copy(src, srcOffset, dest.native, ValueLayout.JAVA_BYTE, destOffset, size)
        }

        /**
         * Copies from a managed segment into a byte array.
         */
        public fun copy(
            src: ManagedSegment,
            srcOffset: Long,
            dest: ByteArray,
            destOffset: Int,
            size: Int,
        ) {
            MemorySegment.copy(src.native, ValueLayout.JAVA_BYTE, srcOffset, dest, destOffset, size)
        }
    }
}

/**
 * A segment that is confined to a single thread and a deterministic lifecycle ([java.lang.foreign.Arena]).
 */
@JvmInline
@MazewallInternal
public value class ConfinedSegment(
    public val native: MemorySegment,
) : ManagedSegment {
    override fun address(): Long = native.address()

    override fun byteSize(): Long = native.byteSize()

    override fun asSlice(
        offset: Long,
        newSize: Long,
    ): ConfinedSegment = ConfinedSegment(native.asSlice(offset, newSize))
}

/**
 * A segment that can be shared across multiple threads.
 */
@JvmInline
@MazewallInternal
public value class SharedSegment(
    public val native: MemorySegment,
) : ManagedSegment {
    override fun address(): Long = native.address()

    override fun byteSize(): Long = native.byteSize()

    override fun asSlice(
        offset: Long,
        newSize: Long,
    ): SharedSegment = SharedSegment(native.asSlice(offset, newSize))
}

/**
 * Internal access to the raw FFM segment for use within the FFI boundary.
 */
@MazewallInternal
public val ManagedSegment.native: MemorySegment get() = when (this) {
        is ConfinedSegment -> this.native
        is SharedSegment -> this.native
    }

@MazewallInternal
public fun ManagedSegment.readByte(offset: Long): Byte = this.native.readByte(offset)

@MazewallInternal
public fun ManagedSegment.writeByte(
    offset: Long,
    value: Byte,
): Unit = this.native.writeByte(offset, value)

@MazewallInternal
public fun ManagedSegment.readShort(offset: Long): Short = this.native.readShort(offset)

@MazewallInternal
public fun ManagedSegment.writeShort(
    offset: Long,
    value: Short,
): Unit = this.native.writeShort(offset, value)

@MazewallInternal
public fun ManagedSegment.readInt(offset: Long): Int = this.native.readInt(offset)

@MazewallInternal
public fun ManagedSegment.writeInt(
    offset: Long,
    value: Int,
): Unit = this.native.writeInt(offset, value)

@MazewallInternal
public fun ManagedSegment.readIntUnaligned(offset: Long): Int = this.native.readIntUnaligned(offset)

@MazewallInternal
public fun ManagedSegment.writeIntUnaligned(
    offset: Long,
    value: Int,
): Unit = this.native.writeIntUnaligned(offset, value)

@MazewallInternal
public fun ManagedSegment.readLong(offset: Long): Long = this.native.readLong(offset)

@MazewallInternal
public fun ManagedSegment.writeLong(
    offset: Long,
    value: Long,
): Unit = this.native.writeLong(offset, value)

@MazewallInternal
public fun ManagedSegment.readLongUnaligned(offset: Long): Long = this.native.readLongUnaligned(offset)

@MazewallInternal
public fun ManagedSegment.writeLongUnaligned(
    offset: Long,
    value: Long,
): Unit = this.native.writeLongUnaligned(offset, value)

@MazewallInternal
public fun ManagedSegment.readLongAcquire(offset: Long): Long = LONG_VH.getAcquire(this.native, offset) as Long

@MazewallInternal
public fun ManagedSegment.writeLongRelease(
    offset: Long,
    value: Long,
) {
    LONG_VH.setRelease(this.native, offset, value)
}

@MazewallInternal
public fun ManagedSegment.readIntAcquire(offset: Long): Int = INT_VH.getAcquire(this.native, offset) as Int

@MazewallInternal
public fun ManagedSegment.writeIntRelease(
    offset: Long,
    value: Int,
) {
    INT_VH.setRelease(this.native, offset, value)
}

@MazewallInternal
public fun memoryLoadLoadFence() {
    VarHandle.loadLoadFence()
}

@MazewallInternal
public fun ManagedSegment.fill(value: Byte) {
    this.native.fill(value)
}

@MazewallInternal
public val NativeArena.unwrap: java.lang.foreign.Arena get() = this.arena

@MazewallInternal
public val ManagedSegment.unwrap: java.lang.foreign.MemorySegment get() = this.native

@MazewallInternal
public fun ManagedSegment.readString(offset: Long): String = this.native.getString(offset)

/** Returns a read-only [ByteBuffer] view over this segment without exposing FFM types. */
@MazewallInternal
public fun ManagedSegment.asReadOnlyByteBuffer(): ByteBuffer = this.native.asReadOnly().asByteBuffer()

/** Returns a read-only [ManagedSegment] view over this segment without exposing FFM types. */
@MazewallInternal
public fun ManagedSegment.asReadOnly(): ManagedSegment =
    when (this) {
        is ConfinedSegment -> ConfinedSegment(this.native.asReadOnly())
        is SharedSegment -> SharedSegment(this.native.asReadOnly())
    }
