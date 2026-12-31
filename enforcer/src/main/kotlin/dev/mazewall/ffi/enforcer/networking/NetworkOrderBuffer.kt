package dev.mazewall.ffi.enforcer.networking

import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeIntBigEndian
import dev.mazewall.ffi.memory.writeIntBigEndianUnaligned
import dev.mazewall.ffi.memory.writeLongBigEndian
import dev.mazewall.ffi.memory.writeLongBigEndianUnaligned
import java.lang.foreign.MemorySegment

/**
 * A type-safe value class wrapper around raw [MemorySegment]s that restricts write operations
 * to Big Endian (Network) byte ordering.
 *
 * This enforces endianness correctness at compile-time for socket communication payloads.
 */
@JvmInline
internal value class NetworkOrderBuffer(
    val segment: MemorySegment,
) {
    public fun writeInt(
        offset: Long,
        value: Int,
    ) {
        segment.writeIntBigEndian(offset, value)
    }

    public fun writeIntUnaligned(
        offset: Long,
        value: Int,
    ) {
        segment.writeIntBigEndianUnaligned(offset, value)
    }

    public fun writeLong(
        offset: Long,
        value: Long,
    ) {
        segment.writeLongBigEndian(offset, value)
    }

    public fun writeLongUnaligned(
        offset: Long,
        value: Long,
    ) {
        segment.writeLongBigEndianUnaligned(offset, value)
    }

    public fun writeByte(
        offset: Long,
        value: Byte,
    ) {
        segment.writeByte(offset, value)
    }
}
