package dev.mazewall.ffi.networking

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Shared low-level socket and descriptor inspection helpers used across `:platform` and `:profiler`.
 */
@MazewallInternal
public object SocketFdInspector {
    public const val MIN_SOCKADDR_BYTES: Int = 2

    public fun isStatStable(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        devBefore: Long,
        inoBefore: Long,
        statAfter: ManagedSegment,
    ): Boolean =
        native.fileSystem.fstat(fdToken, statAfter) is LinuxNative.SyscallResult.Success &&
            statAfter.readLong(Layouts.STAT_DEV_OFFSET) == devBefore &&
            statAfter.readLong(Layouts.STAT_INO_OFFSET) == inoBefore

    public fun readIntSockOpt(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
        optval: ManagedSegment,
        optlen: ManagedSegment,
    ): Int? {
        optlen.writeInt(0L, Int.SIZE_BYTES)
        val res = native.networking.getsockopt(fdToken, level, optname, optval, optlen)
        return if (res is LinuxNative.SyscallResult.Success && optlen.readInt(0L) >= Int.SIZE_BYTES) {
            optval.readInt(0L)
        } else {
            null
        }
    }

    public fun readIntSockOptOrThrow(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
    ): Int =
        NativeArena.ofConfined().use { arena ->
            val optval = arena.allocate(Int.SIZE_BYTES.toLong())
            val optlen = arena.allocate(Int.SIZE_BYTES.toLong()).apply { writeInt(0L, Int.SIZE_BYTES) }
            when (val res = native.networking.getsockopt(fdToken, level, optname, optval, optlen)) {
                is LinuxNative.SyscallResult.Success -> {
                    val returnedLen = optlen.readInt(0L)
                    check(returnedLen >= Int.SIZE_BYTES) {
                        "getsockopt($level, $optname) returned truncated optlen=$returnedLen"
                    }
                    optval.readInt(0L)
                }
                is LinuxNative.SyscallResult.Error -> error("getsockopt($level, $optname) failed: errno=${res.errno}")
            }
        }

    public fun readLongSockOpt(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
        optval: ManagedSegment,
        optlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        optlen.writeInt(0L, Long.SIZE_BYTES)
        return native.networking.getsockopt(fdToken, level, optname, optval, optlen)
    }

    public fun readLongSockOptOrNull(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
        optval: ManagedSegment,
        optlen: ManagedSegment,
    ): Long? {
        val res = readLongSockOpt(native, fdToken, level, optname, optval, optlen)
        return if (res is LinuxNative.SyscallResult.Success && optlen.readInt(0L) >= Long.SIZE_BYTES) {
            optval.readLong(0L)
        } else {
            null
        }
    }

    public fun readSockaddrBytes(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        addrBuf: ManagedSegment,
        lenBuf: ManagedSegment,
        maxBytes: Int,
        isPeer: Boolean,
    ): ByteArray? {
        lenBuf.writeInt(0L, maxBytes)
        val res =
            if (isPeer) {
                native.networking.getpeername(fdToken, addrBuf, lenBuf)
            } else {
                native.networking.getsockname(fdToken, addrBuf, lenBuf)
            }
        if (res !is LinuxNative.SyscallResult.Success) return null
        val len = lenBuf.readInt(0L).coerceIn(0, maxBytes)
        if (len < MIN_SOCKADDR_BYTES) return null
        val bytes = ByteArray(len)
        ManagedSegment.copy(addrBuf, 0L, bytes, 0, len)
        return bytes
    }
}
