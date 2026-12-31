package dev.mazewall.platform.socket

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Wait until a stream socket is readable, bounded by `timeoutMs`.
 * Implemented by the caller via poll so [SocketIo] does not take [dev.mazewall.platform.engine.RawSyscallOperations].
 */
@MazewallInternal
public fun interface SocketPoll {
    public fun poll(timeoutMs: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>
}

/**
 * Stream sockets do not preserve message boundaries. Callers must loop until
 * `total` bytes move or a non-[NativeConstants.EINTR] error / zero-length transfer occurs.
 */
@MazewallInternal
public object SocketIo {
    public fun writeFully(
        memory: NativeMemory,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        total: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        transferFully(total) { offset, remaining ->
            memory.write(fd, slice(buf, offset, remaining), remaining)
        }

    /**
     * Reads [total] bytes, polling the remaining [deadline] before each [NativeMemory.read].
     * There is no unbounded read path: an expired deadline is [NativeConstants.ETIMEDOUT].
     */
    public fun readFully(
        memory: NativeMemory,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        total: Long,
        deadline: Deadline,
        poll: SocketPoll,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        require(total >= 0L) { "transfer length must be non-negative" }
        var offset = 0L
        while (offset < total) {
            awaitReadable(deadline, poll)?.let { return it }
            when (val res = readOnce(memory, fd, buf, offset, total)) {
                is LinuxNative.SyscallResult.Error -> if (res.errno != NativeConstants.EINTR) return res
                is LinuxNative.SyscallResult.Success -> offset += res.value
            }
        }
        return LinuxNative.SyscallResult.Success(total)
    }

    private fun awaitReadable(
        deadline: Deadline,
        poll: SocketPoll,
    ): LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>? {
        while (true) {
            val timeoutMs = deadline.remainingMillis()
            if (timeoutMs <= 0) {
                return LinuxNative.SyscallResult.Error(NativeConstants.ETIMEDOUT, -1L)
            }
            when (val pollRes = poll.poll(timeoutMs)) {
                is LinuxNative.SyscallResult.Error -> if (pollRes.errno != NativeConstants.EINTR) return pollRes
                is LinuxNative.SyscallResult.Success -> {
                    return if (pollRes.value <= 0L) LinuxNative.SyscallResult.Error(NativeConstants.ETIMEDOUT, pollRes.value) else null
                }
            }
        }
    }

    private fun readOnce(
        memory: NativeMemory,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        offset: Long,
        total: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val remaining = total - offset
        return when (val res = memory.read(fd, slice(buf, offset, remaining), remaining)) {
            is LinuxNative.SyscallResult.Error -> res
            is LinuxNative.SyscallResult.Success -> {
                if (res.value <= 0L) LinuxNative.SyscallResult.Error(NativeConstants.EIO, res.value) else res
            }
        }
    }

    private fun slice(
        buf: ManagedSegment,
        offset: Long,
        remaining: Long,
    ): ManagedSegment = if (offset == 0L) buf.asSlice(0L, remaining) else buf.asSlice(offset, remaining)

    private fun transferFully(
        total: Long,
        op: (offset: Long, remaining: Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        require(total >= 0L) { "transfer length must be non-negative" }
        var offset = 0L
        while (offset < total) {
            val remaining = total - offset
            when (val res = op(offset, remaining)) {
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    return res
                }
                is LinuxNative.SyscallResult.Success -> {
                    if (res.value <= 0L) {
                        return LinuxNative.SyscallResult.Error(NativeConstants.EIO, res.value)
                    }
                    offset += res.value
                }
            }
        }
        return LinuxNative.SyscallResult.Success(total)
    }
}
