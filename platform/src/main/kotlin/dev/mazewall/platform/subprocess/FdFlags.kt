package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MazewallInternal

/** Shared helper for toggling `O_NONBLOCK` via `fcntl(F_GETFL)` / `fcntl(F_SETFL)`. */
@MazewallInternal
public object FdFlags {
    public fun setNonBlocking(
        raw: RawSyscallOperations,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        enabled: Boolean,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        when (val current = raw.fcntl(fd, NativeConstants.F_GETFL, 0L)) {
            is LinuxNative.SyscallResult.Error -> current
            is LinuxNative.SyscallResult.Success -> {
                val flags = current.value
                val mask = NativeConstants.O_NONBLOCK
                val next = if (enabled) flags or mask else flags and mask.inv()
                raw.fcntl(fd, NativeConstants.F_SETFL, next)
            }
        }

    /** Duplicates [fd] to the lowest available descriptor `>= minFd` with `FD_CLOEXEC` set. */
    public fun dupFdCloexec(
        raw: RawSyscallOperations,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        minFd: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        raw.fcntl(fd, NativeConstants.F_DUPFD_CLOEXEC, minFd.toLong())
}
