package io.mazewall.platform.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.MazewallInternal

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
}
