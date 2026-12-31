package dev.mazewall.ffi.internal

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment
import java.lang.invoke.MethodHandle

/** Encapsulates filesystem metadata downcall invocations (`lgetxattr`, `fstatvfs`) inside a `*SyscallInvoker` for atomic errno capture. */
@MazewallInternal
public object ExtendedAttributeSyscallInvoker {
    public fun lgetxattrSize(
        handle: MethodHandle,
        path: MemorySegment,
        name: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = longCall { handle.invokeExact(it, path, name, MemorySegment.NULL, 0L) as Long }

    public fun fstatvfs(
        handle: MethodHandle,
        fd: Int,
        statvfsBuf: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, fd, statvfsBuf) as Int }
}
