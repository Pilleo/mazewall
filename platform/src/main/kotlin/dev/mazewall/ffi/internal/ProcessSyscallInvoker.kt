package dev.mazewall.ffi.internal

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment
import java.lang.invoke.MethodHandle

/**
 * Dedicated utility to perform process-related FFM downcalls and immediately capture errno.
 */
@MazewallInternal
public object ProcessSyscallInvoker {
    public fun setrlimit(
        handle: MethodHandle,
        resource: Int,
        bounds: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, resource, bounds) as Int }
    }

    public fun getrlimit(
        handle: MethodHandle,
        resource: Int,
        out: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, resource, out) as Int }
    }

    public fun kill(
        handle: MethodHandle,
        pidOrNegPgid: Int,
        signal: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, pidOrNegPgid, signal) as Int }
    }

    public fun getpgid(
        handle: MethodHandle,
        pid: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, pid) as Int }
    }

    public fun getpgrp(handle: MethodHandle): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it) as Int }
    }

    public fun getppid(handle: MethodHandle): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it) as Int }
    }
}
