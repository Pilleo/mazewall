package dev.mazewall.ffi.internal

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment
import java.lang.invoke.MethodHandle

/**
 * Encapsulates `MethodHandle.invokeExact` calls for subprocess FFM downcalls, keeping
 * [SyscallInvoker] within its Detekt function baseline while maintaining atomic errno
 * capture on POSIX syscalls and direct positive return-code handling on `posix_spawn*`.
 */
@MazewallInternal
public object SubprocessSyscallInvoker {
    public fun initOrDestroyAttrOrActions(
        handle: MethodHandle,
        buffer: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = directErrorCall { handle.invokeExact(buffer) as Int }

    public fun spawnAttrSetFlags(
        handle: MethodHandle,
        attr: MemorySegment,
        flags: Short,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = directErrorCall { handle.invokeExact(attr, flags) as Int }

    public fun spawnAttrSetPgroup(
        handle: MethodHandle,
        attr: MemorySegment,
        pgroup: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = directErrorCall { handle.invokeExact(attr, pgroup) as Int }

    public fun spawnAttrSetSigset(
        handle: MethodHandle,
        attr: MemorySegment,
        sigset: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = directErrorCall { handle.invokeExact(attr, sigset) as Int }

    public fun spawnFileActionsAddDup2(
        handle: MethodHandle,
        actions: MemorySegment,
        fildes: Int,
        newfildes: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = directErrorCall { handle.invokeExact(actions, fildes, newfildes) as Int }

    public fun spawnFileActionsAddInt(
        handle: MethodHandle,
        actions: MemorySegment,
        fd: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = directErrorCall { handle.invokeExact(actions, fd) as Int }

    public fun spawnFileActionsAddPath(
        handle: MethodHandle,
        actions: MemorySegment,
        path: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = directErrorCall { handle.invokeExact(actions, path) as Int }

    public fun posixSpawn(
        handle: MethodHandle,
        pidOut: MemorySegment,
        executablePath: MemorySegment,
        fileActions: MemorySegment,
        attrp: MemorySegment,
        argv: MemorySegment,
        envp: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        directErrorCall {
            handle.invokeExact(pidOut, executablePath, fileActions, attrp, argv, envp) as Int
        }

    public fun sigEmptySet(
        handle: MethodHandle,
        set: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, set) as Int }

    public fun sigAddSet(
        handle: MethodHandle,
        set: MemorySegment,
        signum: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, set, signum) as Int }

    public fun pipe2(
        handle: MethodHandle,
        fds: MemorySegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, fds, flags) as Int }

    public fun epollCreate1(
        handle: MethodHandle,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, flags) as Int }

    public fun epollCtl(
        handle: MethodHandle,
        epfd: Int,
        op: Int,
        fd: Int,
        event: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, epfd, op, fd, event) as Int }

    public fun epollWait(
        handle: MethodHandle,
        epfd: Int,
        events: MemorySegment,
        maxEvents: Int,
        timeoutMillis: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, epfd, events, maxEvents, timeoutMillis) as Int }

    public fun waitid(
        handle: MethodHandle,
        idtype: Int,
        id: Int,
        siginfo: MemorySegment,
        options: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, idtype, id, siginfo, options) as Int }

    public fun pidfdSendSignal(
        handle: MethodHandle,
        pidfd: Int,
        signal: Int,
        info: MemorySegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, pidfd, signal, info, flags) as Int }

    public fun closeRange(
        handle: MethodHandle,
        first: Int,
        last: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, first, last, flags) as Int }

    public fun eventfd(
        handle: MethodHandle,
        initval: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, initval, flags) as Int }

    public fun getsockopt(
        handle: MethodHandle,
        sockfd: Int,
        level: Int,
        optname: Int,
        optval: MemorySegment,
        optlen: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, sockfd, level, optname, optval, optlen) as Int }

    public fun getpeername(
        handle: MethodHandle,
        sockfd: Int,
        addr: MemorySegment,
        addrlen: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, sockfd, addr, addrlen) as Int }

    public fun getsockname(
        handle: MethodHandle,
        sockfd: Int,
        addr: MemorySegment,
        addrlen: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, sockfd, addr, addrlen) as Int }

    public fun shutdown(
        handle: MethodHandle,
        sockfd: Int,
        how: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = intCall { handle.invokeExact(it, sockfd, how) as Int }

    private fun directErrorCall(invoke: () -> Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val code = invoke()
        return if (code == 0) {
            LinuxNative.SyscallResult.Success(0L)
        } else {
            LinuxNative.SyscallResult.Error(code, -1L)
        }
    }
}
