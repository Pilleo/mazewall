package dev.mazewall.ffi.internal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ErrnoSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Tid
import java.lang.foreign.MemorySegment
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodType

/**
 * Dedicated utility to perform FFM downcalls and immediately capture errno,
 * ensuring atomicity and preventing the JVM from overwriting errno.
 */
@MazewallInternal
public object SyscallInvoker {
    public fun liveInfoStatus(
        handle: MethodHandle,
        out: MemorySegment,
        outBytes: Int,
    ): Int = handle.invokeExact(out, outBytes) as Int

    public fun liveBufferStatus(
        handle: MethodHandle,
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int = handle.invokeExact(request, requestBytes, out, outBytes) as Int

    public fun syscall(
        handle: MethodHandle,
        nr: Long,
        a1: Long,
        a2: Long,
        a3: Long,
        a4: Long,
        a5: Long,
        a6: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return longCall { handle.invokeExact(it, nr, a1, a2, a3, a4, a5, a6) as Long }
    }

    public fun ioctlAddr(
        handle: MethodHandle,
        fd: Int,
        request: Long,
        arg: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, fd, request, arg) as Int }
    }

    public fun ioctlLong(
        handle: MethodHandle,
        fd: Int,
        request: Long,
        arg: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, fd, request, arg) as Int }
    }

    public fun fcntl(
        handle: MethodHandle,
        fd: Int,
        cmd: Int,
        arg: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, fd, cmd, arg) as Int }
    }

    public fun poll(
        handle: MethodHandle,
        fds: MemorySegment,
        nfds: Long,
        timeout: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, fds, nfds, timeout) as Int }
    }

    public fun open(
        handle: MethodHandle,
        path: MemorySegment,
        flags: Int,
        mode: Int = 0,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, path, flags, mode) as Int }
    }

    public fun openat(
        handle: MethodHandle,
        dirfd: Int,
        path: MemorySegment,
        flags: Int,
        mode: Int = 0,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, dirfd, path, flags, mode) as Int }
    }

    public fun mmap(
        handle: MethodHandle,
        addr: MemorySegment,
        length: Long,
        prot: Int,
        flags: Int,
        fd: Int,
        offset: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return ErrnoSegment.withCapturedState { capturedState ->
            val ret = handle.invokeExact(capturedState.segment, addr, length, prot, flags, fd, offset) as MemorySegment
            RealNativeHelper.result(ret.address(), capturedState.getErrno())
        }
    }

    private val closeMethodType: MethodType =
        MethodType.methodType(Int::class.javaPrimitiveType, MemorySegment::class.java, Int::class.javaPrimitiveType)

    public fun close(
        handle: MethodHandle,
        fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        closeWithDispatch(
            fd = fd,
            preDispatchCheck = { require(handle.type() == closeMethodType) },
            dispatch = { segment, value -> handle.invokeExact(segment, value) as Int },
        )

    internal fun closeWithDispatch(
        fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        preDispatchCheck: () -> Unit = {},
        dispatch: (MemorySegment, Int) -> Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        preDispatchCheck()
        val value = fd.value
        return ErrnoSegment.withCapturedState { capturedState ->
            val segment = capturedState.segment
            if (!fd.claimForClose()) return@withCapturedState LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
            val ret = dispatch(segment, value)
            RealNativeHelper.result(ret.toLong(), capturedState.getErrno())
        }
    }

    public fun readlink(
        handle: MethodHandle,
        path: MemorySegment,
        buf: MemorySegment,
        bufsiz: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return longCall { handle.invokeExact(it, path, buf, bufsiz) as Long }
    }

    public fun lremovexattr(
        handle: MethodHandle,
        path: MemorySegment,
        name: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, path, name) as Int }
    }

    public fun socketpair(
        handle: MethodHandle,
        domain: Int,
        type: Int,
        protocol: Int,
        sv: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, domain, type, protocol, sv) as Int }
    }

    public fun accept4(
        handle: MethodHandle,
        sockfd: Int,
        addr: MemorySegment,
        addrlen: MemorySegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, sockfd, addr, addrlen, flags) as Int }
    }

    public fun socket(
        handle: MethodHandle,
        domain: Int,
        type: Int,
        protocol: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, domain, type, protocol) as Int }
    }

    public fun bind(
        handle: MethodHandle,
        sockfd: Int,
        addr: MemorySegment,
        addrlen: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, sockfd, addr, addrlen) as Int }
    }

    public fun listen(
        handle: MethodHandle,
        sockfd: Int,
        backlog: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, sockfd, backlog) as Int }
    }

    public fun accept(
        handle: MethodHandle,
        sockfd: Int,
        addr: MemorySegment,
        addrlen: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, sockfd, addr, addrlen) as Int }
    }

    public fun connect(
        handle: MethodHandle,
        sockfd: Int,
        addr: MemorySegment,
        addrlen: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, sockfd, addr, addrlen) as Int }
    }

    public fun sendmsg(
        handle: MethodHandle,
        sockfd: Int,
        msg: MemorySegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return longCall { handle.invokeExact(it, sockfd, msg, flags) as Long }
    }

    public fun recvmsg(
        handle: MethodHandle,
        sockfd: Int,
        msg: MemorySegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return longCall { handle.invokeExact(it, sockfd, msg, flags) as Long }
    }

    public fun recv(
        handle: MethodHandle,
        sockfd: Int,
        buf: MemorySegment,
        len: Long,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return longCall { handle.invokeExact(it, sockfd, buf, len, flags) as Long }
    }

    public fun gettid(handle: MethodHandle): Tid =
        Tid(
            intCall { handle.invokeExact(it) as Int }
                .getOrThrow("gettid")
                .toInt(),
        )

    public fun prctl(
        handle: MethodHandle,
        option: Int,
        arg2: Long,
        arg3: Long,
        arg4: Long,
        arg5: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, option, arg2, arg3, arg4, arg5) as Int }
    }

    public fun pidfdOpen(
        handle: MethodHandle,
        pid: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, pid, flags) as Int }
    }

    public fun pidfdGetFd(
        handle: MethodHandle,
        pidfd: Int,
        targetFd: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, pidfd, targetFd, flags) as Int }
    }

    public fun archPrctlLong(
        handle: MethodHandle,
        code: Int,
        addr: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, code, addr) as Int }
    }

    public fun archPrctlAddr(
        handle: MethodHandle,
        code: Int,
        addr: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { handle.invokeExact(it, code, addr) as Int }
    }
}

@MazewallInternal
public fun intCall(invoke: (MemorySegment) -> Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
    return ErrnoSegment.withCapturedState { capturedState ->
        val ret = invoke(capturedState.segment)
        RealNativeHelper.result(ret.toLong(), capturedState.getErrno())
    }
}

@MazewallInternal
public fun longCall(invoke: (MemorySegment) -> Long): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
    return ErrnoSegment.withCapturedState { capturedState ->
        val ret = invoke(capturedState.segment)
        RealNativeHelper.result(ret, capturedState.getErrno())
    }
}
