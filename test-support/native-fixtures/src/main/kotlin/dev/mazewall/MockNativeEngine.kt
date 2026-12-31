package dev.mazewall.enforcer.api

import dev.mazewall.platform.engine.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*

import dev.mazewall.platform.fd.*

import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.lifecycle.testSyscallAcquisition
import dev.mazewall.platform.fd.FdOwnership

import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ebadfUnlessDirfd
import dev.mazewall.platform.fd.ebadfUnlessLive
import dev.mazewall.platform.fd.ebadfUnlessMmapBacking
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.seccomp.BpfInstruction

/**
 * A mock implementation of [NativeEngine] for testing fault injection.
 *
 * DESIGN INVARIANT: Mock allocations are aligned with the decoupled, zero-allocation design
 * of the core interfaces. Memory signatures use [ManagedSegment]s explicitly, allowing
 * clean mocking without under-the-hood arena creation.
 */
open class MockNativeEngine(
    override val fileSystem: MockNativeFileSystem = MockNativeFileSystem(),
    override val networking: MockNativeNetworking = MockNativeNetworking(),
    override val process: MockNativeProcess = MockNativeProcess(),
    override val memory: MockNativeMemory = MockNativeMemory(),
    override val subprocess: MockNativeSubprocess = MockNativeSubprocess(),
) : NativeEngine, RawSyscallOperations {
    override val raw: RawSyscallOperations get() = this

    public var syscallResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var ioctlResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var fcntlResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var pollResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)

    public var onSyscall: (nr: Long, a1: dev.mazewall.platform.syscall.NativeArg, a2: dev.mazewall.platform.syscall.NativeArg, a3: dev.mazewall.platform.syscall.NativeArg, a4: dev.mazewall.platform.syscall.NativeArg, a5: dev.mazewall.platform.syscall.NativeArg, a6: dev.mazewall.platform.syscall.NativeArg) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _, _, _, _, _ -> syscallResult }
    public var onIoctl: (fd: FileDescriptor<*, FdState.Open, FdOwnership>, request: Long, arg: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> ioctlResult }
    public var onPoll: (fds: ManagedSegment, nfds: Long, timeout: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> pollResult }

    override fun syscall(
        nr: Long,
        a1: dev.mazewall.platform.syscall.NativeArg,
        a2: dev.mazewall.platform.syscall.NativeArg,
        a3: dev.mazewall.platform.syscall.NativeArg,
        a4: dev.mazewall.platform.syscall.NativeArg,
        a5: dev.mazewall.platform.syscall.NativeArg,
        a6: dev.mazewall.platform.syscall.NativeArg,
    ) = ebadfUnlessLive(a1, a2, a3, a4, a5, a6) ?: onSyscall(nr, a1, a2, a3, a4, a5, a6).testSyscallAcquisition(nr, a1, a2, a3)

    override fun syscall4(
        nr: Long,
        a1: dev.mazewall.platform.syscall.NativeArg,
        a2: dev.mazewall.platform.syscall.NativeArg,
        a3: dev.mazewall.platform.syscall.NativeArg,
        a4: dev.mazewall.platform.syscall.NativeArg,
    ) = ebadfUnlessLive(a1, a2, a3, a4)
        ?: onSyscall(nr, a1, a2, a3, a4, dev.mazewall.platform.syscall.NativeArg.LongArg(0L), dev.mazewall.platform.syscall.NativeArg.LongArg(0L)).testSyscallAcquisition(nr, a1, a2, a3)

    override fun <P : dev.mazewall.ffi.IoctlPayload> ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        command: IoctlCommand<P>,
        arg: dev.mazewall.ffi.TypedSegment<P>,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = raw.ioctl(fd, command.code, arg.segment)

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: ManagedSegment,
    ) = fd.ebadfUnlessLive() ?: onIoctl(fd, request, arg)

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: Long,
    ) = fd.ebadfUnlessLive() ?: onIoctl(fd, request, ManagedSegment.NULL) // Simplified for long args

    public var onFcntl: ((fd: FileDescriptor<*, FdState.Open, FdOwnership>, cmd: Int, arg: Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null

    override fun fcntl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        cmd: Int,
        arg: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        fd.ebadfUnlessLive() ?: run {
            val res = onFcntl?.invoke(fd, cmd, arg) ?: fcntlResult
            if (cmd == NativeConstants.F_DUPFD || cmd == NativeConstants.F_DUPFD_CLOEXEC) res.testAcquisition() else res
        }

    override fun poll(
        fds: ManagedSegment,
        nfds: Long,
        timeout: Int,
    ) = onPoll(fds, nfds, timeout)
}

open class MockNativeFileSystem : NativeFileSystem {
    public var openResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100L)
    public var readlinkResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var closeResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var mmapResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)

    public var onOpen: ((path: ManagedSegment, flags: dev.mazewall.platform.lifecycle.OpenFlags, mode: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null
    public var onOpenat: ((dirfd: FileDescriptor<*, FdState.Open, FdOwnership>, path: ManagedSegment, flags: dev.mazewall.platform.lifecycle.OpenFlags, mode: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null
    public var onClose: (fd: FileDescriptor<*, FdState.Open, FdOwnership>) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { closeResult }

    override fun open(
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        (onOpen?.invoke(path, flags, 0) ?: openResult).testAcquisition()

    override fun open(
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
        mode: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        (onOpen?.invoke(path, flags, mode) ?: open(path, flags)).testAcquisition()

    override fun openat(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        dirfd.ebadfUnlessDirfd() ?: (onOpenat?.invoke(dirfd, path, flags, 0) ?: openResult).testAcquisition()

    public var onOpenat2: ((dirfd: FileDescriptor<*, FdState.Open, FdOwnership>, path: ManagedSegment, how: ManagedSegment, size: Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null

    override fun openat(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        flags: dev.mazewall.platform.lifecycle.OpenFlags,
        mode: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        dirfd.ebadfUnlessDirfd() ?: (onOpenat?.invoke(dirfd, path, flags, mode) ?: openat(dirfd, path, flags)).testAcquisition()

    override fun openat2(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        how: ManagedSegment,
        size: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        dirfd.ebadfUnlessDirfd() ?: (onOpenat2?.invoke(dirfd, path, how, size) ?: openResult).testAcquisition()

    public var onFstat: ((fd: FileDescriptor<*, FdState.Open, FdOwnership>, statBuf: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null
    public var onFstatvfs: ((fd: FileDescriptor<*, FdState.Open, FdOwnership>, statvfsBuf: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null

    override fun readlink(
        path: ManagedSegment,
        buf: ManagedSegment,
        bufsiz: Long,
    ) = readlinkResult

    override fun fstat(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        statBuf: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        fd.ebadfUnlessLive() ?: onFstat?.invoke(fd, statBuf) ?: LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    override fun fstatvfs(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        statvfsBuf: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        fd.ebadfUnlessLive() ?: onFstatvfs?.invoke(fd, statvfsBuf) ?: LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L)

    override fun mmap(
        addr: Long,
        length: Long,
        prot: dev.mazewall.platform.lifecycle.MmapProt,
        flags: dev.mazewall.platform.lifecycle.MmapFlags,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        offset: Long,
    ) = fd.ebadfUnlessMmapBacking() ?: mmapResult

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) =
        if (!fd.claimForClose()) {
            LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EBADF, -1L)
        } else {
            onClose(fd)
        }
}

open class MockNativeNetworking : NativeNetworking {
    public var socketpairResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var socketResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var bindResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var listenResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var acceptResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var connectResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var sendmsgResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var recvmsgResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var recvResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var shutdownResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var getsockoptResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)

    public var onSocketpair: (domain: Int, type: Int, protocol: Int, sv: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _, sv ->
        sv.writeInt(0L, 112)
        sv.writeInt(Int.SIZE_BYTES.toLong(), 113)
        socketpairResult
    }
    public var onSocket: (domain: Int, type: Int, protocol: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> socketResult }
    public var onConnect: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, addr: ManagedSegment, addrlen: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> connectResult }
    public var onAccept: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, addr: ManagedSegment, addrlen: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> acceptResult }
    public var onAccept4: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, addr: ManagedSegment, addrlen: ManagedSegment, flags: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _, _ -> acceptResult }
    public var onBind: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, addr: ManagedSegment, addrlen: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> bindResult }
    public var onListen: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, backlog: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> listenResult }
    public var onShutdown: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, how: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> shutdownResult }
    public var onGetsockopt: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, level: Int, optname: Int, optval: ManagedSegment, optlen: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _, _, _ -> getsockoptResult }
    public var onGetpeername: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, addr: ManagedSegment, addrlen: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L) }
    public var onGetsockname: (sockfd: FileDescriptor<*, FdState.Open, FdOwnership>, addr: ManagedSegment, addrlen: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOSYS, -1L) }

    override fun socketpair(
        domain: Int,
        type: Int,
        protocol: Int,
        sv: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val result = onSocketpair(domain, type, protocol, sv)
        if (result is LinuxNative.SyscallResult.Success) {
            result.descriptorReceipts = listOf(
                NativeDescriptorReceipt.acquired(sv.readInt(0L), synthetic = true),
                NativeDescriptorReceipt.acquired(sv.readInt(Int.SIZE_BYTES.toLong()), synthetic = true),
            )
        }
        return result
    }

    override fun socket(
        domain: Int,
        type: Int,
        protocol: Int,
    ) = onSocket(domain, type, protocol).testAcquisition()

    override fun bind(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ) = sockfd.ebadfUnlessLive() ?: onBind(sockfd, addr, addrlen)

    override fun listen(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        backlog: Int,
    ) = sockfd.ebadfUnlessLive() ?: onListen(sockfd, backlog)

    override fun accept(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ) = sockfd.ebadfUnlessLive() ?: onAccept(sockfd, addr, addrlen).testAcquisition()

    override fun accept4(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
        flags: Int,
    ) = sockfd.ebadfUnlessLive() ?: onAccept4(sockfd, addr, addrlen, flags).testAcquisition()

    override fun connect(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ) = sockfd.ebadfUnlessLive() ?: onConnect(sockfd, addr, addrlen)

    override fun sendmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ) = sockfd.ebadfUnlessLive() ?: sendmsgResult

    override fun recvmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ) = sockfd.ebadfUnlessLive() ?: recvmsgResult

    override fun recv(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        len: Long,
        flags: Int,
    ) = sockfd.ebadfUnlessLive() ?: recvResult

    override fun getsockopt(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
        optval: ManagedSegment,
        optlen: ManagedSegment,
    ) = sockfd.ebadfUnlessLive() ?: onGetsockopt(sockfd, level, optname, optval, optlen)

    override fun getpeername(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ) = sockfd.ebadfUnlessLive() ?: onGetpeername(sockfd, addr, addrlen)

    override fun getsockname(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ) = sockfd.ebadfUnlessLive() ?: onGetsockname(sockfd, addr, addrlen)

    override fun shutdown(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        how: Int,
    ) = sockfd.ebadfUnlessLive() ?: onShutdown(sockfd, how)
}

open class MockNativeProcess : NativeProcess {
    public var tid: dev.mazewall.platform.lifecycle.Tid = dev.mazewall.platform.lifecycle.Tid(1234)
    public var prctlResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var lastPrctlCommand: dev.mazewall.platform.syscall.PrctlCommand? = null

    public var onPrctl: (command: dev.mazewall.platform.syscall.PrctlCommand) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { command ->
        lastPrctlCommand = command
        prctlResult
    }
    public var onPidfdOpen: (pid: Int, flags: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPidfdGetFd: (pidfd: FileDescriptor<*, FdState.Open, FdOwnership>, targetFd: Int, flags: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onKill: (pidOrNegPgid: Int, signal: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onGetpgid: (pid: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(1000L) }
    public var onGetpgrp: () -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(1000L) }
    public var onGetppid: () -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(1000L) }

    public var archPrctlLongResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)
    public var archPrctlAddrResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

    public var lastArchPrctlCode: Int? = null
    public var lastArchPrctlLong: Long? = null
    public var lastArchPrctlAddr: ManagedSegment? = null

    public var onGetOpenFileLimit: (softAndHardOut: ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = {
        LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
    }

    override fun gettid() = tid

    override fun prctl(
        command: dev.mazewall.platform.syscall.PrctlCommand,
    ) = onPrctl(command)

    override fun pidfdOpen(
        pid: dev.mazewall.platform.lifecycle.Pid,
        flags: Int,
    ) = onPidfdOpen(pid.value, flags).testAcquisition()

    override fun pidfdGetFd(
        pidfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        targetFd: Int,
        flags: Int,
    ) = pidfd.ebadfUnlessLive() ?: onPidfdGetFd(pidfd, targetFd, flags).testAcquisition()

    override fun archPrctl(code: Int, addr: Long): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        lastArchPrctlCode = code
        lastArchPrctlLong = addr
        return archPrctlLongResult
    }

    override fun archPrctl(code: Int, addr: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        lastArchPrctlCode = code
        lastArchPrctlAddr = addr
        return archPrctlAddrResult
    }

    override fun kill(pidOrNegPgid: Int, signal: Int) = onKill(pidOrNegPgid, signal)

    override fun getpgid(pid: Int) = onGetpgid(pid)

    override fun getpgrp() = onGetpgrp()

    override fun getppid() = onGetppid()

    override fun getOpenFileLimit(softAndHardOut: ManagedSegment) = onGetOpenFileLimit(softAndHardOut)
}

open class MockNativeSubprocess : NativeSubprocess {
    public var capabilities: SpawnCapabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = true)
    public var spawnedPid: Int = 4242
    public var onPosixSpawnAttrInit: (ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnAttrDestroy: (ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnAttrSetFlags: (ManagedSegment, Short) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnAttrSetPgroup: (ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnAttrSetSigmask: (ManagedSegment, ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnAttrSetSigdefault: (ManagedSegment, ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnFileActionsInit: (ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnFileActionsDestroy: (ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnFileActionsAddDup2: (ManagedSegment, Int, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnFileActionsAddClose: (ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnFileActionsAddChdirNp: (ManagedSegment, ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawnFileActionsAddCloseFromNp: (ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPosixSpawn: (ManagedSegment, ManagedSegment, ManagedSegment, ManagedSegment, ManagedSegment, ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        { pidOut, _, _, _, _, _ ->
            pidOut.writeInt(0L, spawnedPid)
            LinuxNative.SyscallResult.Success(0L)
        }
    public var onSigEmptySet: (ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(0L) }
    public var onSigAddSet: (ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPipe2: (ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { fdsOut, _ ->
        fdsOut.writeInt(0L, 110)
        fdsOut.writeInt(Int.SIZE_BYTES.toLong(), 111)
        LinuxNative.SyscallResult.Success(0L)
    }
    public var onEpollCreate1: (Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { LinuxNative.SyscallResult.Success(120L) }
    public var onEpollCtl: (FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>, Int, Int, ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onEpollWait: (FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>, ManagedSegment, Int, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onWaitidPidfd: (FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>, ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onPidfdSendSignal: (FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>, Int, ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onCloseRange: (Int, Int, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
    public var onEventfd: (Int, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ -> LinuxNative.SyscallResult.Success(121L) }

    override fun spawnCapabilities(): SpawnCapabilities = capabilities

    override fun posixSpawnAttrInit(attr: ManagedSegment) = onPosixSpawnAttrInit(attr)

    override fun posixSpawnAttrDestroy(attr: ManagedSegment) = onPosixSpawnAttrDestroy(attr)

    override fun posixSpawnAttrSetFlags(attr: ManagedSegment, flags: Short) = onPosixSpawnAttrSetFlags(attr, flags)

    override fun posixSpawnAttrSetPgroup(attr: ManagedSegment, pgroup: Int) = onPosixSpawnAttrSetPgroup(attr, pgroup)

    override fun posixSpawnAttrSetSigmask(attr: ManagedSegment, sigmask: ManagedSegment) = onPosixSpawnAttrSetSigmask(attr, sigmask)

    override fun posixSpawnAttrSetSigdefault(attr: ManagedSegment, sigdefault: ManagedSegment) = onPosixSpawnAttrSetSigdefault(attr, sigdefault)

    override fun posixSpawnFileActionsInit(actions: ManagedSegment) = onPosixSpawnFileActionsInit(actions)

    override fun posixSpawnFileActionsDestroy(actions: ManagedSegment) = onPosixSpawnFileActionsDestroy(actions)

    override fun posixSpawnFileActionsAddDup2(actions: ManagedSegment, fildes: Int, newfildes: Int) = onPosixSpawnFileActionsAddDup2(actions, fildes, newfildes)

    override fun posixSpawnFileActionsAddClose(actions: ManagedSegment, fildes: Int) = onPosixSpawnFileActionsAddClose(actions, fildes)

    override fun posixSpawnFileActionsAddChdirNp(actions: ManagedSegment, path: ManagedSegment) = onPosixSpawnFileActionsAddChdirNp(actions, path)

    override fun posixSpawnFileActionsAddCloseFromNp(actions: ManagedSegment, fromFd: Int) = onPosixSpawnFileActionsAddCloseFromNp(actions, fromFd)

    override fun posixSpawn(
        pidOut: ManagedSegment,
        executablePath: ManagedSegment,
        fileActions: ManagedSegment,
        attrp: ManagedSegment,
        argv: ManagedSegment,
        envp: ManagedSegment,
    ) = onPosixSpawn(pidOut, executablePath, fileActions, attrp, argv, envp)

    override fun sigEmptySet(set: ManagedSegment) = onSigEmptySet(set)

    override fun sigAddSet(set: ManagedSegment, signum: Int) = onSigAddSet(set, signum)

    override fun pipe2(fdsOut: ManagedSegment, flags: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val result = onPipe2(fdsOut, flags)
        if (result is LinuxNative.SyscallResult.Success) {
            result.descriptorReceipts = listOf(
                NativeDescriptorReceipt.acquired(fdsOut.readInt(0L), synthetic = true),
                NativeDescriptorReceipt.acquired(fdsOut.readInt(Int.SIZE_BYTES.toLong()), synthetic = true),
            )
        }
        return result
    }

    override fun epollCreate1(flags: Int) = onEpollCreate1(flags).testAcquisition()

    override fun epollCtl(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        op: Int,
        targetFd: Int,
        event: ManagedSegment,
    ) = epfd.ebadfUnlessLive() ?: onEpollCtl(epfd, op, targetFd, event)

    override fun epollWait(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: ManagedSegment,
        maxEvents: Int,
        timeoutMillis: Int,
    ) = epfd.ebadfUnlessLive() ?: onEpollWait(epfd, events, maxEvents, timeoutMillis)

    override fun waitidPidfd(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        siginfo: ManagedSegment,
        options: Int,
    ) = pidfd.ebadfUnlessLive() ?: onWaitidPidfd(pidfd, siginfo, options)

    override fun pidfdSendSignal(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        signal: Int,
        info: ManagedSegment,
        flags: Int,
    ) = pidfd.ebadfUnlessLive() ?: onPidfdSendSignal(pidfd, signal, info, flags)

    override fun closeRange(first: Int, last: Int, flags: Int) = onCloseRange(first, last, flags)

    override fun eventfd(initval: Int, flags: Int) = onEventfd(initval, flags).testAcquisition()
}

open class MockNativeMemory : NativeMemory {
    public var processVmReadvResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var processVmWritevResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var readResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var writeResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
    public var onRead: (fd: FileDescriptor<*, FdState.Open, FdOwnership>, buf: ManagedSegment, count: Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> readResult }
    public var onWrite: (fd: FileDescriptor<*, FdState.Open, FdOwnership>, buf: ManagedSegment, count: Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ -> writeResult }

    override fun processVmReadv(
        pid: dev.mazewall.platform.lifecycle.Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ) = processVmReadvResult

    override fun processVmWritev(
        pid: dev.mazewall.platform.lifecycle.Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ) = processVmWritevResult

    override fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ) = fd.ebadfUnlessLive() ?: onRead(fd, buf, count)

    override fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ) = fd.ebadfUnlessLive() ?: onWrite(fd, buf, count)

    context(arena: NativeArena)
    override fun newSockFProg(
        filters: List<BpfInstruction>,
    ): ManagedSegment {
        require(filters.size <= NativeConstants.BPF_MAXINSNS) {
            "BPF program exceeds kernel maximum instruction limit"
        }
        return arena.allocate(Layouts.SOCK_FPROG)
    }
}
