package io.mazewall.ffi.internal

import io.mazewall.ffi.LayoutValidator
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.isBpfFdReturningCommand
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.claimDupIfNeeded
import io.mazewall.platform.fd.ebadfUnlessDirfd
import io.mazewall.platform.fd.ebadfUnlessLive
import io.mazewall.platform.fd.ebadfUnlessMmapBacking
import io.mazewall.platform.fd.recordDescriptorAcquisition
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.platform.syscall.*
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles

/**
 * Real implementation of NativeEngine using FFM to call Linux system calls.
 *
 * DESIGN INVARIANT: This implementation is completely pure and allocation-free on the per-syscall
 * hot paths. It does not utilize [nativeScope] or create internal [Arena] instances.
 * Captured error states are optimized using thread-local segments via [ErrnoSegment].
 */

internal object RealNativeEngine : NativeEngine, RawSyscallOperations, NativeStackContextProvider {
    override val stackContexts: NativeStackContexts = UnsupportedNativeStackContexts
    override val fileSystem: NativeFileSystem = RealNativeFileSystem
    override val networking: NativeNetworking = RealNativeNetworking
    override val process: NativeProcess = RealNativeProcess
    override val memory: NativeMemory = RealNativeMemory
    override val subprocess: NativeSubprocess = RealNativeSubprocess
    override val raw: RawSyscallOperations get() = this

    private val SYSCALL: MethodHandle =
        RealNativeHelper.downcall(
            "syscall",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(1),
            Linker.Option.captureCallState("errno"),
        )
    private val IOCTL_ADDR: MethodHandle =
        RealNativeHelper.downcall(
            "ioctl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.firstVariadicArg(2),
            Linker.Option.captureCallState("errno"),
        )
    private val IOCTL_LONG: MethodHandle =
        RealNativeHelper.downcall(
            "ioctl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(2),
            Linker.Option.captureCallState("errno"),
        )
    private val FCNTL: MethodHandle =
        RealNativeHelper.downcall(
            "fcntl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(2),
            Linker.Option.captureCallState("errno"),
        )
    private val POLL: MethodHandle =
        RealNativeHelper.downcall(
            "poll",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )

    init {
        LayoutValidator.validate()
    }

    override fun syscall(
        nr: Long,
        a1: io.mazewall.platform.syscall.NativeArg,
        a2: io.mazewall.platform.syscall.NativeArg,
        a3: io.mazewall.platform.syscall.NativeArg,
        a4: io.mazewall.platform.syscall.NativeArg,
        a5: io.mazewall.platform.syscall.NativeArg,
        a6: io.mazewall.platform.syscall.NativeArg,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        ebadfUnlessLive(a1, a2, a3, a4, a5, a6)?.let { return it }
        RawNativeTransfer.validate(nr, arrayOf(a1, a2, a3, a4, a5, a6))
        val arch = io.mazewall.platform.syscall.Arch
            .current()
        val result = SyscallInvoker.syscall(
            SYSCALL,
            nr,
            a1.asLong,
            a2.asLong,
            a3.asLong,
            a4.asLong,
            a5.asLong,
            a6.asLong,
        )
        val createsDescriptor = isDescriptorCreatingSyscall(arch, nr, a1.asLong, a2.asLong, a3.asLong)
        return if (createsDescriptor) result.recordDescriptorAcquisition() else result
    }

    private fun isDescriptorCreatingSyscall(
        arch: io.mazewall.platform.syscall.Arch,
        nr: Long,
        a1: Long,
        a2: Long,
        a3: Long,
    ): Boolean {
        if (arch.isSimpleDescriptorCreatingSyscall(nr)) return true
        if (nr == arch.bpf.toLong()) return isBpfFdReturningCommand(a1)

        val isDup = nr == arch.fcntl.toLong() && (a2 == NativeConstants.F_DUPFD.toLong() || a2 == NativeConstants.F_DUPFD_CLOEXEC.toLong())
        val isLandlockRuleset = nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR && a3 == 0L
        val isSeccompListener = nr == arch.seccompSyscallNumber.toLong() &&
            a1 == NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() &&
            a2 and NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER != 0L

        return isDup || isLandlockRuleset || isSeccompListener
    }

    override fun syscall4(
        nr: Long,
        a1: io.mazewall.platform.syscall.NativeArg,
        a2: io.mazewall.platform.syscall.NativeArg,
        a3: io.mazewall.platform.syscall.NativeArg,
        a4: io.mazewall.platform.syscall.NativeArg,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        syscall(
        nr,
            a1,
            a2,
            a3,
            a4,
        io.mazewall.platform.syscall.NativeArg
        .LongArg(0L),
            io.mazewall.platform.syscall.NativeArg
            .LongArg(0L),
    )

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessLive()?.let { return it }
        NativeTransfer.ioctl(request, arg)
        return SyscallInvoker.ioctlAddr(IOCTL_ADDR, fd.value, request, arg.native)
    }

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.ioctlLong(IOCTL_LONG, fd.value, request, arg)
    }

    override fun fcntl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        cmd: Int,
        arg: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessLive()?.let { return it }
        val result = SyscallInvoker.fcntl(FCNTL, fd.value, cmd, arg)
        return if (cmd == NativeConstants.F_DUPFD || cmd == NativeConstants.F_DUPFD_CLOEXEC) result.recordDescriptorAcquisition() else result
    }

    override fun poll(
        fds: ManagedSegment,
        nfds: Long,
        timeout: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.elements(
            fds,
            nfds,
            io.mazewall.ffi.Layouts.POLLFD
            .byteSize(),
                writable = true,
        )
        return SyscallInvoker.poll(POLL, fds.native, nfds, timeout)
    }
}

internal object RealNativeFileSystem : NativeFileSystem {
    private val LREMOVEXATTR: MethodHandle =
        RealNativeHelper.downcall(
            "lremovexattr",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
            Linker.Option.captureCallState("errno"),
        )

    override fun removeExtendedAttribute(
        path: ManagedSegment,
        name: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.path(path)
        NativeTransfer.path(name)
        return ErrnoSegment.withCapturedState { capturedState ->
            val result = LREMOVEXATTR.invokeExact(capturedState.segment, path.native, name.native) as Int
            RealNativeHelper.result(result.toLong(), capturedState.getErrno())
        }
    }

    private val OPEN: MethodHandle =
        RealNativeHelper.downcall(
            "open",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.firstVariadicArg(2),
            Linker.Option.captureCallState("errno"),
        )
    private val CLOSE: MethodHandle =
        RealNativeHelper.downcall(
            "close",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val READLINK: MethodHandle =
        RealNativeHelper.downcall(
            "readlink",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val MMAP: MethodHandle =
        RealNativeHelper.downcall(
            "mmap",
            FunctionDescriptor.of(
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )

    private val OPENAT: MethodHandle =
        RealNativeHelper.downcall(
            "openat",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.firstVariadicArg(3),
            Linker.Option.captureCallState("errno"),
        )

    override fun open(
        path: ManagedSegment,
        flags: io.mazewall.platform.lifecycle.OpenFlags,
        mode: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.path(path)
        return SyscallInvoker.open(OPEN, path.native, flags.value, mode).recordDescriptorAcquisition()
    }

    override fun openat(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        flags: io.mazewall.platform.lifecycle.OpenFlags,
        mode: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        dirfd.ebadfUnlessDirfd()?.let { return it }
        NativeTransfer.path(path)
        return SyscallInvoker.openat(OPENAT, dirfd.value, path.native, flags.value, mode).recordDescriptorAcquisition()
    }

    override fun openat2(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        how: ManagedSegment,
        size: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.path(path)
        NativeTransfer.bytes(how, size)
        dirfd.ebadfUnlessDirfd()?.let { return it }
        val nr = io.mazewall.platform.syscall.Arch
            .current()
            .openat2
            .toLong()
        return RealNativeEngine.syscall(
            nr,
            io.mazewall.platform.syscall.NativeArg
                .LongArg(dirfd.value.toLong()),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(path.address()),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(how.address()),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(size),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(0L),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(0L),
        )
    }

    override fun mmap(
        addr: Long,
        length: Long,
        prot: io.mazewall.platform.lifecycle.MmapProt,
        flags: io.mazewall.platform.lifecycle.MmapFlags,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        offset: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessMmapBacking()?.let { return it }
        return SyscallInvoker.mmap(MMAP, MemorySegment.ofAddress(addr), length, prot.value, flags.value, fd.value, offset)
    }

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return SyscallInvoker.close(CLOSE, fd)
    }

    override fun readlink(
        path: ManagedSegment,
        buf: ManagedSegment,
        bufsiz: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.path(path)
        NativeTransfer.bytes(buf, bufsiz, writable = true)
        return SyscallInvoker.readlink(READLINK, path.native, buf.native, bufsiz)
    }
}

internal object RealNativeNetworking : NativeNetworking {
    private val SOCKETPAIR: MethodHandle =
        RealNativeHelper.downcall(
            "socketpair",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val SOCKET: MethodHandle =
        RealNativeHelper.downcall(
            "socket",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val BIND: MethodHandle =
        RealNativeHelper.downcall(
            "bind",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val LISTEN: MethodHandle =
        RealNativeHelper.downcall(
            "listen",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val ACCEPT: MethodHandle =
        RealNativeHelper.downcall(
            "accept",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
            Linker.Option.captureCallState("errno"),
        )
    private val ACCEPT4: MethodHandle =
        RealNativeHelper.downcall(
            "accept4",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val CONNECT: MethodHandle =
        RealNativeHelper.downcall(
            "connect",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val SENDMSG: MethodHandle =
        RealNativeHelper.downcall(
            "sendmsg",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val RECVMSG: MethodHandle =
        RealNativeHelper.downcall(
            "recvmsg",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val RECV: MethodHandle =
        RealNativeHelper.downcall(
            "recv",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val GETSOCKOPT: MethodHandle =
        RealNativeHelper.downcall(
            "getsockopt",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )

    override fun socketpair(
        domain: Int,
        type: Int,
        protocol: Int,
        sv: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(sv, 2L * Int.SIZE_BYTES, writable = true)
        val result = SyscallInvoker.socketpair(SOCKETPAIR, domain, type, protocol, sv.native)
        if (result is LinuxNative.SyscallResult.Success) {
            result.descriptorReceipts = listOf(
                io.mazewall.platform.fd.NativeDescriptorReceipt
                    .acquired(sv.readInt(0)),
                io.mazewall.platform.fd.NativeDescriptorReceipt
                    .acquired(sv.readInt(Int.SIZE_BYTES.toLong())),
            )
        }
        return result
    }

    override fun accept4(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.accept4(ACCEPT4, sockfd.value, addr.native, addrlen.native, flags).recordDescriptorAcquisition()
    }

    override fun socket(
        domain: Int,
        type: Int,
        protocol: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return SyscallInvoker.socket(SOCKET, domain, type, protocol).recordDescriptorAcquisition()
    }

    override fun bind(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(addr, addrlen.toLong())
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.bind(BIND, sockfd.value, addr.native, addrlen)
    }

    override fun listen(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        backlog: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.listen(LISTEN, sockfd.value, backlog)
    }

    override fun accept(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.accept(ACCEPT, sockfd.value, addr.native, addrlen.native).recordDescriptorAcquisition()
    }

    override fun connect(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(addr, addrlen.toLong())
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.connect(CONNECT, sockfd.value, addr.native, addrlen)
    }

    override fun sendmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(msg, Layouts.MSGHDR.byteSize())
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.sendmsg(SENDMSG, sockfd.value, msg.native, flags)
    }

    override fun recvmsg(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        msg: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(msg, Layouts.MSGHDR.byteSize(), writable = true)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.recvmsg(RECVMSG, sockfd.value, msg.native, flags)
    }

    override fun recv(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        len: Long,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(buf, len, writable = true)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.recv(RECV, sockfd.value, buf.native, len, flags)
    }

    override fun getsockopt(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
        optval: ManagedSegment,
        optlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(optval, optlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.getsockopt(GETSOCKOPT, sockfd.value, level, optname, optval.native, optlen.native)
    }
}

/** Linux LP64 setrlimit for the calling process. */
private object NativeOpenFileLimit {
    private const val RLIMIT_NOFILE = 7
    private val rlimit = MemoryLayout.structLayout(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG)
    private val setrlimit =
        RealNativeHelper.downcall(
            "setrlimit",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS),
            Linker.Option.captureCallState("errno"),
        )

    fun apply(
        soft: Long,
        hard: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        Arena.ofConfined().use { arena ->
            val bounds = arena.allocate(rlimit)
            bounds.setAtIndex(ValueLayout.JAVA_LONG, 0, soft)
            bounds.setAtIndex(ValueLayout.JAVA_LONG, 1, hard)
            intCall { captured -> setrlimit.invokeExact(captured, RLIMIT_NOFILE, bounds) as Int }
        }
}

internal object RealNativeProcess : NativeProcess {
    private const val TASK_COMM_LEN = 16L

    private val PRCTL: MethodHandle =
        RealNativeHelper.downcall(
            "prctl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.firstVariadicArg(1),
            Linker.Option.captureCallState("errno"),
        )
    private val GETTID: MethodHandle =
        RealNativeHelper.downcall(
            "gettid",
            FunctionDescriptor.of(ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val PIDFD_OPEN: MethodHandle =
        RealNativeHelper.downcall(
            "pidfd_open",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val PIDFD_GETFD: MethodHandle =
        RealNativeHelper.downcall(
            "pidfd_getfd",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val ARCH_PRCTL_LONG: MethodHandle? =
        optionalDowncall(
            "arch_prctl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val ARCH_PRCTL_ADDR: MethodHandle? =
        optionalDowncall(
            "arch_prctl",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val KILL: MethodHandle =
        RealNativeHelper.downcall(
            "kill",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val GETPGID: MethodHandle =
        RealNativeHelper.downcall(
            "getpgid",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    private val GETPGRP: MethodHandle =
        RealNativeHelper.downcall(
            "getpgrp",
            FunctionDescriptor.of(ValueLayout.JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )

    override fun gettid(): io.mazewall.platform.lifecycle.Tid {
        return SyscallInvoker.gettid(GETTID)
    }

    override fun setOpenFileLimit(
        soft: Long,
        hard: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = NativeOpenFileLimit.apply(soft, hard)

    override fun prctl(command: io.mazewall.platform.syscall.PrctlCommand): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        when (command) {
            is PrctlCommand.SetSeccomp -> {
                val filter = command.filter
                if (filter is NativeArg.MemoryArg) {
                    if (command.mode == NativeConstants.SECCOMP_MODE_FILTER.toLong()) {
                        NativeTransfer.bytes(filter.value, Layouts.SOCK_FPROG.byteSize())
                    } else {
                        NativeTransfer.bytes(filter.value)
                    }
                }
            }
            is PrctlCommand.SetName -> NativeTransfer.path(command.name.value)
            is PrctlCommand.GetName -> NativeTransfer.bytes(command.buffer.value, TASK_COMM_LEN, writable = true)
            is PrctlCommand.SetMm -> {
                val arg = command.arg
                if (arg is NativeArg.MemoryArg) {
                    NativeTransfer.bytes(arg.value)
                }
            }
            is PrctlCommand.SetNoNewPrivs,
            PrctlCommand.GetNoNewPrivs,
            PrctlCommand.GetSeccomp,
            is PrctlCommand.SetPdeathsig,
            is PrctlCommand.CapAmbient,
            is PrctlCommand.SetPtracer,
            -> Unit
        }
        return SyscallInvoker.prctl(
            PRCTL,
            command.option,
            command.arg2.asLong,
            command.arg3.asLong,
            command.arg4.asLong,
            command.arg5.asLong,
        )
    }

    override fun pidfdOpen(
        pid: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return SyscallInvoker.pidfdOpen(PIDFD_OPEN, pid, flags).recordDescriptorAcquisition()
    }

    override fun pidfdGetFd(
        pidfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        targetFd: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        pidfd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.pidfdGetFd(PIDFD_GETFD, pidfd.value, targetFd, flags).recordDescriptorAcquisition()
    }

    override fun archPrctl(
        code: Int,
        addr: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val handle = ARCH_PRCTL_LONG ?: return LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
        return SyscallInvoker.archPrctlLong(handle, code, addr)
    }

    override fun archPrctl(
        code: Int,
        addr: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(addr, Long.SIZE_BYTES.toLong(), writable = true)
        val handle = ARCH_PRCTL_ADDR ?: return LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
        return SyscallInvoker.archPrctlAddr(handle, code, addr.native)
    }

    override fun kill(
        pidOrNegPgid: Int,
        signal: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { captured -> KILL.invokeExact(captured, pidOrNegPgid, signal) as Int }
    }

    override fun getpgid(pid: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { captured -> GETPGID.invokeExact(captured, pid) as Int }
    }

    override fun getpgrp(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return intCall { captured -> GETPGRP.invokeExact(captured) as Int }
    }

    /** A malformed optional libc binding is represented as the kernel's unsupported-operation result. */
    private fun optionalDowncall(
        name: String,
        descriptor: FunctionDescriptor,
        vararg options: Linker.Option,
    ): MethodHandle? =
        try {
            RealNativeHelper.downcall(name, descriptor, *options)
        } catch (_: IllegalArgumentException) {
            null
        }
}

internal object RealNativeMemory : NativeMemory {
    private val PROCESS_VM_READV: MethodHandle =
        RealNativeHelper.downcall(
            "process_vm_readv",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val PROCESS_VM_WRITEV: MethodHandle =
        RealNativeHelper.downcall(
            "process_vm_writev",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val READ: MethodHandle =
        RealNativeHelper.downcall(
            "read",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val WRITE: MethodHandle =
        RealNativeHelper.downcall(
            "write",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )

    override fun processVmReadv(
        pid: io.mazewall.platform.lifecycle.Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.elements(localIov, liovcnt, Layouts.IOVEC.byteSize())
        NativeTransfer.elements(remoteIov, riovcnt, Layouts.IOVEC.byteSize())
        return SyscallInvoker.processVmReadv(
            PROCESS_VM_READV,
            pid.value,
            localIov.native,
            liovcnt,
            remoteIov.native,
            riovcnt,
            flags,
        )
    }

    override fun processVmWritev(
        pid: io.mazewall.platform.lifecycle.Pid,
        localIov: ManagedSegment,
        liovcnt: Long,
        remoteIov: ManagedSegment,
        riovcnt: Long,
        flags: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.elements(localIov, liovcnt, Layouts.IOVEC.byteSize())
        NativeTransfer.elements(remoteIov, riovcnt, Layouts.IOVEC.byteSize())
        return SyscallInvoker.processVmWritev(
            PROCESS_VM_WRITEV,
            pid.value,
            localIov.native,
            liovcnt,
            remoteIov.native,
            riovcnt,
            flags,
        )
    }

    override fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(buf, count, writable = true)
        fd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.read(READ, fd.value, buf.native, count)
    }

    override fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(buf, count)
        fd.ebadfUnlessLive()?.let { return it }
        return SyscallInvoker.write(WRITE, fd.value, buf.native, count)
    }

    context(arena: NativeArena)
    override fun newSockFProg(filters: List<BpfInstruction>): ManagedSegment = with(arena.arena) { SockFilterSegment.packProgram(filters) }
}

internal object RealNativeHelper {
    private val linker: Linker = Linker.nativeLinker()
    private val stdlib: SymbolLookup = linker.defaultLookup()

    fun result(
        ret: Long,
        errno: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        if (ret < 0) {
            LinuxNative.SyscallResult.Error(errno, ret)
        } else {
            LinuxNative.SyscallResult.Success(ret)
        }

    fun toLong(value: Any?): Long =
        when (value) {
        null -> 0L
        is Long -> value
        is Int -> value.toLong()
        is Short -> value.toLong()
        is Byte -> value.toLong()
        is io.mazewall.platform.lifecycle.OpenFlags -> value.value.toLong()
        is io.mazewall.platform.lifecycle.MmapProt -> value.value.toLong()
        is io.mazewall.platform.lifecycle.MmapFlags -> value.value.toLong()
        is io.mazewall.platform.lifecycle.CloneFlags -> value.value
        is io.mazewall.platform.lifecycle.Pid -> value.value.toLong()
        is io.mazewall.platform.lifecycle.Tid -> value.value.toLong()
        is io.mazewall.platform.lifecycle.Uid -> value.value.toLong()
        is io.mazewall.platform.lifecycle.MemoryAddress -> value.value
        is io.mazewall.platform.fd.FileDescriptor<*, *, FdOwnership> -> value.value.toLong()
        else -> throw IllegalArgumentException("Unsupported type for conversion to Long: ${value::class.simpleName ?: value::class.java.name}")
    }

    fun downcall(
        name: String,
        fd: FunctionDescriptor,
        vararg options: Linker.Option,
    ): MethodHandle {
        val symbol = stdlib.find(name).orElse(null)
        if (symbol != null) {
            return linker.downcallHandle(symbol, fd, *options)
        }
        val expectedType = linker.downcallHandle(fd, *options).type().dropParameterTypes(0, 1)
        val ex = UnsupportedOperationException("Symbol $name not found in libc")
        val throwingHandle =
            MethodHandles.insertArguments(
                MethodHandles.throwException(expectedType.returnType(), UnsupportedOperationException::class.java),
                0,
                ex,
            )
        return MethodHandles.dropArguments(throwingHandle, 0, expectedType.parameterList())
    }
}
