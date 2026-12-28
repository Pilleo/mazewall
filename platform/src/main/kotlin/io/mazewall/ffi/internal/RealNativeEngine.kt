package io.mazewall.ffi.internal

import io.mazewall.ffi.FcntlCommand
import io.mazewall.ffi.LayoutValidator
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ErrnoSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.native
import io.mazewall.ffi.memory.nativeScope
import io.mazewall.ffi.memory.readInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.NativeMemory
import io.mazewall.platform.engine.NativeNetworking
import io.mazewall.platform.engine.NativeProcess
import io.mazewall.platform.engine.NativeStackContextProvider
import io.mazewall.platform.engine.NativeStackContexts
import io.mazewall.platform.engine.NativeSubprocess
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.UnsupportedNativeStackContexts
import io.mazewall.platform.engine.isBpfFdReturningCommand
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeDescriptorReceipt
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.fd.ebadfUnlessDirfd
import io.mazewall.platform.fd.ebadfUnlessLive
import io.mazewall.platform.fd.ebadfUnlessMmapBacking
import io.mazewall.platform.fd.recordDescriptorAcquisition
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.ebadfUnlessLive
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle

/**
 * Real implementation of NativeEngine using FFM to call Linux system calls.
 *
 * DESIGN INVARIANT: This implementation is completely pure and allocation-free on the per-syscall
 * hot paths. It does not utilize [nativeScope] or create internal [java.lang.foreign.Arena] instances.
 * Captured error states are optimized using thread-local segments via [ErrnoSegment].
 */

@MazewallInternal
public object RealNativeEngine : NativeEngine, RawSyscallOperations, NativeStackContextProvider {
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

    /** Zero-allocation fast path for internal wrappers that already validated bounds and FD liveness. */
    public fun invokeValidatedSyscall2(
        nr: Long,
        a1: Long,
        a2: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = SyscallInvoker.syscall(SYSCALL, nr, a1, a2, 0L, 0L, 0L, 0L)

    private fun isDescriptorCreatingSyscall(
        arch: io.mazewall.platform.syscall.Arch,
        nr: Long,
        a1: Long,
        a2: Long,
        a3: Long,
    ): Boolean {
        if (arch.isSimpleDescriptorCreatingSyscall(nr)) return true
        if (nr == arch[Syscall.BPF].toLong()) return isBpfFdReturningCommand(a1)

        val isDup = nr == arch[Syscall.FCNTL].toLong() && (a2 == NativeConstants.F_DUPFD.toLong() || a2 == NativeConstants.F_DUPFD_CLOEXEC.toLong())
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

@MazewallInternal
public object RealNativeFileSystem : NativeFileSystem {
    private val LREMOVEXATTR: MethodHandle =
        RealNativeHelper.downcall(
            "lremovexattr",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
            Linker.Option.captureCallState("errno"),
        )
    private val LGETXATTR: MethodHandle =
        RealNativeHelper.downcall(
            "lgetxattr",
            FunctionDescriptor.of(
                ValueLayout.JAVA_LONG,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG,
            ),
            Linker.Option.captureCallState("errno"),
        )

    override fun removeExtendedAttribute(
        path: ManagedSegment,
        name: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.path(path)
        NativeTransfer.path(name)
        return SyscallInvoker.lremovexattr(LREMOVEXATTR, path.native, name.native)
    }

    override fun getExtendedAttributeSize(
        path: ManagedSegment,
        name: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.path(path)
        NativeTransfer.path(name)
        return ExtendedAttributeSyscallInvoker.lgetxattrSize(LGETXATTR, path.native, name.native)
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
            .current()[io.mazewall.platform.syscall.Syscall.OPENAT2]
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

    override fun fstat(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        statBuf: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(statBuf, Layouts.STAT_SIZE, writable = true)
        fd.ebadfUnlessLive()?.let { return it }
        val nr = io.mazewall.platform.syscall.Arch
            .current()[io.mazewall.platform.syscall.Syscall.FSTAT]
            .toLong()
        return RealNativeEngine.invokeValidatedSyscall2(nr, fd.value.toLong(), statBuf.address())
    }

    override fun memfdCreate(
        name: String,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val nr = Arch.current()[Syscall.MEMFD_CREATE].toLong()
        return memfdCreate(name, flags) { syscallName, syscallFlags ->
            invokeMemfdCreate(nr, syscallName, syscallFlags)
        }
    }

    internal fun memfdCreate(
        name: String,
        flags: Int,
        invoke: (name: String, flags: Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        require(name.indexOf('\u0000') < 0) { "memfd name must not contain NUL" }
        val initial = invoke(name, flags)
        if (
            initial is LinuxNative.SyscallResult.Error &&
            initial.errno == NativeConstants.EINVAL &&
            (flags and NativeConstants.MFD_NOEXEC_SEAL) != 0
        ) {
            // Do not apply F_SEAL_EXEC here: on Linux 6.3+ it freezes exec bits and implies write seals before writes.
            val fallbackFlags =
                (flags and NativeConstants.MFD_NOEXEC_SEAL.inv()) or
                    NativeConstants.MFD_CLOEXEC or
                    NativeConstants.MFD_ALLOW_SEALING
            return invoke(name, fallbackFlags)
        }
        return initial
    }

    private fun invokeMemfdCreate(
        nr: Long,
        name: String,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        NativeArena.ofConfined().use { arena ->
            val cName = arena.allocateFrom(name)
            RealNativeEngine.syscall(
                nr,
                NativeArg.MemoryArg(cName),
                NativeArg.LongArg(flags.toUInt().toLong()),
            )
        }

    override fun fcntlAddSeals(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        seals: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = RealNativeEngine.fcntl(fd, FcntlCommand.ADD_SEALS.cmd, seals.toUInt().toLong())

    override fun fcntlGetSeals(fd: FileDescriptor<*, FdState.Open, FdOwnership>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        RealNativeEngine.fcntl(fd, FcntlCommand.GET_SEALS.cmd, 0L)
}

@MazewallInternal
public object RealNativeNetworking : NativeNetworking {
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
    private val GETPEERNAME: MethodHandle =
        RealNativeHelper.downcall(
            "getpeername",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val GETSOCKNAME: MethodHandle =
        RealNativeHelper.downcall(
            "getsockname",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS,
                ValueLayout.ADDRESS,
            ),
            Linker.Option.captureCallState("errno"),
        )
    private val SHUTDOWN: MethodHandle =
        RealNativeHelper.downcall(
            "shutdown",
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
                ValueLayout.JAVA_INT,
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
            val fd0 =
                io.mazewall.platform.fd.NativeDescriptorReceipt
                    .acquired(sv.readInt(0))
            val fd1 =
                io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                    action = {
                        io.mazewall.platform.fd.NativeDescriptorReceipt
                            .acquired(sv.readInt(Int.SIZE_BYTES.toLong()))
                    },
                    rollback = {
                        fd0
                            .consume(io.mazewall.platform.fd.FileDescriptorRole.Generic)
                            .close(RealNativeFileSystem)
                    },
                )
            result.descriptorReceipts = listOf(fd0, fd1)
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

    override fun getpeername(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.getpeername(GETPEERNAME, sockfd.value, addr.native, addrlen.native)
    }

    override fun getsockname(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        addr: ManagedSegment,
        addrlen: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.socketAddress(addr, addrlen)
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.getsockname(GETSOCKNAME, sockfd.value, addr.native, addrlen.native)
    }

    override fun shutdown(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        how: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        sockfd.ebadfUnlessLive()?.let { return it }
        return SubprocessSyscallInvoker.shutdown(SHUTDOWN, sockfd.value, how)
    }
}
