package dev.mazewall.ffi.internal

import dev.mazewall.ffi.FcntlCommand
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ebadfUnlessDirfd
import dev.mazewall.platform.fd.ebadfUnlessLive
import dev.mazewall.platform.fd.ebadfUnlessMmapBacking
import dev.mazewall.platform.fd.recordDescriptorAcquisition
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle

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
    private val FSTATVFS: MethodHandle =
        RealNativeHelper.downcall(
            "fstatvfs",
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS),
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

    override fun open(
        path: ManagedSegment,
        flags: OpenFlags,
        mode: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.path(path)
        return SyscallInvoker.open(OPEN, path.native, flags.value, mode).recordDescriptorAcquisition()
    }

    override fun openat(
        dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        path: ManagedSegment,
        flags: OpenFlags,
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
        val nr = Arch.current()[Syscall.OPENAT2].toLong()
        return RealNativeEngine.syscall(
            nr,
            NativeArg.LongArg(dirfd.value.toLong()),
            NativeArg.LongArg(path.address()),
            NativeArg.LongArg(how.address()),
            NativeArg.LongArg(size),
            NativeArg.LongArg(0L),
            NativeArg.LongArg(0L),
        )
    }

    override fun mmap(
        addr: Long,
        length: Long,
        prot: MmapProt,
        flags: MmapFlags,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        offset: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        fd.ebadfUnlessMmapBacking()?.let { return it }
        return SyscallInvoker.mmap(MMAP, MemorySegment.ofAddress(addr), length, prot.value, flags.value, fd.value, offset)
    }

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = SyscallInvoker.close(CLOSE, fd)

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
        val nr = Arch.current()[Syscall.FSTAT].toLong()
        return RealNativeEngine.invokeValidatedSyscall2(nr, fd.value.toLong(), statBuf.address())
    }

    override fun fstatvfs(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        statvfsBuf: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(statvfsBuf, Layouts.STATVFS_SIZE, writable = true)
        fd.ebadfUnlessLive()?.let { return it }
        return ExtendedAttributeSyscallInvoker.fstatvfs(FSTATVFS, fd.value, statvfsBuf.native)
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
