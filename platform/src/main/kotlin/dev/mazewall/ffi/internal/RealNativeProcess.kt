package dev.mazewall.ffi.internal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ebadfUnlessLive
import dev.mazewall.platform.fd.recordDescriptorAcquisition
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle

/** Linux LP64 rlimit helpers for the calling process. */
private object NativeOpenFileLimit {
    private val rlimit = MemoryLayout.structLayout(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG)
    private val setrlimit = RealNativeHelper.downcall(PlatformDowncallCatalog.SETRLIMIT)
    private val getrlimit = RealNativeHelper.downcall(PlatformDowncallCatalog.GETRLIMIT)

    fun apply(
        resource: Int,
        soft: Long,
        hard: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        Arena.ofConfined().use { arena ->
            val bounds = arena.allocate(rlimit)
            bounds.setAtIndex(ValueLayout.JAVA_LONG, 0, soft)
            bounds.setAtIndex(ValueLayout.JAVA_LONG, 1, hard)
            ProcessSyscallInvoker.setrlimit(setrlimit, resource, bounds)
        }

    fun read(softAndHardOut: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(softAndHardOut, rlimit.byteSize(), writable = true)
        return ProcessSyscallInvoker.getrlimit(getrlimit, NativeConstants.RLIMIT_NOFILE, softAndHardOut.native)
    }
}

@MazewallInternal
public object RealNativeProcess : NativeProcess {
    private const val TASK_COMM_LEN = 16L

    private val PRCTL: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.PRCTL)
    private val GETTID: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.GETTID)
    private val PIDFD_OPEN: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.PIDFD_OPEN)
    private val PIDFD_GETFD: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.PIDFD_GETFD)
    private val ARCH_PRCTL_LONG: MethodHandle? = optionalDowncall(PlatformDowncallCatalog.ARCH_PRCTL_LONG)
    private val ARCH_PRCTL_ADDR: MethodHandle? = optionalDowncall(PlatformDowncallCatalog.ARCH_PRCTL_ADDR)
    private val KILL: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.KILL)
    private val GETPGID: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.GETPGID)
    private val GETPGRP: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.GETPGRP)
    private val GETPPID: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.GETPPID)

    override fun gettid(): Tid = SyscallInvoker.gettid(GETTID)

    override fun setOpenFileLimit(
        soft: Long,
        hard: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = NativeOpenFileLimit.apply(NativeConstants.RLIMIT_NOFILE, soft, hard)

    override fun disableCoreDumps(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = NativeOpenFileLimit.apply(NativeConstants.RLIMIT_CORE, 0L, 0L)

    override fun getOpenFileLimit(softAndHardOut: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = NativeOpenFileLimit.read(softAndHardOut)

    override fun prctl(command: PrctlCommand): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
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
            PrctlCommand.GetDumpable,
            is PrctlCommand.SetDumpable,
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
        pid: dev.mazewall.platform.lifecycle.Pid,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = SyscallInvoker.pidfdOpen(PIDFD_OPEN, pid.value, flags).recordDescriptorAcquisition()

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
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = ProcessSyscallInvoker.kill(KILL, pidOrNegPgid, signal)

    override fun getpgid(pid: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = ProcessSyscallInvoker.getpgid(GETPGID, pid)

    override fun getpgrp(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = ProcessSyscallInvoker.getpgrp(GETPGRP)

    override fun getppid(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = ProcessSyscallInvoker.getppid(GETPPID)

    /** A malformed optional libc binding is represented as the kernel's unsupported-operation result. */
    private fun optionalDowncall(spec: PlatformDowncallSpec): MethodHandle? =
        try {
            RealNativeHelper.downcall(spec)
        } catch (_: IllegalArgumentException) {
            null
        }
}
