package dev.mazewall.ffi.internal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.native
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeSubprocess
import dev.mazewall.platform.engine.SpawnCapabilities
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.ebadfUnlessLive
import dev.mazewall.platform.fd.recordDescriptorAcquisition
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.lang.foreign.Linker
import java.lang.invoke.MethodHandle

@MazewallInternal
public object RealNativeSubprocess : NativeSubprocess {
    private val POSIX_SPAWNATTR_INIT: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWNATTR_INIT)
    private val POSIX_SPAWNATTR_DESTROY: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWNATTR_DESTROY)
    private val POSIX_SPAWNATTR_SETFLAGS: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWNATTR_SETFLAGS)
    private val POSIX_SPAWNATTR_SETPGROUP: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWNATTR_SETPGROUP)
    private val POSIX_SPAWNATTR_SETSIGMASK: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWNATTR_SETSIGMASK)
    private val POSIX_SPAWNATTR_SETSIGDEFAULT: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWNATTR_SETSIGDEFAULT)
    private val POSIX_SPAWN_FILE_ACTIONS_INIT: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWN_FILE_ACTIONS_INIT)
    private val POSIX_SPAWN_FILE_ACTIONS_DESTROY: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWN_FILE_ACTIONS_DESTROY)
    private val POSIX_SPAWN_FILE_ACTIONS_ADDDUP2: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWN_FILE_ACTIONS_ADDDUP2)
    private val POSIX_SPAWN_FILE_ACTIONS_ADDCLOSE: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWN_FILE_ACTIONS_ADDCLOSE)
    private val POSIX_SPAWN_FILE_ACTIONS_ADDCHDIR_NP: MethodHandle? =
        optionalDowncall(PlatformDowncallCatalog.POSIX_SPAWN_FILE_ACTIONS_ADDCHDIR_NP)
    private val POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP: MethodHandle? =
        optionalDowncall(PlatformDowncallCatalog.POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP)
    private val POSIX_SPAWN: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.POSIX_SPAWN)
    private val SIGEMPTYSET: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.SIGEMPTYSET)
    private val SIGADDSET: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.SIGADDSET)
    private val PIPE2: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.PIPE2)
    private val EPOLL_CREATE1: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.EPOLL_CREATE1)
    private val EPOLL_CTL: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.EPOLL_CTL)
    private val EPOLL_WAIT: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.EPOLL_WAIT)
    private val WAITID: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.WAITID)
    private val PIDFD_SEND_SIGNAL: MethodHandle? = optionalDowncall(PlatformDowncallCatalog.PIDFD_SEND_SIGNAL)
    private val CLOSE_RANGE: MethodHandle? = optionalDowncall(PlatformDowncallCatalog.CLOSE_RANGE)
    private val EVENTFD: MethodHandle = RealNativeHelper.downcall(PlatformDowncallCatalog.EVENTFD)

    private val CACHED_CAPABILITIES =
        SpawnCapabilities(
            hasAddChdirNp = POSIX_SPAWN_FILE_ACTIONS_ADDCHDIR_NP != null,
            hasAddCloseFromNp = POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP != null,
        )

    override fun spawnCapabilities(): SpawnCapabilities = CACHED_CAPABILITIES

    override fun posixSpawnAttrInit(attr: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(attr, Layouts.POSIX_SPAWNATTR_SIZE, writable = true)
        return SubprocessSyscallInvoker.initOrDestroyAttrOrActions(POSIX_SPAWNATTR_INIT, attr.native)
    }

    override fun posixSpawnAttrDestroy(attr: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(attr, Layouts.POSIX_SPAWNATTR_SIZE, writable = true)
        return SubprocessSyscallInvoker.initOrDestroyAttrOrActions(POSIX_SPAWNATTR_DESTROY, attr.native)
    }

    override fun posixSpawnAttrSetFlags(
        attr: ManagedSegment,
        flags: Short,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(attr, Layouts.POSIX_SPAWNATTR_SIZE, writable = true)
        return SubprocessSyscallInvoker.spawnAttrSetFlags(POSIX_SPAWNATTR_SETFLAGS, attr.native, flags)
    }

    override fun posixSpawnAttrSetPgroup(
        attr: ManagedSegment,
        pgroup: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(attr, Layouts.POSIX_SPAWNATTR_SIZE, writable = true)
        return SubprocessSyscallInvoker.spawnAttrSetPgroup(POSIX_SPAWNATTR_SETPGROUP, attr.native, pgroup)
    }

    override fun posixSpawnAttrSetSigmask(
        attr: ManagedSegment,
        sigmask: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(attr, Layouts.POSIX_SPAWNATTR_SIZE, writable = true)
        NativeTransfer.bytes(sigmask, Layouts.SIGSET_SIZE)
        return SubprocessSyscallInvoker.spawnAttrSetSigset(POSIX_SPAWNATTR_SETSIGMASK, attr.native, sigmask.native)
    }

    override fun posixSpawnAttrSetSigdefault(
        attr: ManagedSegment,
        sigdefault: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(attr, Layouts.POSIX_SPAWNATTR_SIZE, writable = true)
        NativeTransfer.bytes(sigdefault, Layouts.SIGSET_SIZE)
        return SubprocessSyscallInvoker.spawnAttrSetSigset(POSIX_SPAWNATTR_SETSIGDEFAULT, attr.native, sigdefault.native)
    }

    override fun posixSpawnFileActionsInit(actions: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(actions, Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, writable = true)
        return SubprocessSyscallInvoker.initOrDestroyAttrOrActions(POSIX_SPAWN_FILE_ACTIONS_INIT, actions.native)
    }

    override fun posixSpawnFileActionsDestroy(actions: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(actions, Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, writable = true)
        return SubprocessSyscallInvoker.initOrDestroyAttrOrActions(POSIX_SPAWN_FILE_ACTIONS_DESTROY, actions.native)
    }

    override fun posixSpawnFileActionsAddDup2(
        actions: ManagedSegment,
        fildes: Int,
        newfildes: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(actions, Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, writable = true)
        return SubprocessSyscallInvoker.spawnFileActionsAddDup2(POSIX_SPAWN_FILE_ACTIONS_ADDDUP2, actions.native, fildes, newfildes)
    }

    override fun posixSpawnFileActionsAddClose(
        actions: ManagedSegment,
        fildes: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(actions, Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, writable = true)
        return SubprocessSyscallInvoker.spawnFileActionsAddInt(POSIX_SPAWN_FILE_ACTIONS_ADDCLOSE, actions.native, fildes)
    }

    override fun posixSpawnFileActionsAddChdirNp(
        actions: ManagedSegment,
        path: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(actions, Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, writable = true)
        NativeTransfer.path(path)
        val handle = POSIX_SPAWN_FILE_ACTIONS_ADDCHDIR_NP
            ?: return LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
        return SubprocessSyscallInvoker.spawnFileActionsAddPath(handle, actions.native, path.native)
    }

    override fun posixSpawnFileActionsAddCloseFromNp(
        actions: ManagedSegment,
        fromFd: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(actions, Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, writable = true)
        val handle = POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP
            ?: return LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
        return SubprocessSyscallInvoker.spawnFileActionsAddInt(handle, actions.native, fromFd)
    }

    override fun posixSpawn(
        pidOut: ManagedSegment,
        executablePath: ManagedSegment,
        fileActions: ManagedSegment,
        attrp: ManagedSegment,
        argv: ManagedSegment,
        envp: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(pidOut, Int.SIZE_BYTES.toLong(), writable = true)
        NativeTransfer.path(executablePath)
        if (fileActions.address() != 0L) {
            NativeTransfer.bytes(fileActions, Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE)
        }
        if (attrp.address() != 0L) {
            NativeTransfer.bytes(attrp, Layouts.POSIX_SPAWNATTR_SIZE)
        }
        NativeTransfer.bytes(argv)
        NativeTransfer.bytes(envp)
        return SubprocessSyscallInvoker.posixSpawn(
            POSIX_SPAWN,
            pidOut.native,
            executablePath.native,
            fileActions.native,
            attrp.native,
            argv.native,
            envp.native,
        )
    }

    override fun sigEmptySet(set: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(set, Layouts.SIGSET_SIZE, writable = true)
        return SubprocessSyscallInvoker.sigEmptySet(SIGEMPTYSET, set.native)
    }

    override fun sigAddSet(
        set: ManagedSegment,
        signum: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(set, Layouts.SIGSET_SIZE, writable = true)
        return SubprocessSyscallInvoker.sigAddSet(SIGADDSET, set.native, signum)
    }

    override fun pipe2(
        fdsOut: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        NativeTransfer.bytes(fdsOut, 2L * Int.SIZE_BYTES, writable = true)
        val result = SubprocessSyscallInvoker.pipe2(PIPE2, fdsOut.native, flags)
        if (result is LinuxNative.SyscallResult.Success) {
            val fd0 = NativeDescriptorReceipt.acquired(fdsOut.readInt(0L))
            val fd1 =
                dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                    action = { NativeDescriptorReceipt.acquired(fdsOut.readInt(Int.SIZE_BYTES.toLong())) },
                    rollback = {
                        fd0
                            .consume(dev.mazewall.platform.fd.FileDescriptorRole.Generic)
                            .close(RealNativeFileSystem)
                    },
                )
            result.descriptorReceipts = listOf(fd0, fd1)
        }
        return result
    }

    override fun epollCreate1(flags: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        SubprocessSyscallInvoker.epollCreate1(EPOLL_CREATE1, flags).recordDescriptorAcquisition()

    override fun epollCtl(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        op: Int,
        targetFd: Int,
        event: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        epfd.ebadfUnlessLive()?.let { return it }
        if (event.address() != 0L) {
            NativeTransfer.bytes(event, Layouts.EPOLL_EVENT_SIZE)
        }
        return SubprocessSyscallInvoker.epollCtl(EPOLL_CTL, epfd.value, op, targetFd, event.native)
    }

    override fun epollWait(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: ManagedSegment,
        maxEvents: Int,
        timeoutMillis: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        epfd.ebadfUnlessLive()?.let { return it }
        NativeTransfer.elements(events, maxEvents.toLong(), Layouts.EPOLL_EVENT_SIZE, writable = true)
        return SubprocessSyscallInvoker.epollWait(EPOLL_WAIT, epfd.value, events.native, maxEvents, timeoutMillis)
    }

    override fun waitidPidfd(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        siginfo: ManagedSegment,
        options: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        pidfd.ebadfUnlessLive()?.let { return it }
        NativeTransfer.bytes(siginfo, Layouts.SIGINFO_T_SIZE, writable = true)
        return SubprocessSyscallInvoker.waitid(WAITID, NativeConstants.P_PIDFD, pidfd.value, siginfo.native, options)
    }

    override fun pidfdSendSignal(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        signal: Int,
        info: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        pidfd.ebadfUnlessLive()?.let { return it }
        if (info.address() != 0L) {
            NativeTransfer.bytes(info, Layouts.SIGINFO_T_SIZE)
        }
        val handle = PIDFD_SEND_SIGNAL
        return if (handle != null) {
            SubprocessSyscallInvoker.pidfdSendSignal(handle, pidfd.value, signal, info.native, flags)
        } else {
            val infoArg = if (info.address() == 0L) NativeArg.NullArg else NativeArg.MemoryArg(info)
            RealNativeEngine.syscall(
                Arch.current()[Syscall.PIDFD_SEND_SIGNAL].toLong(),
                NativeArg.FdArg(pidfd),
                NativeArg.LongArg(signal.toLong()),
                infoArg,
                NativeArg.LongArg(flags.toLong()),
            )
        }
    }

    override fun closeRange(
        first: Int,
        last: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val handle = CLOSE_RANGE
        return if (handle != null) {
            SubprocessSyscallInvoker.closeRange(handle, first, last, flags)
        } else {
            RealNativeEngine.syscall(
                NativeConstants.SYS_CLOSE_RANGE,
                NativeArg.LongArg(Integer.toUnsignedLong(first)),
                NativeArg.LongArg(Integer.toUnsignedLong(last)),
                NativeArg.LongArg(flags.toLong()),
            )
        }
    }

    override fun eventfd(
        initval: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = SubprocessSyscallInvoker.eventfd(EVENTFD, initval, flags).recordDescriptorAcquisition()

    /** Probes libc's default lookup genuinely so absent `_np` or kernel wrappers return `null`. */
    private fun optionalDowncall(spec: PlatformDowncallSpec): MethodHandle? =
        try {
            val linker = Linker.nativeLinker()
            linker.defaultLookup().find(spec.symbolName).orElse(null)?.let { symbol ->
                spec.bind(linker, symbol)
            }
        } catch (_: IllegalArgumentException) {
            null
        }
}
