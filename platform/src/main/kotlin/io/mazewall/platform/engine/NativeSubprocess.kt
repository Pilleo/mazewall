package io.mazewall.platform.engine

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.LinuxNative.SyscallHandledState
import io.mazewall.platform.engine.LinuxNative.SyscallResult
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole

/** Cached runtime availability of optional libc `posix_spawn_file_actions_*_np` helpers. */
internal data class SpawnCapabilities(
    public val hasAddChdirNp: Boolean,
    public val hasAddCloseFromNp: Boolean,
)

/**
 * Libc `posix_spawn`, `sigset_t`, `pipe2`, `epoll`, `waitid(P_PIDFD)`, `pidfd_send_signal`,
 * `close_range`, and `eventfd` native boundary for sandboxed subprocess launching.
 *
 * Notice `posix_spawn*` functions return positive errno codes directly (never `-1` + `errno`);
 * implementations map non-zero returns directly to [SyscallResult.Error].
 */
internal interface NativeSubprocess {
    fun spawnCapabilities(): SpawnCapabilities

    fun posixSpawnAttrInit(attr: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnAttrDestroy(attr: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnAttrSetFlags(
        attr: ManagedSegment,
        flags: Short,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnAttrSetPgroup(
        attr: ManagedSegment,
        pgroup: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnAttrSetSigmask(
        attr: ManagedSegment,
        sigmask: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnAttrSetSigdefault(
        attr: ManagedSegment,
        sigdefault: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnFileActionsInit(actions: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnFileActionsDestroy(actions: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnFileActionsAddDup2(
        actions: ManagedSegment,
        fildes: Int,
        newfildes: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnFileActionsAddClose(
        actions: ManagedSegment,
        fildes: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnFileActionsAddChdirNp(
        actions: ManagedSegment,
        path: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun posixSpawnFileActionsAddCloseFromNp(
        actions: ManagedSegment,
        fromFd: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    /** Spawns a child process, writing the child PID to [pidOut] and returning 0 or a positive error code. */
    fun posixSpawn(
        pidOut: ManagedSegment,
        executablePath: ManagedSegment,
        fileActions: ManagedSegment,
        attrp: ManagedSegment,
        argv: ManagedSegment,
        envp: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun sigEmptySet(set: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun sigAddSet(
        set: ManagedSegment,
        signum: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun pipe2(
        fdsOut: ManagedSegment,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun epollCreate1(flags: Int): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun epollCtl(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        op: Int,
        targetFd: Int,
        event: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun epollWait(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: ManagedSegment,
        maxEvents: Int,
        timeoutMillis: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun waitidPidfd(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        siginfo: ManagedSegment,
        options: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun pidfdSendSignal(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        signal: Int,
        info: ManagedSegment = ManagedSegment.NULL,
        flags: Int = 0,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun closeRange(
        first: Int,
        last: Int,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    fun eventfd(
        initval: Int,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>
}

internal object UnsupportedNativeSubprocess : NativeSubprocess {
    private fun unsupported(): SyscallResult<Long, SyscallHandledState.Unhandled> = SyscallResult.Error(NativeConstants.ENOSYS, -1L)

    override fun spawnCapabilities(): SpawnCapabilities = SpawnCapabilities(hasAddChdirNp = false, hasAddCloseFromNp = false)

    override fun posixSpawnAttrInit(attr: ManagedSegment) = unsupported()

    override fun posixSpawnAttrDestroy(attr: ManagedSegment) = unsupported()

    override fun posixSpawnAttrSetFlags(
        attr: ManagedSegment,
        flags: Short,
    ) = unsupported()

    override fun posixSpawnAttrSetPgroup(
        attr: ManagedSegment,
        pgroup: Int,
    ) = unsupported()

    override fun posixSpawnAttrSetSigmask(
        attr: ManagedSegment,
        sigmask: ManagedSegment,
    ) = unsupported()

    override fun posixSpawnAttrSetSigdefault(
        attr: ManagedSegment,
        sigdefault: ManagedSegment,
    ) = unsupported()

    override fun posixSpawnFileActionsInit(actions: ManagedSegment) = unsupported()

    override fun posixSpawnFileActionsDestroy(actions: ManagedSegment) = unsupported()

    override fun posixSpawnFileActionsAddDup2(
        actions: ManagedSegment,
        fildes: Int,
        newfildes: Int,
    ) = unsupported()

    override fun posixSpawnFileActionsAddClose(
        actions: ManagedSegment,
        fildes: Int,
    ) = unsupported()

    override fun posixSpawnFileActionsAddChdirNp(
        actions: ManagedSegment,
        path: ManagedSegment,
    ) = unsupported()

    override fun posixSpawnFileActionsAddCloseFromNp(
        actions: ManagedSegment,
        fromFd: Int,
    ) = unsupported()

    override fun posixSpawn(
        pidOut: ManagedSegment,
        executablePath: ManagedSegment,
        fileActions: ManagedSegment,
        attrp: ManagedSegment,
        argv: ManagedSegment,
        envp: ManagedSegment,
    ) = unsupported()

    override fun sigEmptySet(set: ManagedSegment) = unsupported()

    override fun sigAddSet(
        set: ManagedSegment,
        signum: Int,
    ) = unsupported()

    override fun pipe2(
        fdsOut: ManagedSegment,
        flags: Int,
    ) = unsupported()

    override fun epollCreate1(flags: Int) = unsupported()

    override fun epollCtl(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        op: Int,
        targetFd: Int,
        event: ManagedSegment,
    ) = unsupported()

    override fun epollWait(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: ManagedSegment,
        maxEvents: Int,
        timeoutMillis: Int,
    ) = unsupported()

    override fun waitidPidfd(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        siginfo: ManagedSegment,
        options: Int,
    ) = unsupported()

    override fun pidfdSendSignal(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        signal: Int,
        info: ManagedSegment,
        flags: Int,
    ) = unsupported()

    override fun closeRange(
        first: Int,
        last: Int,
        flags: Int,
    ) = unsupported()

    override fun eventfd(
        initval: Int,
        flags: Int,
    ) = unsupported()
}
