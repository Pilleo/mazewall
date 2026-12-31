package dev.mazewall.platform.engine

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative.SyscallHandledState
import dev.mazewall.platform.engine.LinuxNative.SyscallResult
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.MazewallInternal

/** Cached runtime availability of optional libc `posix_spawn_file_actions_*_np` helpers. */
@MazewallInternal
public data class SpawnCapabilities(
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
@MazewallInternal
public interface NativeSubprocess {
    public fun spawnCapabilities(): SpawnCapabilities

    public fun posixSpawnAttrInit(attr: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnAttrDestroy(attr: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnAttrSetFlags(
        attr: ManagedSegment,
        flags: Short,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnAttrSetPgroup(
        attr: ManagedSegment,
        pgroup: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnAttrSetSigmask(
        attr: ManagedSegment,
        sigmask: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnAttrSetSigdefault(
        attr: ManagedSegment,
        sigdefault: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnFileActionsInit(actions: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnFileActionsDestroy(actions: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnFileActionsAddDup2(
        actions: ManagedSegment,
        fildes: Int,
        newfildes: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnFileActionsAddClose(
        actions: ManagedSegment,
        fildes: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnFileActionsAddChdirNp(
        actions: ManagedSegment,
        path: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun posixSpawnFileActionsAddCloseFromNp(
        actions: ManagedSegment,
        fromFd: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    /** Spawns a child process, writing the child PID to [pidOut] and returning 0 or a positive error code. */
    public fun posixSpawn(
        pidOut: ManagedSegment,
        executablePath: ManagedSegment,
        fileActions: ManagedSegment,
        attrp: ManagedSegment,
        argv: ManagedSegment,
        envp: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun sigEmptySet(set: ManagedSegment): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun sigAddSet(
        set: ManagedSegment,
        signum: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun pipe2(
        fdsOut: ManagedSegment,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun epollCreate1(flags: Int): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun epollCtl(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        op: Int,
        targetFd: Int,
        event: ManagedSegment,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun epollWait(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: ManagedSegment,
        maxEvents: Int,
        timeoutMillis: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun waitidPidfd(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        siginfo: ManagedSegment,
        options: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun pidfdSendSignal(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        signal: Int,
        info: ManagedSegment = ManagedSegment.NULL,
        flags: Int = 0,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun closeRange(
        first: Int,
        last: Int,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>

    public fun eventfd(
        initval: Int,
        flags: Int,
    ): SyscallResult<Long, SyscallHandledState.Unhandled>
}

@MazewallInternal
public object UnsupportedNativeSubprocess : NativeSubprocess {
    private fun unsupported(): SyscallResult<Long, SyscallHandledState.Unhandled> = SyscallResult.Error(NativeConstants.ENOSYS, -1L)

    override fun spawnCapabilities(): SpawnCapabilities = SpawnCapabilities(hasAddChdirNp = false, hasAddCloseFromNp = false)

    override fun posixSpawnAttrInit(attr: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnAttrDestroy(attr: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnAttrSetFlags(
        attr: ManagedSegment,
        flags: Short,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnAttrSetPgroup(
        attr: ManagedSegment,
        pgroup: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnAttrSetSigmask(
        attr: ManagedSegment,
        sigmask: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnAttrSetSigdefault(
        attr: ManagedSegment,
        sigdefault: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnFileActionsInit(actions: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnFileActionsDestroy(actions: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnFileActionsAddDup2(
        actions: ManagedSegment,
        fildes: Int,
        newfildes: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnFileActionsAddClose(
        actions: ManagedSegment,
        fildes: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnFileActionsAddChdirNp(
        actions: ManagedSegment,
        path: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawnFileActionsAddCloseFromNp(
        actions: ManagedSegment,
        fromFd: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun posixSpawn(
        pidOut: ManagedSegment,
        executablePath: ManagedSegment,
        fileActions: ManagedSegment,
        attrp: ManagedSegment,
        argv: ManagedSegment,
        envp: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun sigEmptySet(set: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun sigAddSet(
        set: ManagedSegment,
        signum: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun pipe2(
        fdsOut: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun epollCreate1(flags: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun epollCtl(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        op: Int,
        targetFd: Int,
        event: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun epollWait(
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: ManagedSegment,
        maxEvents: Int,
        timeoutMillis: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun waitidPidfd(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        siginfo: ManagedSegment,
        options: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun pidfdSendSignal(
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
        signal: Int,
        info: ManagedSegment,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun closeRange(
        first: Int,
        last: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()

    override fun eventfd(
        initval: Int,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = unsupported()
}
