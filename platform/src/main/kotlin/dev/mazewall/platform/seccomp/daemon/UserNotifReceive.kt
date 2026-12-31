package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.IoctlPayload
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.typed
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.MazewallInternal

/** Result of one nonblocking notification receive attempt after listener readiness. */
@MazewallInternal
public sealed interface ReceiveOutcome {
    public data object Received : ReceiveOutcome

    /** A signal interrupted the receive or canceled its notification. Poll before another ioctl. */
    public data object RetryAfterPoll : ReceiveOutcome

    /** The nonblocking listener no longer had a notification available. */
    public data object NotReady : ReceiveOutcome

    public data object Closed : ReceiveOutcome

    public data class Failed(
        public val errno: Int,
    ) : ReceiveOutcome
}

/** Shared one-attempt receive classification; it never performs an immediate retry. */
@MazewallInternal
public object UserNotifReceive {
    public fun receiveOne(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notification: ManagedSegment,
    ): ReceiveOutcome =
        when (
            val result = raw.ioctl(
                listenerFd,
                IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV,
                notification.typed<IoctlPayload.SeccompNotif>(),
            )
        ) {
            is LinuxNative.SyscallResult.Success -> ReceiveOutcome.Received
            is LinuxNative.SyscallResult.Error ->
                when (result.errno) {
                    NativeConstants.EINTR, NativeConstants.ENOENT -> ReceiveOutcome.RetryAfterPoll
                    NativeConstants.EAGAIN -> ReceiveOutcome.NotReady
                    NativeConstants.EBADF -> ReceiveOutcome.Closed
                    else -> ReceiveOutcome.Failed(result.errno)
                }
        }
}
