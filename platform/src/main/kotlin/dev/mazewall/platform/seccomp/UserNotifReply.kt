package dev.mazewall.platform.seccomp

import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.IoctlPayload
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.fill
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.typed
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.MazewallInternal

/** The terminal outcome of a USER_NOTIF reply. */
@MazewallInternal
public sealed interface UserNotifReplyResult {
    public data object Sent : UserNotifReplyResult

    public sealed interface NotSent : UserNotifReplyResult

    public data object NotificationGone : NotSent

    public data class Failed(
        public val errno: Int,
        public val operation: Operation,
    ) : NotSent

    public enum class Operation {
        SEND,
        ADDFD,
        SUPERVISOR,
    }

    public companion object {
        public fun fromErrno(
            errno: Int,
            operation: Operation,
        ): NotSent = if (errno == NativeConstants.ENOENT) NotificationGone else Failed(errno, operation)
    }
}

/** Shared USER_NOTIF reply layout used by supervisor, profiler, and the daemon reactor. */
@MazewallInternal
public object UserNotifReply {
    public fun encodeContinue(
        resp: ManagedSegment,
        id: Long,
    ) {
        require(resp.byteSize() >= Layouts.SECCOMP_NOTIF_RESP_SIZE) {
            "resp segment too small: ${resp.byteSize()} < ${Layouts.SECCOMP_NOTIF_RESP_SIZE}"
        }
        resp.fill(0)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET, id)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET, 0L)
        resp.writeInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET, 0)
        resp.writeInt(
            Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET,
            NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(),
        )
    }

    public fun encodeError(
        resp: ManagedSegment,
        id: Long,
        errorNr: Int,
    ) {
        require(resp.byteSize() >= Layouts.SECCOMP_NOTIF_RESP_SIZE) {
            "resp segment too small: ${resp.byteSize()} < ${Layouts.SECCOMP_NOTIF_RESP_SIZE}"
        }
        require(errorNr > 0) { "errorNr must be positive, got $errorNr" }
        resp.fill(0)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET, id)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET, -1L)
        resp.writeInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET, -errorNr)
        resp.writeInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET, 0)
    }

    public fun encodeSuccess(
        resp: ManagedSegment,
        id: Long,
        `val`: Long,
    ) {
        require(resp.byteSize() >= Layouts.SECCOMP_NOTIF_RESP_SIZE) {
            "resp segment too small: ${resp.byteSize()} < ${Layouts.SECCOMP_NOTIF_RESP_SIZE}"
        }
        resp.fill(0)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET, id)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET, `val`)
        resp.writeInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET, 0)
        resp.writeInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET, 0)
    }

    public fun send(
        raw: RawSyscallOperations,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
        resp: ManagedSegment,
        maxAttempts: Int = 8,
    ): UserNotifReplyResult {
        require(maxAttempts > 0)
        repeat(maxAttempts) {
            val res = raw.ioctl(
                listenerFd,
                IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND,
                resp.typed<IoctlPayload.SeccompNotifResp>(),
            )
            if (res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EINTR) {
                return@repeat
            }
            return when (res) {
                is LinuxNative.SyscallResult.Success -> UserNotifReplyResult.Sent
                is LinuxNative.SyscallResult.Error -> UserNotifReplyResult.fromErrno(res.errno, UserNotifReplyResult.Operation.SEND)
            }
        }
        return UserNotifReplyResult.Failed(NativeConstants.EINTR, UserNotifReplyResult.Operation.SEND)
    }
}
