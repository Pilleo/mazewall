package dev.mazewall.ffi

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.lifecycle.MazewallInternal

@MazewallInternal
public sealed interface IoctlPayload {
    public interface SeccompNotif : IoctlPayload

    public interface SeccompNotifResp : IoctlPayload

    public interface SeccompNotifId : IoctlPayload

    public interface SeccompNotifAddFd : IoctlPayload
}

@JvmInline
@MazewallInternal
public value class TypedSegment<out P : IoctlPayload>(
    public val segment: ManagedSegment,
)

@MazewallInternal
public fun <P : IoctlPayload> ManagedSegment.typed(): TypedSegment<P> = TypedSegment(this)

@MazewallInternal
public class IoctlCommand<P : IoctlPayload>(
    public val code: Long,
) {
    public companion object {
        public val SECCOMP_IOCTL_NOTIF_RECV: IoctlCommand<IoctlPayload.SeccompNotif> =
            IoctlCommand(NativeConstants.SECCOMP_IOCTL_NOTIF_RECV)

        public val SECCOMP_IOCTL_NOTIF_SEND: IoctlCommand<IoctlPayload.SeccompNotifResp> =
            IoctlCommand(NativeConstants.SECCOMP_IOCTL_NOTIF_SEND)

        public val SECCOMP_IOCTL_NOTIF_ID_VALID: IoctlCommand<IoctlPayload.SeccompNotifId> =
            IoctlCommand(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID)

        public val SECCOMP_IOCTL_NOTIF_ADDFD: IoctlCommand<IoctlPayload.SeccompNotifAddFd> =
            IoctlCommand(NativeConstants.SECCOMP_IOCTL_NOTIF_ADDFD)
    }
}
