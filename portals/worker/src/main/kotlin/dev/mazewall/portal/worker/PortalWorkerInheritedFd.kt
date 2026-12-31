package dev.mazewall.portal.worker

import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.spi.PortalWorkerArgs

/** Parses and adopts `--inherited-fd 3` (`AF_UNIX` `SOCK_STREAM`) onto a `>= 4` `FD_CLOEXEC` slot. */
internal object PortalWorkerInheritedFd {
    const val ARG: String = "--inherited-fd"
    const val EXPECTED_RAW_FD: Int = 3
    private const val MIN_DUP_FD: Int = 4

    fun parse(args: Array<String>): Int? {
        val raw =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = ARG,
                duplicateMessage = "duplicate $ARG flag",
                missingMessage = "missing $ARG value",
            ) ?: return null
        require(raw == EXPECTED_RAW_FD.toString()) {
            "unsupported $ARG value: '$raw' (only FD $EXPECTED_RAW_FD is supported)"
        }
        return EXPECTED_RAW_FD
    }

    fun openSocket(
        plan: PortalWorkerMain.WorkerLaunchPlan,
        sockets: SocketManager,
        engine: NativeEngine = LinuxNative.snapshot(),
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val inheritedFd = plan.inheritedFd ?: return sockets.connect(plan.socketPath)
        return SeqpacketSocket.adoptInheritedStream(engine, inheritedFd, MIN_DUP_FD)
    }

    fun publishBootReadyIfInherited(
        inheritedFd: Int?,
        channel: PortalWorkerMain.WorkerStartupChannel,
        session: String,
        pid: Long,
        deadline: dev.mazewall.platform.lifecycle.Deadline,
    ) {
        if (inheritedFd == null) return
        channel.sendControl(
            dev.mazewall.portal.spi.PortalParentAuthorization
                .inheritedFdBootFrame(session, pid),
            deadline,
        )
    }
}
