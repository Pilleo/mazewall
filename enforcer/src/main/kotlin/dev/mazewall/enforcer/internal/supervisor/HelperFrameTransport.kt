package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole

/**
 * Transport-agnostic frame seam for [ConfinedHelperProtocol] framing and deterministic fault-mode tests.
 */
internal interface HelperFrameTransport {
    fun sendFrame(
        frame: ConfinedHelperProtocol.Frame,
        deadline: ConfinedDeadline,
    )

    fun receiveFrame(deadline: ConfinedDeadline): ReceivedFrame

    data class ReceivedFrame(
        val frame: ConfinedHelperProtocol.Frame,
        val deadline: ConfinedDeadline,
    )
}

internal class ChannelHelperFrameTransport(
    private val channel: ConfinedHelperChannel,
) : HelperFrameTransport {
    override fun sendFrame(
        frame: ConfinedHelperProtocol.Frame,
        deadline: ConfinedDeadline,
    ) = channel.sendFrame(frame, deadline)

    override fun receiveFrame(deadline: ConfinedDeadline): HelperFrameTransport.ReceivedFrame {
        val received = channel.receiveFrame(deadline)
        return HelperFrameTransport.ReceivedFrame(received.frame, received.frame.deadline)
    }
}

internal fun FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>.asHelperFrameTransport(channel: ConfinedHelperChannel): HelperFrameTransport =
    ChannelHelperFrameTransport(channel)
