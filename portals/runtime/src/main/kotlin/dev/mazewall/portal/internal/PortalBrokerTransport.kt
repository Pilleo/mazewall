// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.spi.JdkUnixDomainPortalChannel
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame

private typealias BrokerUnixSocketFd = FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>

/**
 * Broker-side transport abstraction separating Linux FFM `AF_UNIX` + `SCM_RIGHTS` ([LinuxFfm])
 * from pure-JDK `StandardProtocolFamily.UNIX` dev-only transport ([JdkUnixDev]).
 */
internal sealed interface PortalBrokerTransport {
    data class LinuxFfm(
        val channel: PortalChannel,
    ) : PortalBrokerTransport

    data class JdkUnixDev(
        val channel: JdkUnixDomainPortalChannel,
    ) : PortalBrokerTransport

    fun send(
        frame: PortalFrame,
        deadline: Deadline,
    ) {
        when (this) {
            is LinuxFfm -> channel.send(frame, deadline)
            is JdkUnixDev -> channel.send(frame, deadline)
        }
    }

    @OptIn(MazewallExperimental::class)
    fun sendFrameWithAuxiliary(
        frame: PortalFrame,
        capabilities: List<Capability.ReadFd>,
        auxiliaryBlobs: List<PortalBlob>,
        deadline: Deadline,
        auxiliaryFds: List<FileDescriptor<*, FdState.Open, FdOwnership>> = emptyList(),
    ) {
        when (this) {
            is LinuxFfm -> channel.sendFrameWithAuxiliary(frame, capabilities, auxiliaryBlobs, deadline, auxiliaryFds)
            is JdkUnixDev -> {
                require(capabilities.isEmpty() && auxiliaryBlobs.isEmpty() && auxiliaryFds.isEmpty() && frame.fdCount == 0) {
                    "SCM_RIGHTS capability or auxiliary descriptors are not supported under PortalContainmentPolicy.CrossPlatformDevOnly"
                }
                channel.send(frame, deadline)
            }
        }
    }

    fun receiveReply(
        deadline: Deadline,
        onHeader: (PortalFrame.ParsedHeader) -> Unit = {},
    ): PortalFrame =
        when (this) {
            is LinuxFfm -> channel.receiveReply(deadline, onHeader)
            is JdkUnixDev -> channel.receiveReply(deadline, onHeader)
        }

    fun receiveReplyOrCallbackYield(
        deadline: Deadline,
        onHeader: (PortalFrame.ParsedHeader) -> Unit = {},
    ): PortalFrame =
        when (this) {
            is LinuxFfm -> channel.receiveReplyOrCallbackYield(deadline, onHeader)
            is JdkUnixDev -> channel.receiveReplyOrCallbackYield(deadline, onHeader)
        }

    fun sendControl(
        frame: PortalFrame,
        deadline: Deadline,
    ) {
        when (this) {
            is LinuxFfm -> channel.sendControl(frame, deadline)
            is JdkUnixDev -> channel.sendControl(frame, deadline)
        }
    }

    fun receiveControl(deadline: Deadline): PortalFrame =
        when (this) {
            is LinuxFfm -> channel.receiveControl(deadline)
            is JdkUnixDev -> channel.receiveControl(deadline)
        }

    fun isClosedForIo(): Boolean =
        when (this) {
            is LinuxFfm -> channel.isClosedForIo()
            is JdkUnixDev -> channel.isClosedForIo()
        }

    fun abortForProtocolFailure() {
        when (this) {
            is LinuxFfm -> channel.abortForProtocolFailure()
            is JdkUnixDev -> channel.abortForProtocolFailure()
        }
    }

    fun retire(deadline: Deadline? = null) {
        when (this) {
            is LinuxFfm -> channel.retire(deadline)
            is JdkUnixDev -> channel.retire(deadline)
        }
    }
}

/** Broker-side server socket owner covering Linux FFM and pure-JDK Unix-domain servers. */
internal sealed interface BrokerServerTarget {
    data class LinuxFfm(
        val socket: BrokerUnixSocketFd,
    ) : BrokerServerTarget

    data class JdkUnixDev(
        val server: JdkUnixDomainPortalChannel.Server,
    ) : BrokerServerTarget

    fun close(sockets: SocketManager) {
        when (this) {
            is LinuxFfm -> sockets.close(socket)
            is JdkUnixDev -> server.close()
        }
    }
}

/**
 * Lazy [SocketManager] default for [dev.mazewall.portal.ProcessBroker] that defers touching
 * [RealSocketManager] (and its `LinuxNative` FFM downcall linker) until a Linux FFM socket call runs.
 */
internal object LazyLinuxSocketManager : SocketManager {
    override fun createUnixServer(socketPath: String): BrokerUnixSocketFd = RealSocketManager.createUnixServer(socketPath)

    override fun accept(serverFd: BrokerUnixSocketFd): BrokerUnixSocketFd = RealSocketManager.accept(serverFd)

    override fun connect(socketPath: String): BrokerUnixSocketFd = RealSocketManager.connect(socketPath)

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) = RealSocketManager.close(fd)

    override fun recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? = RealSocketManager.recvDescriptor(socketFd)

    override fun <R : FileDescriptorRole> recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        role: R,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? = RealSocketManager.recvDescriptor(socketFd, role)

    override fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): Boolean = RealSocketManager.sendDescriptor(socketFd, fdToSend)
}

/** Fail-closed sentinel [SocketManager] installed under `CrossPlatformDevOnly` to guarantee zero Linux FFM calls. */
internal object UnsupportedDevSocketManager : SocketManager {
    private fun unsupported(): Nothing = throw UnsupportedOperationException("PortalContainmentPolicy.CrossPlatformDevOnly does not support Linux FFM sockets")

    override fun createUnixServer(socketPath: String): BrokerUnixSocketFd = unsupported()

    override fun accept(serverFd: BrokerUnixSocketFd): BrokerUnixSocketFd = unsupported()

    override fun connect(socketPath: String): BrokerUnixSocketFd = unsupported()

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): Unit = unsupported()

    override fun recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? = unsupported()

    override fun <R : FileDescriptorRole> recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        role: R,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? = unsupported()

    override fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): Boolean = unsupported()
}
