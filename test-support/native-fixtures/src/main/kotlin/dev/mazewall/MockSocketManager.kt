package dev.mazewall.enforcer.api

import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.*
import java.util.concurrent.atomic.AtomicInteger

class MockSocketManager : SocketManager {
    public var connectCalled: Boolean = false
    public var lastConnectPath: String? = null
    public var closeCalledCount: AtomicInteger = AtomicInteger(0)

    override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned> =
        TestFileDescriptors
            .replace(10)

    override fun accept(
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned>,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned> =
        TestFileDescriptors
        .replace(11)

    override fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned> {
        connectCalled = true
        lastConnectPath = socketPath
        return TestFileDescriptors
            .replace(12)
    }

    override fun close(fd: FileDescriptor<*, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned>) {
        closeCalledCount.incrementAndGet()
    }

    override fun recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership>,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned>? = null

    override fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, dev.mazewall.platform.fd.FdState.Open, FdOwnership>,
    ): Boolean = true
}
