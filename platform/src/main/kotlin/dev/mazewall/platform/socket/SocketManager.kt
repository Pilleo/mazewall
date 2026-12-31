package dev.mazewall.platform.socket

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Interface for socket creation and connection handling.
 * Decoupling this allows for mocking socket interactions in tests.
 */
@MazewallInternal
public interface SocketManager {
    public fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>

    public fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>

    public fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>

    /** Native result failures are terminal; other thrown failures must precede native dispatch. */
    public fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>)

    public fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?

    /**
     * Receives an `SCM_RIGHTS` descriptor and adopts it under [role].
     * Daemon handshake uses [FileDescriptorRole.SeccompNotif]; broker grants use [FileDescriptorRole.Granted].
     */
    public fun <R : FileDescriptorRole> recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        role: R,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? =
        dev.mazewall.ffi.networking.SupervisorSocketUtils
        .recvDescriptor(socketFd, role)

    public fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): Boolean
}

/**
 * Real implementation of [SocketManager] using [LinuxNative].
 */
@MazewallInternal
public object RealSocketManager : SocketManager by NativeSocketManager(LinuxNative) {
    public fun capture(native: NativeEngine): SocketManager = NativeSocketManager(native)
}

/** One transport owner for acquisition, transfer and descriptor retirement. */
private class NativeSocketManager(
    private val native: NativeEngine,
) : SocketManager {
    override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        dev.mazewall.ffi.networking.UnixServerSocket
        .open(socketPath, native)

    override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val res = native.networking.accept4(
            serverFd,
            ManagedSegment.NULL,
            ManagedSegment.NULL,
            dev.mazewall.ffi.NativeConstants.SOCK_CLOEXEC,
        )
        return res.getFdOrThrow("accept", FileDescriptorRole.UnixSocket)
    }

    override fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val fdVal = dev.mazewall.ffi.networking.SupervisorSocketUtils
            .connectDescriptorWithRetry(socketPath, native)
        return fdVal
    }

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
        when (val result = native.fileSystem.close(fd)) {
            is LinuxNative.SyscallResult.Success -> Unit
            is LinuxNative.SyscallResult.Error -> throw NativeCloseFailure("close(fd=${fd.value}) failed: $result")
        }
    }

    override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? {
        return recvDescriptor(socketFd, FileDescriptorRole.SeccompNotif)
    }

    override fun <R : FileDescriptorRole> recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        role: R,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? {
        return dev.mazewall.ffi.networking.SupervisorSocketUtils
            .recvDescriptor(socketFd, role, native)
    }

    override fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): Boolean {
        return dev.mazewall.ffi.networking.SupervisorSocketUtils
            .sendDescriptor(socketFd, fdToSend, native.networking)
    }
}
