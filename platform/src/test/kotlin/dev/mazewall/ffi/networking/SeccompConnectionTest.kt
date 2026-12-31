package dev.mazewall.ffi.networking

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.openPath
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

@dev.mazewall.platform.lifecycle.GuardProcessDescriptors
@org.junit.jupiter.api.parallel.Isolated
class SeccompConnectionTest {
    @Test
    fun `uncertain post-claim failure is not offered for retry`() {
        val socket = TestFileDescriptors.adopt(987649, FileDescriptorRole.UnixSocket)
        var attempts = 0
        val connection = SeccompConnection.Accepted(socket).apply {
            socketManager = object : SocketManager by unusedSocketManager() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                    attempts++
                    check(fd.claimForClose())
                    error("uncertain dispatch")
                }
            }
        }
        assertTrue(connection.closeWithResult() is SeccompConnection.CloseResult.Failed)
        assertTrue(connection.retryableOwnership().isEmpty())
        assertEquals(SeccompConnection.CloseResult.Closed, connection.closeWithResult())
        assertEquals(1, attempts)
    }

    private val ownedDescriptors = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()

    private fun <R : FileDescriptorRole> owned(role: R): FileDescriptor<R, FdState.Open, FdOwnership.Owned> =
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                when (val result = openPath("/dev/null", OpenFlags.RDONLY)) {
                    is LinuxNative.SyscallResult.Success ->
                        TestFileDescriptors
                        .adopt(result.value.toInt(), role)
                        .also { ownedDescriptors += it }
                    is LinuxNative.SyscallResult.Error -> error("Cannot open owned test descriptor: $result")
                }
            }
        }

    @AfterEach
    fun closeOwnedFixtures() {
        ownedDescriptors.forEach(RealSocketManager::close)
    }

    @Test
    fun `cancelled close propagates and listener closes before retrying socket`() {
        val closedDescriptors = mutableListOf<Int>()
        val cancellation = java.util.concurrent.CancellationException("cancelled close")
        val socket = owned(FileDescriptorRole.UnixSocket)
        val listener = owned(FileDescriptorRole.SeccompNotif)
        val connection = SeccompConnection
            .Accepted(socket)
            .apply {
            socketManager = object : SocketManager by unusedSocketManager() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                    closedDescriptors += fd.value
                    if (closedDescriptors.size == 1) throw cancellation
                }
            }
        }.attachFd(listener)

        val thrown = org.junit.jupiter.api.Assertions.assertThrows(java.util.concurrent.CancellationException::class.java) {
            connection.closeWithResult()
        }
        org.junit.jupiter.api.Assertions
            .assertSame(cancellation, thrown)
        assertEquals(listOf(socket.value, listener.value), closedDescriptors)
        assertEquals(SeccompConnection.CloseResult.Closed, connection.closeWithResult())
        assertEquals(listOf(socket.value, listener.value, socket.value), closedDescriptors)
    }

    @Test
    fun `socket manager injection is write once`() {
        val connection = SeccompConnection.Accepted(owned(FileDescriptorRole.UnixSocket))
        connection.socketManager = unusedSocketManager()
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException::class.java) {
            connection.socketManager = unusedSocketManager()
        }
    }

    @Test
    fun `failed close remains observable and retries ownership`() {
        var attempts = 0
        val connection = SeccompConnection.Accepted(owned(FileDescriptorRole.UnixSocket)).apply {
            socketManager = object : SocketManager {
                override fun createUnixServer(socketPath: String) = error("unused")

                override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) = error("unused")

                override fun connect(socketPath: String) = error("unused")

                override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = error("unused")

                override fun sendDescriptor(
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
                    fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
                ) = error("unused")

                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                    attempts++
                    if (attempts == 1) throw IllegalStateException("transient")
                }
            }
        }

        assertTrue(connection.closeWithResult() is SeccompConnection.CloseResult.Failed)
        assertEquals(SeccompConnection.CloseResult.Closed, connection.closeWithResult())
        assertEquals(2, attempts)
    }

    @Test
    fun `closing active connection after socket ownership transfer closes only listener`() {
        val closedDescriptors = mutableListOf<Int>()
        val socketManager = object : SocketManager {
            override fun createUnixServer(socketPath: String) = error("unused")

            override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) = error("unused")

            override fun connect(socketPath: String) = error("unused")

            override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = error("unused")

            override fun sendDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
                fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
            ) = error("unused")

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                closedDescriptors += fd.value
            }
        }
        val listener = owned(FileDescriptorRole.SeccompNotif)
        val connection = SeccompConnection
            .Accepted(owned(FileDescriptorRole.UnixSocket))
            .apply {
            this.socketManager = socketManager
        }.attachFd(listener)
            .handshakeComplete()

        connection.markSocketClosed()
        connection.retire()

        assertEquals(listOf(listener.value), closedDescriptors)
    }

    private fun unusedSocketManager(): SocketManager =
        object : SocketManager {
        override fun createUnixServer(socketPath: String) = error("unused")

        override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) = error("unused")

        override fun connect(socketPath: String) = error("unused")

        override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = error("unused")

        override fun sendDescriptor(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
        ) = error("unused")

        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) = Unit
    }
}
