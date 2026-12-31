package dev.mazewall.ffi.enforcer.networking

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ConfinedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement

/** Private installation IPC only: no imported tracee open-file description is modified. */
internal class SeccompInstallTransport(
    private val native: NativeEngine,
    private val handshake: SeccompInstallHandshake,
) {
    fun connect(path: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        NativeArena.ofConfined().use { arena ->
            val address = SupervisorSocketUtils.setupSockAddrUn(arena, path)
            var connected: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
            while (connected == null) {
                connected = attemptConnect(address.managed.unwrap)
                if (connected == null) Thread.sleep(minOf(RETRY_DELAY_MS, handshake.remainingMillis()).toLong())
            }
            connected
        }

    private fun attemptConnect(address: java.lang.foreign.MemorySegment): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? {
        handshake.checkActive()
        val socket = native.networking
            .socket(
                SupervisorSocketUtils.AF_UNIX,
                SupervisorSocketUtils.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC or SOCK_NONBLOCK,
                0,
            ).getFdOrThrow("create installation socket", FileDescriptorRole.UnixSocket)
        val connected =
            ResourceRetirement.runWithRollback(
                action = {
                    when (val result = native.networking.connect(socket, ConfinedSegment(address), SupervisorSocketUtils.SOCKADDR_UN_SIZE)) {
                        is LinuxNative.SyscallResult.Success -> {
                            restoreBlockingStream(socket)
                            true
                        }
                        is LinuxNative.SyscallResult.Error -> {
                            check(result.errno in RETRY_CONNECT) { "Installation connect failed: errno=${result.errno}" }
                            false
                        }
                    }
                },
                rollback = { native.fileSystem.close(socket).getOrThrow("close failed installation socket") },
            )
        if (connected) return socket
        native.fileSystem.close(socket).getOrThrow("close retry installation socket")
        return null
    }

    private fun restoreBlockingStream(socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        handshake.checkActive()
        // Existing listeners own blocking stream reads. Only connect requires
        // O_NONBLOCK; SCM_RIGHTS below uses per-call MSG_DONTWAIT instead.
        val flags = native.raw.fcntl(socket, F_GETFL, 0).getOrThrow("read installation socket flags")
        native.raw.fcntl(socket, F_SETFL, flags and SOCK_NONBLOCK.toLong().inv()).getOrThrow("restore installation stream flags")
    }

    fun send(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership>,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            val poll = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
            poll.setFd(socket.value)
            poll.setEvents(POLLOUT)
            var attempts = 0
            SupervisorSocketUtils.sendDescriptor(socket, listener, native.networking) {
                handshake.checkActive()
                check(attempts++ < MAX_SEND_ATTEMPTS) { "Installation descriptor send retry budget exhausted" }
                if (attempts > 1) {
                    when (val result = native.raw.poll(poll.managed, 1, handshake.remainingMillis())) {
                        is LinuxNative.SyscallResult.Success -> Unit
                        is LinuxNative.SyscallResult.Error -> check(result.errno == NativeConstants.EINTR) { "Installation send readiness failed: errno=${result.errno}" }
                    }
                    handshake.checkActive()
                }
            }
        }

    private companion object {
        // Linux UAPI bits/socket_type.h, bits/poll.h and fcntl.h (LP64 x86-64/aarch64).
        const val SOCK_NONBLOCK = 0x800
        const val F_GETFL = 3
        const val F_SETFL = 4
        const val POLLOUT: Short = 4
        const val RETRY_DELAY_MS = 10
        const val MAX_SEND_ATTEMPTS = 8
        val RETRY_CONNECT = setOf(NativeConstants.EINTR, NativeConstants.EAGAIN, NativeConstants.ENOENT, 111)
    }
}
