package io.mazewall.portal.spi
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.NonblockingUnixStream
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.Capability
import java.io.IOException

/** Exclusively owned portal sockets are nonblocking; readiness is advisory, never permission to block. */
internal class PortalIo(
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val closing: () -> Boolean,
    private val engine: NativeEngine = LinuxNative,
) {
    private val sockets = RealSocketManager.capture(engine)

    private fun stream(): NonblockingUnixStream = NonblockingUnixStream(engine.raw, engine.memory, socket, POLL_SLICE_MS)

    init {
        NonblockingUnixStream.setNonblocking(engine.raw, socket).getOrThrow("portal O_NONBLOCK")
    }

    fun write(
        bytes: ByteArray,
        deadline: Deadline,
    ) = stream().writeAll(
        bytes = bytes,
        deadline = deadline,
        checkAbort = ::checkActive,
        onTimeout = { throw PortalIncompleteFrameException() },
        onIoFailure = { detail -> failIo("portal $detail") },
    )

    fun read(
        size: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ): ByteArray =
        stream().readExact(
            size = size,
            deadline = deadline,
            idleAllowed = idleAllowed,
            checkAbort = ::checkActive,
            onTimeout = { idle -> timeout(idle) },
            onIdlePeerClosed = { throw PortalPeerClosedException() },
            onIoFailure = { detail -> failIo("portal $detail") },
        )

    fun sendDescriptor(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        deadline: Deadline,
    ) {
        if (!SupervisorSocketUtils.sendDescriptor(
                socket,
                fd,
                engine.networking,
            ) { await(deadline, NativeConstants.POLLOUT, false) }
        ) {
                throw IOException("portal SCM_RIGHTS send failed")
            }
    }

    fun receiveDescriptor(deadline: Deadline): Capability.ReadFd {
        val fd = receiveDescriptor(FileDescriptorRole.Granted, deadline)
        return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = { Capability.readFd(fd) },
            rollback = { sockets.close(fd) },
        )
    }

    fun <R : FileDescriptorRole> receiveDescriptor(
        role: R,
        deadline: Deadline,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> =
        SupervisorSocketUtils.recvDescriptor(socket, role) {
            await(deadline, NativeConstants.POLLIN, false)
        } ?: throw IOException("portal expected descriptor role=$role")

    fun pollPeerDisconnected(): Boolean =
        NativeArena.ofConfined().use { arena ->
            val pfd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
            pfd.setFd(socket.value)
            pfd.setEvents(0)
            pfd.setRevents(0)
            when (val result = engine.raw.poll(pfd.managed, 1, 0)) {
                is LinuxNative.SyscallResult.Error -> result.errno != NativeConstants.EINTR
                is LinuxNative.SyscallResult.Success -> {
                    if (result.value <= 0L) {
                        false
                    } else {
                        (pfd.getRevents().toInt() and PEER_DISCONNECT_EVENTS) != 0
                    }
                }
            }
        }

    private fun await(
        deadline: Deadline,
        events: Short,
        idleAllowed: Boolean,
    ) {
        stream().awaitReady(
            event = events,
            deadline = deadline,
            checkAbort = ::checkActive,
            onTimeout = { timeout(idleAllowed) },
            onPollFailure = { detail -> failIo("portal $detail") },
        )
    }

    private fun checkActive() {
        if (Thread.currentThread().isInterrupted) throw InterruptedException("portal I/O interrupted")
        if (closing()) failIo("portal channel is closing")
    }

    private fun failIo(message: String): Nothing = throw IOException(message)

    private fun timeout(idleAllowed: Boolean): Nothing = if (idleAllowed) throw PortalReadTimeoutException() else throw PortalIncompleteFrameException()

    private companion object {
        const val POLL_SLICE_MS = 50
        val PEER_DISCONNECT_EVENTS: Int =
            NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLNVAL.toInt()
    }
}
