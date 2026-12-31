package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.SocketIo

// @ref: docs/architecture/proposal-testing-profiler.md

internal object TestProfilerHandshakeWire {
    private const val ALIGN_8 = 8L
    private const val HANDSHAKE_TIMEOUT_MS = 10_000L

    fun sendHello(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        inspectorTid: Int,
        samplerTid: Int,
        jimageFd: Int,
    ) {
        val helloBytes = TestSupervisorProtocol.encodeHello(TestSupervisorHello(inspectorTid, samplerTid, jimageFd))
        NativeArena.ofConfined().use { arena ->
            val helloSeg = arena.allocate(helloBytes.size.toLong())
            ManagedSegment.copy(helloBytes, 0, helloSeg, 0L, helloBytes.size)
            SocketIo.writeFully(native.memory, clientFd, helloSeg, helloBytes.size.toLong()).getOrThrow("send HELLO")
        }
    }

    fun awaitReadyAck(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        NativeArena.ofConfined().use { arena ->
            val ack = arena.allocate(1L)
            val pfd = arena.allocate(Layouts.POLLFD_SIZE, ALIGN_8)
            pfd.writeInt(Layouts.POLLFD_FD_OFFSET, clientFd.value)
            pfd.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            SocketIo
                .readFully(native.memory, clientFd, ack, 1L, Deadline.afterMillis(HANDSHAKE_TIMEOUT_MS)) { timeoutMs ->
                    pfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
                    native.raw.poll(pfd, 1L, timeoutMs)
                }.getOrThrow("read READY_ACK")
            check(ack.readByte(0L) == TestSupervisorProtocol.READY_ACK_BYTE) { "Unexpected READY_ACK byte" }
        }
    }
}
