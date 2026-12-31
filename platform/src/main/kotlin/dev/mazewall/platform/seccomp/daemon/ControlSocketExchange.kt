package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.socket.NonblockingUnixStream

@MazewallInternal
public class ControlSocketFailure(
    public val errno: Int,
) : java.io.IOException("Control socket exchange failed: errno=$errno")

/**
 * One bounded control frame exchange on a daemon-owned O_NONBLOCK stream socket.
 * A poll performs at most one write/read; short transfers, EAGAIN and EINTR yield to
 * the reactor without renewing the notification deadline. Only heap bytes survive a poll.
 */
@MazewallInternal
public class ControlSocketExchange(
    private val raw: RawSyscallOperations,
    private val memory: NativeMemory,
    private val socket: FileDescriptor<*, FdState.Open, FdOwnership>,
    outbound: ByteArray,
    responseSize: Int,
    private val deadline: Deadline,
    private val minimumResponseSize: Int = responseSize,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    private val request = outbound.copyOf()
    private val response = ByteArray(responseSize)
    private var sent = 0
    private var received = 0

    public val requestSent: Boolean get() = sent == request.size

    /** Consumes an intermediate response without retransmitting or renewing the deadline. */
    public fun awaitNextResponse() {
        check(requestSent && received > 0 && received >= minimumResponseSize)
        received = 0
    }

    init {
        require(responseSize >= 0)
        require(minimumResponseSize in 0..responseSize)
        // This is the daemon's private control endpoint, never a tracee open-file description.
        val configured = NonblockingUnixStream.setNonblocking(raw, socket)
        if (configured is LinuxNative.SyscallResult.Error) throw ControlSocketFailure(configured.errno)
    }

    context(arena: NativeArena)
    public fun poll(): ByteArray? {
        if (deadline.isExpired(nanoTime())) throw ControlSocketFailure(NativeConstants.ETIMEDOUT)
        val event = if (sent < request.size) NativeConstants.POLLOUT else NativeConstants.POLLIN
        return when {
            !ready(event) -> null
            sent < request.size -> pollSend()
            else -> pollReceive()
        }
    }

    context(arena: NativeArena)
    private fun pollSend(): ByteArray? {
        val remaining = request.size - sent
        val buffer = arena.allocate(remaining.toLong())
        ManagedSegment.copy(request, sent, buffer, 0, remaining)
        val moved = transfer(memory.write(socket, buffer, buffer.byteSize()), remaining) ?: return null
        sent += moved
        return if (sent == request.size && response.isEmpty()) response.copyOf() else null
    }

    context(arena: NativeArena)
    private fun pollReceive(): ByteArray? {
        if (received < response.size) {
            val remaining = response.size - received
            val buffer = arena.allocate(remaining.toLong())
            val moved = transfer(memory.read(socket, buffer, buffer.byteSize()), remaining) ?: return null
            ManagedSegment.copy(buffer, 0, response, received, moved)
            received += moved
        }
        return if (received >= minimumResponseSize) response.copyOf(received) else null
    }

    context(arena: NativeArena)
    private fun ready(event: Short): Boolean {
        val pollFd = PollFdSegment.of(arena.allocate(dev.mazewall.ffi.Layouts.POLLFD))
        pollFd.setFd(socket.value)
        pollFd.setEvents(event)
        pollFd.setRevents(0)
        return when (val result = raw.poll(pollFd.managed, 1, 0)) {
            is LinuxNative.SyscallResult.Error -> when (result.errno) {
                NativeConstants.EINTR, NativeConstants.EAGAIN -> false
                else -> throw ControlSocketFailure(result.errno)
            }
            is LinuxNative.SyscallResult.Success -> {
                if (result.value <= 0L) return false
                if (!NonblockingUnixStream.isPollEventReady(pollFd.getRevents().toInt(), event)) {
                    throw ControlSocketFailure(NativeConstants.EIO)
                }
                true
            }
        }
    }

    private fun transfer(
        result: LinuxNative.SyscallResult<Long, *>,
        remaining: Int,
    ): Int? =
        when (result) {
        is LinuxNative.SyscallResult.Error -> when (result.errno) {
            NativeConstants.EAGAIN, NativeConstants.EINTR -> null
            else -> throw ControlSocketFailure(result.errno)
        }
        is LinuxNative.SyscallResult.Success -> {
            if (result.value <= 0 || result.value > remaining) throw ControlSocketFailure(NativeConstants.EIO)
            result.value.toInt()
        }
    }
}
