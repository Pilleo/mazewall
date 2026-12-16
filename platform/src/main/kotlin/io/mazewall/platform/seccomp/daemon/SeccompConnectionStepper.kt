package io.mazewall.platform.seccomp.daemon

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.writeByte
import io.mazewall.ffi.networking.SeccompConnection
import io.mazewall.ffi.networking.SeccompConnectionEvent
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.recover
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.SocketManager
import java.util.Collections
import java.util.IdentityHashMap

/** Private control traffic shares the accepted socket owner, never its listener. */
internal sealed interface PreludeOutcome {
    data object LegacyListener : PreludeOutcome

    data object Handled : PreludeOutcome

    class LiveListener(
        val admission: LiveListenerAdmission,
    ) : PreludeOutcome
}

/** Connection-owned one-shot admission; its producer retains the original setup. */
internal interface LiveListenerAdmission : AutoCloseable

internal class SeccompConnectionHooks(
    val connectionAcceptor: (
        (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>
    )? = null,
    val beforeListener: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, Deadline) -> PreludeOutcome)? = null,
    val liveListenerFactory: (
        (
            LiveListenerAdmission,
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        ) -> SeccompNotifHandler
    )? = null,
    val afterConnectionClosed: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, SeccompCleanupOutcome) -> Unit)? = null,
)

/** Result of the bounded daemon handshake acknowledgement write. */
internal sealed interface HandshakeWriteOutcome {
    data object Sent : HandshakeWriteOutcome

    /** The socket was not writable; the reactor must poll before trying again. */
    data object RetryAfterPoll : HandshakeWriteOutcome

    data object TimedOut : HandshakeWriteOutcome

    data class Failed(
        val errno: Int,
    ) : HandshakeWriteOutcome
}

/** Deadlines follow connection objects, never recyclable integer descriptor values. */
internal class HandshakeDeadlineRegistry {
    private val deadlines = Collections.synchronizedMap(IdentityHashMap<SeccompConnection, Deadline>())

    fun getOrCreate(
        connection: SeccompConnection,
        create: () -> Deadline,
    ): Deadline = synchronized(deadlines) { deadlines[connection] ?: create().also { deadlines[connection] = it } }

    fun remove(connection: SeccompConnection): Deadline? = deadlines.remove(connection)

    val size: Int get() = deadlines.size
}

internal sealed interface SeccompConnectionStep {
    data object Stay : SeccompConnectionStep

    data class Emit(
        val event: SeccompConnectionEvent,
    ) : SeccompConnectionStep
}

/** Drives one nonblocking poll/accept/ACK step for an admitted seccomp connection. */
internal class SeccompConnectionStepper(
    private val raw: RawSyscallOperations,
    private val socketManager: SocketManager,
    private val handshakeDeadlines: HandshakeDeadlineRegistry,
    private val pollTimeoutMs: Int,
    private val handshakeAckTimeoutMs: Long,
    private val ackBufSize: Long,
    private val handshakeAckByte: Byte,
    private val writeHandshakeAck: (
        FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        ManagedSegment,
        Deadline,
    ) -> HandshakeWriteOutcome,
) {
    fun nextStep(
        arena: NativeArena,
        connection: SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pollFdManaged: ManagedSegment,
    ): SeccompConnectionStep {
        val deadline = activeHandshakeDeadline(connection)
        if (deadline?.isExpired() == true) {
            handshakeDeadlines.remove(connection)
            return SeccompConnectionStep.Emit(SeccompConnectionEvent.AckFailed)
        }
        if (connection !is SeccompConnection.Active) {
            pollForReadiness(connection, socketFd, pollFdManaged, deadline)?.let { return it }
        }
        return readyEvent(arena, connection, socketFd, deadline)
    }

    private fun activeHandshakeDeadline(connection: SeccompConnection): Deadline? =
        if (connection is SeccompConnection.FdAttached) {
            handshakeDeadlines.getOrCreate(connection) { Deadline.afterMillis(handshakeAckTimeoutMs) }
        } else {
            null
        }

    private fun pollForReadiness(
        connection: SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pollFdManaged: ManagedSegment,
        deadline: Deadline?,
    ): SeccompConnectionStep? {
        val pollFd = PollFdSegment.of(pollFdManaged)
        val expectedEvent = if (connection is SeccompConnection.FdAttached) NativeConstants.POLLOUT else NativeConstants.POLLIN
        pollFd.setFd(socketFd.value)
        pollFd.setEvents(expectedEvent)
        pollFd.setRevents(0)
        val timeout = deadline?.remainingMillis()?.coerceAtMost(pollTimeoutMs) ?: pollTimeoutMs
        val pollRes = raw.poll(pollFdManaged, 1L, timeout)
        if (pollRes is LinuxNative.SyscallResult.Error && pollRes.errno == NativeConstants.EINTR) {
            return SeccompConnectionStep.Stay
        }
        val count = pollRes.recover { _, _ -> -1L }
        return when {
            count < 0L -> failPoll(connection)
            count == 0L -> handlePollTimeout(connection, deadline)
            else -> checkReadyEvents(connection, pollFd, count, expectedEvent)
        }
    }

    private fun handlePollTimeout(
        connection: SeccompConnection,
        deadline: Deadline?,
    ): SeccompConnectionStep =
        when {
            deadline?.isExpired() == true -> {
                handshakeDeadlines.remove(connection)
                SeccompConnectionStep.Emit(SeccompConnectionEvent.AckFailed)
            }
            connection is SeccompConnection.Accepted -> SeccompConnectionStep.Emit(SeccompConnectionEvent.PollIdle)
            else -> SeccompConnectionStep.Stay
        }

    private fun checkReadyEvents(
        connection: SeccompConnection,
        pollFd: PollFdSegment,
        count: Long,
        expectedEvent: Short,
    ): SeccompConnectionStep? {
        // A real poll always writes revents when it reports a ready descriptor. Some
        // injected/native test pollers only return the ready count, however; treating an
        // empty mask as the event we requested keeps the reactor seam deterministic without
        // changing kernel behaviour.
        val rawRevents = pollFd.getRevents().toInt()
        val revents = if (rawRevents == 0 && count > 0L) expectedEvent.toInt() else rawRevents
        val terminal = NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt() or NativeConstants.POLLNVAL.toInt()
        return when {
            (revents and terminal) != 0 -> failPoll(connection)
            (revents and expectedEvent.toInt()) == 0 -> SeccompConnectionStep.Stay
            else -> null
        }
    }

    private fun failPoll(connection: SeccompConnection): SeccompConnectionStep {
        handshakeDeadlines.remove(connection)
        val failure = if (connection is SeccompConnection.FdAttached) {
            SeccompConnectionEvent.AckFailed
        } else {
            SeccompConnectionEvent.PollFailed
        }
        return SeccompConnectionStep.Emit(failure)
    }

    private fun readyEvent(
        arena: NativeArena,
        connection: SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: Deadline?,
    ): SeccompConnectionStep =
        when (connection) {
            is SeccompConnection.Accepted -> receiveListenerEvent(socketFd)
            is SeccompConnection.FdAttached -> sendAckEvent(arena, connection, socketFd, checkNotNull(deadline))
            is SeccompConnection.Active -> SeccompConnectionStep.Emit(SeccompConnectionEvent.SessionFinished)
        }

    private fun receiveListenerEvent(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): SeccompConnectionStep {
        val listenerFd = socketManager.recvDescriptor(socketFd)
        val event = if (listenerFd != null) {
            SeccompConnectionEvent.ListenerReceived(listenerFd)
        } else {
            SeccompConnectionEvent.RecvFailed
        }
        return SeccompConnectionStep.Emit(event)
    }

    private fun sendAckEvent(
        arena: NativeArena,
        connection: SeccompConnection.FdAttached,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: Deadline,
    ): SeccompConnectionStep {
        val ackBuf = arena.allocate(ackBufSize)
        ackBuf.writeByte(0L, handshakeAckByte)
        return when (writeHandshakeAck(socketFd, ackBuf, deadline)) {
            HandshakeWriteOutcome.Sent -> {
                handshakeDeadlines.remove(connection)
                SeccompConnectionStep.Emit(SeccompConnectionEvent.AckSucceeded)
            }
            HandshakeWriteOutcome.RetryAfterPoll -> SeccompConnectionStep.Stay
            HandshakeWriteOutcome.TimedOut,
            is HandshakeWriteOutcome.Failed,
            -> {
                handshakeDeadlines.remove(connection)
                SeccompConnectionStep.Emit(SeccompConnectionEvent.AckFailed)
            }
        }
    }
}
