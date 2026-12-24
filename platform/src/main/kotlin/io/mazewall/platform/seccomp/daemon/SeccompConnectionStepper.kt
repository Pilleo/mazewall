package io.mazewall.platform.seccomp.daemon

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.writeByte
import io.mazewall.ffi.networking.SeccompConnection
import io.mazewall.ffi.networking.SeccompConnectionEvent
import io.mazewall.platform.daemon.DiagnosticLevel
import io.mazewall.platform.daemon.DiagnosticSink
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.recover
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.socket.SocketManager
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.CopyOnWriteArrayList

/** Private control traffic shares the accepted socket owner, never its listener. */
@MazewallInternal
public sealed interface PreludeOutcome {
    public data object LegacyListener : PreludeOutcome

    public data object Handled : PreludeOutcome

    public class LiveListener(
        public val admission: LiveListenerAdmission,
    ) : PreludeOutcome
}

/** Connection-owned one-shot admission; its producer retains the original setup. */
@MazewallInternal
public interface LiveListenerAdmission : Retireable

/**
 * Optional OS-backed liveness controls for [SeccompDaemonEngine] accept and session loops.
 *
 * - [parentPidfd]: pinned via [io.mazewall.platform.subprocess.ParentPidfd] pre-seal;
 *   becoming readable (`POLLIN`) immediately triggers global shutdown on parent exit/SIGKILL.
 * - [enableEventfdWakeup]: allocates a sticky daemon-wide `eventfd` so [SeccompDaemonEngine.triggerGlobalShutdown]
 *   wakes the accept loop and all active [SeccompSessionReactor] loops in 0ms.
 */
@MazewallInternal
public data class DaemonLivenessConfig(
    public val parentPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>? = null,
    public val enableEventfdWakeup: Boolean = false,
    public val nanoTime: () -> Long = System::nanoTime,
) {
    public companion object {
        public val NONE: DaemonLivenessConfig = DaemonLivenessConfig()
    }
}

@MazewallInternal
public class SeccompConnectionHooks(
    public val connectionAcceptor: (
        (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>
    )? = null,
    public val peerAuthenticator: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit)? = null,
    public val beforeReady: (() -> Unit)? = null,
    public val beforeListener: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, Deadline) -> PreludeOutcome)? = null,
    public val liveListenerFactory: (
        (
            LiveListenerAdmission,
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        ) -> SeccompNotifHandler
    )? = null,
    public val afterConnectionClosed: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, SeccompCleanupOutcome) -> Unit)? = null,
    public val diagnostics: DiagnosticSink = DiagnosticSink.STDERR,
    public val connectionExecutor: java.util.concurrent.ExecutorService? = null,
    public val clientSockets: CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> = CopyOnWriteArrayList(),
    public val liveness: DaemonLivenessConfig = DaemonLivenessConfig.NONE,
)

/** Result of the bounded daemon handshake acknowledgement write. */
@MazewallInternal
public sealed interface HandshakeWriteOutcome {
    public data object Sent : HandshakeWriteOutcome

    /** The socket was not writable; the reactor must poll before trying again. */
    public data object RetryAfterPoll : HandshakeWriteOutcome

    public data object TimedOut : HandshakeWriteOutcome

    public data class Failed(
        val errno: Int,
    ) : HandshakeWriteOutcome
}

/** Deadlines follow connection objects, never recyclable integer descriptor values. */
@MazewallInternal
public class HandshakeDeadlineRegistry {
    private val deadlines = Collections.synchronizedMap(IdentityHashMap<SeccompConnection, Deadline>())

    public fun getOrCreate(
        connection: SeccompConnection,
        create: () -> Deadline,
    ): Deadline = synchronized(deadlines) { deadlines[connection] ?: create().also { deadlines[connection] = it } }

    @IgnorableReturnValue
    public fun remove(connection: SeccompConnection): Deadline? = deadlines.remove(connection)

    public val size: Int get() = deadlines.size
}

@MazewallInternal
public sealed interface SeccompConnectionStep {
    public data object Stay : SeccompConnectionStep

    public data class Emit(
        val event: SeccompConnectionEvent,
    ) : SeccompConnectionStep
}

/** Drives one nonblocking poll/accept/ACK step for an admitted seccomp connection. */
@MazewallInternal
public class SeccompConnectionStepper(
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
    private val nanoTime: () -> Long = System::nanoTime,
) {
    public fun nextStep(
        arena: NativeArena,
        connection: SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pollFdManaged: ManagedSegment,
    ): SeccompConnectionStep {
        val deadline = activeHandshakeDeadline(connection)
        if (deadline?.isExpired(nanoTime()) == true) {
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
            handshakeDeadlines.getOrCreate(connection) { Deadline.afterMillis(handshakeAckTimeoutMs, nanoTime()) }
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
        val timeout = deadline?.remainingMillis(nanoTime())?.coerceAtMost(pollTimeoutMs) ?: pollTimeoutMs
        val pollRes = raw.poll(pollFdManaged, 1L, timeout)
        if (pollRes is LinuxNative.SyscallResult.Error && pollRes.errno == NativeConstants.EINTR) {
            return SeccompConnectionStep.Stay
        }
        val count = pollRes.recover { _, _ -> -1L }
        return when {
            count < 0L -> failPoll(connection)
            count == 0L -> handlePollTimeout(connection, deadline)
            else -> checkReadyEvents(connection, pollFd.managed, expectedEvent)
        }
    }

    private fun handlePollTimeout(
        connection: SeccompConnection,
        deadline: Deadline?,
    ): SeccompConnectionStep =
        when {
            deadline?.isExpired(nanoTime()) == true -> {
                handshakeDeadlines.remove(connection)
                SeccompConnectionStep.Emit(SeccompConnectionEvent.AckFailed)
            }
            connection is SeccompConnection.Accepted -> SeccompConnectionStep.Emit(SeccompConnectionEvent.PollIdle)
            else -> SeccompConnectionStep.Stay
        }

    private fun checkReadyEvents(
        connection: SeccompConnection,
        pollFdSegment: ManagedSegment,
        expectedEvent: Short,
    ): SeccompConnectionStep? {
        val pollFd = PollFdSegment.of(pollFdSegment)
        val revents = pollFd.getRevents().toInt()
        val fatalEvents = NativeConstants.POLLERR.toInt() or NativeConstants.POLLNVAL.toInt()
        val hangup = NativeConstants.POLLHUP.toInt()
        val readableHangup = expectedEvent == NativeConstants.POLLIN && (revents and NativeConstants.POLLIN.toInt()) != 0
        return when {
            (revents and fatalEvents) != 0 -> failPoll(connection)
            readableHangup -> null
            (revents and hangup) != 0 -> failPoll(connection)
            (revents and expectedEvent.toInt()) != 0 -> null
            else -> failPoll(connection)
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

// SUPPRESSION-RATIONALE: [cleanup-boundary] Runs peer auth hook before admission and retires rejected socket without killing the daemon.
@Suppress("TooGenericExceptionCaught")
internal fun authenticateAcceptedPeer(
    authenticator: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit)?,
    clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    diagnostics: DiagnosticSink,
    diagnosticTag: String,
    onRejected: () -> Unit,
): Boolean {
    authenticator ?: return true
    return try {
        authenticator(clientFd)
        true
    } catch (rejected: Exception) {
        diagnostics.emit(
            DiagnosticLevel.ERROR,
            diagnosticTag,
            "Rejected unauthorized peer connection: ${rejected.message ?: rejected.javaClass.simpleName}",
        )
        onRejected()
        false
    } catch (fatal: Error) {
        onRejected()
        throw fatal
    }
}
