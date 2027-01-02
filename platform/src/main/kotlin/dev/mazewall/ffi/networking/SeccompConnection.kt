package dev.mazewall.ffi.networking

import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import java.nio.channels.ClosedByInterruptException
import java.util.concurrent.CancellationException

/**
 * Represents the lifecycle of a connection between a seccomp daemon and the tracee JVM.
 */
@MazewallInternal
public sealed class SeccompConnection(
    protected val socketClosedFlag: java.util.concurrent.atomic.AtomicBoolean,
    protected val listenerClosedFlag: java.util.concurrent.atomic.AtomicBoolean,
    initialSocketManager: SocketManager = RealSocketManager,
) : Retireable {
    /** Failed pre-dispatch closes remain owned; native close results are terminal even on error. */
    public sealed interface CloseResult {
        public data object Closed : CloseResult

        public data class Failed(
            public val failures: List<Exception>,
        ) : CloseResult
    }

    public abstract val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>
    public open val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? get() = null

    /**
     * Close implementation supplied via constructor (preferred) or frozen once during setup,
     * so a live session cannot switch descriptor ownership semantics mid-flight.
     *
     * Note: the deprecated setter remains temporarily only for `:enforcer`'s
     * `SupervisorDaemonEngineTest` until the follow-up cross-module PR removes it.
     */
    public var socketManager: SocketManager = initialSocketManager
        @Deprecated("Pass socketManager to the SeccompConnection constructor instead")
        set(value) {
            check(!socketManagerInjected || field === value) { "socket manager is immutable after connection setup" }
            field = value
            socketManagerInjected = true
        }
    private var socketManagerInjected: Boolean = initialSocketManager !== RealSocketManager

    @IgnorableReturnValue
    public fun closeWithResult(): CloseResult = closeWithResult { }

    /** Owners persist the result before cancellation propagates or interruption is restored. */
    @IgnorableReturnValue
    @Synchronized
    public fun closeWithResult(recordResult: (CloseResult) -> Unit): CloseResult {
        val failures = mutableListOf<Exception>()
        val retirement = ResourceRetirement()
        retirement.attempt { closeDescriptor(socketFd, socketClosedFlag, failures) }
        listenerFd?.let { listener ->
            retirement.attempt { closeDescriptor(listener, listenerClosedFlag, failures) }
        }
        val fatal = retirement.finishFailure()
        if (fatal is Error) {
            failures += IllegalStateException("fatal descriptor close failure", fatal)
        }
        val result = if (failures.isEmpty()) CloseResult.Closed else CloseResult.Failed(failures.toList())
        recordResult(result)
        if (fatal is Error) {
            throw fatal
        }
        propagateInterruptOrCancellation(failures)
        return result
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record descriptor close failures without hiding primary connection errors.
    @Suppress("TooGenericExceptionCaught")
    private fun closeDescriptor(
        fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        closedFlag: java.util.concurrent.atomic.AtomicBoolean,
        failures: MutableList<Exception>,
    ) {
        if (closedFlag.get()) return
        try {
            socketManager.close(fd)
            closedFlag.set(true)
        } catch (failure: NativeCloseFailure) {
            closedFlag.set(true)
            failures += failure
        } catch (failure: Exception) {
            if (!FdEpoch.isOwnedThroughEpoch(fd.value, fd.generation)) closedFlag.set(true)
            failures += failure
        }
    }

    private fun propagateInterruptOrCancellation(failures: List<Exception>) {
        if (failures.any { it is InterruptedException || it is ClosedByInterruptException }) {
            Thread.currentThread().interrupt()
        }
        failures.filterIsInstance<CancellationException>().firstOrNull()?.let { cancellation ->
            failures.filter { it !== cancellation }.forEach(cancellation::addSuppressed)
            throw cancellation
        }
    }

    /** Only descriptors whose native close has not been attempted remain available for retry. */
    @Synchronized
    public fun retryableOwnership(): List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>> =
        buildList {
        if (!socketClosedFlag.get()) add(socketFd)
        listenerFd?.takeIf { !listenerClosedFlag.get() }?.let(::add)
    }

    override fun retire() {
        // Callers needing recovery use closeWithResult().
        closeWithResult()
    }

    /** Records that the session reactor closed the control socket while retaining listener ownership. */
    public fun markSocketClosed() {
        socketClosedFlag.set(true)
    }

    /** Initial state: Connection accepted, waiting to receive the seccomp listener FD. */
    public data class Accepted(
        override val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        private val sharedSocketClosedFlag: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic
            .AtomicBoolean(false),
        private val sharedListenerClosedFlag: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic
            .AtomicBoolean(false),
        private val initialSocketManager: SocketManager = RealSocketManager,
    ) : SeccompConnection(sharedSocketClosedFlag, sharedListenerClosedFlag, initialSocketManager) {
        public fun attachFd(listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>): FdAttached =
            FdAttached(socketFd, listenerFd, sharedSocketClosedFlag, sharedListenerClosedFlag, this.socketManager)
    }

    /** Intermediate state: Listener FD received, waiting to send the 0xAC ACK byte. */
    public data class FdAttached(
        override val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        override val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        private val sharedSocketClosedFlag: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic
            .AtomicBoolean(false),
        private val sharedListenerClosedFlag: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic
            .AtomicBoolean(false),
        private val initialSocketManager: SocketManager = RealSocketManager,
    ) : SeccompConnection(sharedSocketClosedFlag, sharedListenerClosedFlag, initialSocketManager) {
        public fun handshakeComplete(): Active = Active(socketFd, listenerFd, sharedSocketClosedFlag, sharedListenerClosedFlag, this.socketManager)
    }

    /** Established state: Handshake complete, session is now active and polling. */
    public data class Active(
        override val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        override val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        private val sharedSocketClosedFlag: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic
            .AtomicBoolean(false),
        private val sharedListenerClosedFlag: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic
            .AtomicBoolean(false),
        private val initialSocketManager: SocketManager = RealSocketManager,
    ) : SeccompConnection(sharedSocketClosedFlag, sharedListenerClosedFlag, initialSocketManager)
}
