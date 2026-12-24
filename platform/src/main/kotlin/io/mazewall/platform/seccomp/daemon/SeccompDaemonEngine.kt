package io.mazewall.platform.seccomp.daemon

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.networking.SeccompConnection
import io.mazewall.ffi.networking.SeccompConnectionEffect
import io.mazewall.ffi.networking.SeccompConnectionEvent
import io.mazewall.ffi.networking.SeccompConnectionMachine
import io.mazewall.ffi.networking.SeccompConnectionOutcome
import io.mazewall.platform.daemon.DiagnosticLevel
import io.mazewall.platform.daemon.DiagnosticSink
import io.mazewall.platform.daemon.UnixListenDaemonEffect
import io.mazewall.platform.daemon.UnixListenDaemonEvent
import io.mazewall.platform.daemon.UnixListenDaemonMachine
import io.mazewall.platform.daemon.UnixListenDaemonOutcome
import io.mazewall.platform.daemon.UnixListenDaemonState
import io.mazewall.platform.daemon.UnixListenDaemonTransition
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.recover
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import java.util.concurrent.CancellationException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Unified daemon engine for handling seccomp user notification UNIX server, client connections,
 * handshake protocol, and session reactors.
 */
@MazewallInternal
public class SeccompDaemonEngine(
    private val socketPath: String,
    private val readySentinel: String = "MAZEWALL_DAEMON_READY",
    private val notifHandlerFactory: (
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    ) -> SeccompNotifHandler,
    handshakeAckByte: Byte = PROTOCOL_ACK_BYTE,
    private val maxConnections: Int = 200,
    private val engine: NativeEngine = LinuxNative.snapshot(),
    private val socketManager: SocketManager = RealSocketManager,
    private val raw: RawSyscallOperations = engine.raw,
    private val handshakeWriter: (
        FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        ManagedSegment,
        Long,
    ) -> LinuxNative.SyscallResult<Long, *> = engine.memory::write,
    private val hooks: SeccompConnectionHooks = SeccompConnectionHooks(),
) : AutoCloseable {
    private val ownsConnectionExecutor: Boolean = hooks.connectionExecutor == null
    private val diagnostics: DiagnosticSink get() = hooks.diagnostics
    public val connectionExecutor: ExecutorService = hooks.connectionExecutor ?: Executors.newFixedThreadPool(maxConnections) { r ->
        Thread(r).apply {
            isDaemon = true
            name = "seccomp-conn"
        }
    }

    private val admissionGate = Any()
    private var admissionState: DaemonAdmissionState = DaemonAdmissionState.Open()
    private val admissions: List<SeccompAdmissionRecord> get() = admissionState.records
    public val admissionsSnapshot: List<SeccompAdmissionRecord> get() = synchronized(admissionGate) { admissionState.records }
    private val fatalPollFailure = AtomicReference<IllegalStateException?>(null)

    private fun reserveAdmission(): SeccompAdmissionRecord? =
        synchronized(admissionGate) {
            if (admissionState.isClosed || admissionState.records.size >= maxConnections) return null
            SeccompAdmissionRecord().also { admissionState = admissionState.withAdded(it) }
        }

    private fun bindAdmission(
        record: SeccompAdmissionRecord,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        accepted: Boolean,
    ): Boolean =
        synchronized(admissionGate) {
            check(admissionState.records.any { it === record } && record.state === SeccompAdmissionState.Reserved)
            if (!accepted && admissionState.isClosed) return false
            if (!accepted && admissionState.records.any { it !== record && it.socketOrNull?.value == socket.value }) return false
            record.state = SeccompAdmissionState.Bound(socket)
            true
        }

    public val clientSockets: CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> =
        hooks.clientSockets
    private val activeListeners = CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>>()
    private val cleanupRef = AtomicReference(DaemonCleanupSnapshot())
    private val handshakeDeadlines = HandshakeDeadlineRegistry()
    private val connectionStepper = SeccompConnectionStepper(
        raw = raw,
        socketManager = socketManager,
        handshakeDeadlines = handshakeDeadlines,
        pollTimeoutMs = POLL_TIMEOUT_MS,
        handshakeAckTimeoutMs = HANDSHAKE_ACK_TIMEOUT_MS,
        ackBufSize = ACK_BUF_SIZE,
        handshakeAckByte = handshakeAckByte,
        writeHandshakeAck = ::writeHandshakeAck,
    )

    /** Historical failures stay visible even if a later shutdown retry releases all descriptors. */
    @io.mazewall.platform.lifecycle.MazewallInternal
    public val cleanupOutcome: SeccompCleanupOutcome
        get() {
            val snap = cleanupRef.get()
            return if (snap.isEmpty() && synchronized(admissionGate) { !admissionState.isClosed || admissionState.records.isEmpty() }) {
                SeccompCleanupOutcome.Complete
            } else {
                SeccompCleanupOutcome.Incomplete(
                    snap.cleanupFailures,
                    (snap.incompleteConnections.flatMap { it.retryableOwnership() } + snap.failedServerCloses).distinct(),
                )
            }
        }
    private val stateRef = AtomicReference<UnixListenDaemonState>(UnixListenDaemonState.Uninitialized)
    public var state: UnixListenDaemonState
        get() = stateRef.get()
        private set(value) = stateRef.set(value)

    public companion object {
        private const val POLL_TIMEOUT_MS = 1000
        private const val ACK_BUF_SIZE = 1L
        private const val CONNECTION_WORKER_DRAIN_TIMEOUT_MS = 5_000L
        private const val PROTOCOL_ACK_BYTE = 0xAC.toByte()
        private const val HANDSHAKE_ACK_TIMEOUT_MS = 30_000L
        private const val DIAGNOSTIC_TAG = "SECCOMP-DAEMON"
        private const val PRELUDE_TIMEOUT_MS = 5_000L
    }

    public fun run() {
        val serverFd = socketManager.createUnixServer(socketPath)
        applyEvent(UnixListenDaemonEvent.Bound(serverFd, socketPath))
        applyEvent(UnixListenDaemonEvent.ReadyAnnounced)

        try {
            NativeArena.ofConfined().use { arena ->
                val pollFd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
                pollFd.setFd(serverFd.value)
                pollFd.setEvents(NativeConstants.POLLIN)

                while (!isGlobalShutdown()) {
                    pollFd.setFd(if (synchronized(admissionGate) { admissionState.isClosed || admissionState.records.size >= maxConnections }) -1 else serverFd.value)
                    val pollRes = raw.poll(pollFd.managed, 1L, POLL_TIMEOUT_MS)
                    val count = pollRes.recover { errno, _ ->
                        if (errno != NativeConstants.EINTR) failPoll("accept", errno)
                        0L
                    }

                    if (count > 0 && (pollFd.getRevents().toInt() and NativeConstants.POLLIN.toInt()) != 0) {
                        handleNewConnection(serverFd)
                    }
                }
            }
        } finally {
            applyEvent(UnixListenDaemonEvent.AcceptLoopFinished(serverFd))
        }
        fatalPollFailure.get()?.let { throw it }
    }

    public fun triggerGlobalShutdown(source: String = "unknown") {
        synchronized(admissionGate) { admissionState = admissionState.close() }
        applyEvent(UnixListenDaemonEvent.ShutdownRequested(source))
    }

    override fun close() {
        triggerGlobalShutdown("close")
        if (ownsConnectionExecutor && !connectionExecutor.isShutdown) {
            connectionExecutor.shutdownNow()
        }
    }

    /** Records the errno, stops admission, then throws. EINTR is not a failure. */
    private val failPoll: (String, Int) -> Nothing = { where, errno ->
        val failure = IllegalStateException("seccomp daemon $where poll failed with errno=$errno")
        if (fatalPollFailure.compareAndSet(null, failure)) {
            diagnostics.emit(DiagnosticLevel.ERROR, DIAGNOSTIC_TAG, failure.message ?: failure.javaClass.simpleName)
            recordCleanup(SeccompCleanupOutcome.Incomplete(listOf(failure), emptyList()))
            triggerGlobalShutdown(checkNotNull(failure.message))
        }
        throw fatalPollFailure.get() ?: failure
    }

    @IgnorableReturnValue
    public fun applyEvent(event: UnixListenDaemonEvent): UnixListenDaemonTransition {
        if (event is UnixListenDaemonEvent.ShutdownRequested || event is UnixListenDaemonEvent.AcceptLoopFinished) {
            synchronized(admissionGate) { admissionState = admissionState.close() }
        }
        return UnixListenDaemonMachine.apply(stateRef, event, ::executeEffects).also { transition ->
            when (val outcome = transition.outcome) {
                UnixListenDaemonOutcome.Advanced,
                UnixListenDaemonOutcome.Terminated,
                -> Unit
                is UnixListenDaemonOutcome.BenignObservation ->
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Lifecycle observation: ${outcome.name}")
                is UnixListenDaemonOutcome.ProtocolViolation ->
                    diagnostics.emit(DiagnosticLevel.ERROR, DIAGNOSTIC_TAG, "Lifecycle protocol violation: ${outcome.state} + ${outcome.event}")
                is UnixListenDaemonOutcome.PostTerminalObservation ->
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Post-terminal lifecycle observation: ${outcome.event}")
            }
        }
    }

    private fun executeEffects(effects: List<UnixListenDaemonEffect>) {
        SeccompCleanupInterpreter.closeResources(effects.map { effect -> { executeEffect(effect) } }, ::recordCleanup)
    }

    private fun executeEffect(effect: UnixListenDaemonEffect) {
            when (effect) {
                is UnixListenDaemonEffect.LogListening ->
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Listening on ${effect.socketPath} (fd=${effect.serverFd})")
                is UnixListenDaemonEffect.PublishReady -> {
                    hooks.beforeReady?.invoke()
                    println(readySentinel)
                    System.out.flush()
                }
                is UnixListenDaemonEffect.LogShutdown ->
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Initiating graceful shutdown. Source: ${effect.source}.")
                is UnixListenDaemonEffect.CloseServer -> {
                    cleanupRef.updateAndGet { it.addFailedServer(effect.serverFd) }
                    SeccompCleanupInterpreter.closeResources(listOf({ closeServer(effect.serverFd) }), ::recordCleanup)
                }
                is UnixListenDaemonEffect.StopConnectionWorkers -> {
                    val queued = connectionExecutor.shutdownNow().filterIsInstance<OwnedConnectionTask>()
                    SeccompCleanupInterpreter.closeResources(queued.map { task -> { task.retireQueued() } }, ::recordCleanup)
                }
                UnixListenDaemonEffect.AwaitConnectionWorkers -> {
                    try {
                        if (!connectionExecutor.awaitTermination(CONNECTION_WORKER_DRAIN_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                            cleanupRef.updateAndGet { it.addFailure(IllegalStateException("Connection workers did not terminate before descriptor cleanup")) }
                            diagnostics.emit(DiagnosticLevel.ERROR, DIAGNOSTIC_TAG, "Connection workers did not terminate before owned descriptor cleanup")
                        }
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        cleanupRef.updateAndGet { it.addFailure(InterruptedException("Interrupted while waiting for connection workers")) }
                        diagnostics.emit(DiagnosticLevel.ERROR, DIAGNOSTIC_TAG, "Interrupted while waiting for connection workers to terminate")
                    }
                }
                is UnixListenDaemonEffect.CloseTrackedConnections -> {
                    if (connectionExecutor.isTerminated) {
                        retryCleanup()
                    }
                }
                // Successful closes remove their entries; failed ownership must remain retryable.
                is UnixListenDaemonEffect.ClearConnectionTables -> Unit
            }
    }

    public fun isGlobalShutdown(): Boolean {
        val curr = state
        return curr is UnixListenDaemonState.ShuttingDown || curr is UnixListenDaemonState.Terminated
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Retires bound client descriptor when accept/executor submission fails before handoff.
    @Suppress("TooGenericExceptionCaught")
    public fun handleNewConnection(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        val record = reserveAdmission() ?: return
        var submitted = false
        var bound = false
        var clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        try {
            clientFd = acceptCandidate(serverFd)
            if (clientFd != null && !authenticateAcceptedPeer(hooks.peerAuthenticator, clientFd, diagnostics, DIAGNOSTIC_TAG) { cleanupFailedConnection(clientFd) }) return
            if (clientFd != null && bindAdmission(record, clientFd, true)) {
                bound = true
                if (synchronized(admissionGate) { admissionState.isClosed }) {
                    cleanupFailedConnection(clientFd)
                } else {
                    clientSockets.add(clientFd)
                    connectionExecutor.execute(OwnedConnectionTask(record, clientFd))
                    submitted = true
                }
            }
        } catch (expectedAcceptFailure: Exception) {
            if (bound) cleanupFailedConnection(clientFd)
            handleAcceptFailure(expectedAcceptFailure)
        } catch (expectedAcceptError: Error) {
            if (bound) cleanupFailedConnection(clientFd)
            throw expectedAcceptError
        } finally {
            if (!submitted && !bound) synchronized(admissionGate) { admissionState = admissionState.without { it === record } }
        }
    }

    private fun acceptCandidate(
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? {
        hooks.connectionAcceptor?.let { return it(serverFd) }
        while (true) {
            val result = engine.networking.accept4(serverFd, ManagedSegment.NULL, ManagedSegment.NULL, NativeConstants.SOCK_CLOEXEC or NativeConstants.O_NONBLOCK.toInt())
            val value = result.recover { errno, _ -> if (errno == NativeConstants.EINTR) -1L else -2L }
            if (value == -1L) continue
            return if (value < 0L) null else result.getFdOrThrow("accept client", FileDescriptorRole.UnixSocket)
        }
    }

    public enum class QueuedAction { RUN, RETIRE }

    private inner class OwnedConnectionTask(
        private val record: SeccompAdmissionRecord,
        private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : Runnable {
        override fun run() = performQueuedAdmission(record, socket, QueuedAction.RUN)

        fun retireQueued() = performQueuedAdmission(record, socket, QueuedAction.RETIRE)
    }

    public fun performQueuedAdmission(
        record: SeccompAdmissionRecord,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        action: QueuedAction,
    ) {
        val reserved = synchronized(admissionGate) {
            val bound = record.state as? SeccompAdmissionState.Bound
            val current = admissions.any { it === record } && bound?.socket === socket
            when (action) {
                QueuedAction.RUN -> {
                    check(current)
                    record.state = SeccompAdmissionState.Starting(socket)
                    true
                }
                QueuedAction.RETIRE -> if (current) {
                    record.state = SeccompAdmissionState.QueuedRetirement(socket)
                    true
                } else {
                    false
                }
            }
        }
        if (reserved) {
            when (action) {
                QueuedAction.RUN -> handleOwnedConnection(record, socket)
                QueuedAction.RETIRE -> cleanupFailedConnection(socket)
            }
        }
    }

    private fun cleanupFailedConnection(clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?) {
        clientFd ?: return
        val connection = cleanupRef.get().incompleteConnections.firstOrNull { it.socketFd === clientFd }
            ?: SeccompConnection.Accepted(clientFd).apply { socketManager = this@SeccompDaemonEngine.socketManager }
        synchronized(admissionGate) {
            admissions.firstOrNull { it.socketOrNull === clientFd }?.let { rec ->
                when (val s = rec.state) {
                    is SeccompAdmissionState.Bound -> rec.state = SeccompAdmissionState.QueuedRetirement(s.socket, connection)
                    is SeccompAdmissionState.Starting -> rec.state = SeccompAdmissionState.QueuedRetirement(s.socket, connection)
                    is SeccompAdmissionState.QueuedRetirement -> if (s.current == null) rec.state = s.copy(current = connection)
                    is SeccompAdmissionState.Running, SeccompAdmissionState.Reserved -> Unit
                }
            }
        }
        cleanupConnection(connection)
    }

    private fun closeServer(server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        try {
            socketManager.close(server)
        } catch (failure: NativeCloseFailure) {
            cleanupRef.updateAndGet { it.removeFailedServer(server) }
            throw failure
        }
        cleanupRef.updateAndGet { it.removeFailedServer(server) }
    }

    private fun recordCleanup(outcome: SeccompCleanupOutcome) {
        when (outcome) {
            SeccompCleanupOutcome.Complete -> Unit
            is SeccompCleanupOutcome.Incomplete -> {
                outcome.failures.forEach { failure ->
                    cleanupRef.updateAndGet { it.addFailure(failure) }
                    diagnostics.emit(DiagnosticLevel.ERROR, DIAGNOSTIC_TAG, "Incomplete cleanup: $failure")
                }
            }
        }
    }

    private fun advancePendingSession(connection: SeccompConnection) {
        val pair = synchronized(admissionGate) {
            val record = admissions.firstOrNull { it.socketOrNull === connection.socketFd }
            val running = record?.state as? SeccompAdmissionState.Running
            if (running == null || running.retirement !is SessionRetirement.Pending || running.advancing) {
                null
            } else {
                record.state = running.copy(advancing = true)
                record to checkNotNull(running.session)
            }
        } ?: return
        val outcome = pair.second.retireCompletion()
        synchronized(admissionGate) {
            val running = pair.first.state as? SeccompAdmissionState.Running
            check(admissions.any { it === pair.first } && running != null && running.session === pair.second && running.retirement is SessionRetirement.Pending)
            pair.first.state = running.copy(retirement = outcome, advancing = false)
            if (outcome is SessionRetirement.Unknown) {
                admissionState = admissionState.close()
            }
        }
        if (outcome is SessionRetirement.Unknown) {
            triggerGlobalShutdown("eventfd retirement unknown")
            val failure = outcome.failure
            SeccompCleanupInterpreter.closeResources(listOf({ throw failure }), ::recordCleanup)
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Cleanup publishes retained ownership before rethrowing the exact fatal cause.
    @Suppress("TooGenericExceptionCaught")
    private fun cleanupConnection(connection: SeccompConnection) {
        synchronized(connection) {
            cleanupRef.updateAndGet { it.addConnection(connection) }
            var published = false
            var publishedOutcome: SeccompCleanupOutcome? = null

            val publish: (SeccompCleanupOutcome) -> Unit = { outcome ->
                published = true
                publishedOutcome = outcome
                recordCleanup(outcome)
                hooks.afterConnectionClosed?.invoke(connection.socketFd, outcome)
            }
            try {
                val _ = SeccompCleanupInterpreter.close(connection, publish)
            } catch (fatal: Error) {
                publishFatalCleanup(hooks.afterConnectionClosed, connection, fatal, published, publish)
                throw fatal
            } finally {
                reconcileConnectionTables(connection, publishedOutcome)
            }
        }
    }

    private fun reconcileConnectionTables(
        connection: SeccompConnection,
        publishedOutcome: SeccompCleanupOutcome?,
    ) {
        handshakeDeadlines.remove(connection)
        val remaining = connection.retryableOwnership()
        val releasable = canReleaseConnection(connection, publishedOutcome)
        if (remaining.isEmpty() && releasable) {
            cleanupRef.updateAndGet { it.removeConnection(connection) }
            synchronized(admissionGate) { admissionState = admissionState.without { it.socketOrNull === connection.socketFd } }
        }
        if (connection.socketFd !in remaining) clientSockets.remove(connection.socketFd)
        connection.listenerFd?.takeIf { it !in remaining }?.let { activeListeners.remove(it) }
    }

    private fun canReleaseConnection(
        connection: SeccompConnection,
        outcome: SeccompCleanupOutcome?,
    ): Boolean =
        synchronized(admissionGate) {
            val record = admissions.firstOrNull { it.socketOrNull === connection.socketFd } ?: return@synchronized true
            if (outcome is SeccompCleanupOutcome.Incomplete && outcome.failures.any { it is NativeCloseFailure }) {
                record.state = record.state.withSocketUnknown()
            }
            outcome is SeccompCleanupOutcome.Complete && !record.state.isSocketUnknown && record.state.isRetirementComplete
        }

    /** Control reconnect retries its original completed conversation, never another active owner. */
    public fun retryConnectionCleanup(socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        cleanupRef.get().incompleteConnections.firstOrNull { it.socketFd === socket }?.let { connection ->
            SeccompCleanupInterpreter.closeResources(listOf({ advancePendingSession(connection) }, { cleanupConnection(connection) }), ::recordCleanup)
        }
    }

    /** Retries only failed owned descriptors; prior failure diagnostics remain available. */
    @io.mazewall.platform.lifecycle.MazewallInternal
    @IgnorableReturnValue
    public fun retryCleanup(): SeccompCleanupOutcome {
        val snap = cleanupRef.get()
        val connections = snap.incompleteConnections
        val releases = connections.flatMap { connection -> listOf({ advancePendingSession(connection) }, { cleanupConnection(connection) }) } +
            snap.failedServerCloses.map { server ->
                {
                    closeServer(server)
                }
            }
        SeccompCleanupInterpreter.closeResources(releases, ::recordCleanup)
        return cleanupOutcome
    }

    public fun handleConnection(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        val record = reserveAdmission() ?: return
        if (!bindAdmission(record, socketFd, false)) {
            synchronized(admissionGate) { admissionState = admissionState.without { it === record } }
            return
        }
        synchronized(admissionGate) {
            val bound = record.state as? SeccompAdmissionState.Bound
            check(admissions.any { it === record } && bound?.socket === socketFd)
            record.state = SeccompAdmissionState.Starting(socketFd)
        }
        ResourceRetirement.runWithRollback(
            action = {
                if (clientSockets.none { it === socketFd }) clientSockets.add(socketFd)
                handleOwnedConnection(record, socketFd)
            },
            rollback = {
                val unstarted = synchronized(admissionGate) {
                    val starting = record.state as? SeccompAdmissionState.Starting
                    admissions.any { it === record } && starting?.socket === socketFd
                }
                if (unstarted) cleanupFailedConnection(socketFd)
            },
        )
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Always runs cleanupConnection in finally while isolating connection-worker failures.
    @Suppress("TooGenericExceptionCaught")
    private fun handleOwnedConnection(
        record: SeccompAdmissionRecord,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        val connection: SeccompConnection = SeccompConnection.Accepted(socketFd).apply {
            this.socketManager = this@SeccompDaemonEngine.socketManager
        }
        synchronized(admissionGate) {
            val starting = record.state as? SeccompAdmissionState.Starting
            check(admissions.any { it === record } && starting?.socket === socketFd)
            record.state = SeccompAdmissionState.Running(
                socket = socketFd,
                current = connection,
                reactor = Thread.currentThread(),
            )
        }
        var interrupted = false

        try {
            runOwnedProtocol(record, socketFd, connection)
        } catch (expectedInterrupt: InterruptedException) {
            diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Connection handler interrupted: ${expectedInterrupt.message ?: expectedInterrupt.javaClass.simpleName}")
            interrupted = true
        } catch (expectedInterruptedChannel: java.nio.channels.ClosedByInterruptException) {
            diagnostics
                .emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Connection handler channel closed by interrupt: ${expectedInterruptedChannel.message ?: expectedInterruptedChannel.javaClass.simpleName}")
            interrupted = true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failedClose: NativeCloseFailure) {
            recordCleanup(SeccompCleanupOutcome.Incomplete(listOf(failedClose), emptyList()))
        } catch (expectedConnectionFailure: Exception) {
            diagnostics
                .emit(DiagnosticLevel.WARN, DIAGNOSTIC_TAG, "Connection handler terminated with exception: ${expectedConnectionFailure.message ?: expectedConnectionFailure.javaClass.simpleName}")
        } finally {
            try {
                val current = synchronized(admissionGate) { record.currentOrNull ?: connection }
                cleanupConnection(current)
            } finally {
                if (interrupted) Thread.currentThread().interrupt()
            }
        }
    }

    private fun runOwnedProtocol(
        record: SeccompAdmissionRecord,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        initial: SeccompConnection,
    ) {
            if (synchronized(admissionGate) { admissionState.isClosed } || isGlobalShutdown()) return
            val prelude = hooks.beforeListener?.invoke(socketFd, Deadline.afterMillis(PRELUDE_TIMEOUT_MS))
            val live = (prelude as? PreludeOutcome.LiveListener)?.admission
            try {
                when (prelude) {
                    PreludeOutcome.LegacyListener, null -> Unit
                    PreludeOutcome.Handled -> return
                    is PreludeOutcome.LiveListener -> {
                        synchronized(admissionGate) {
                            val running = record.state as? SeccompAdmissionState.Running
                            check(admissions.any { it === record } && running != null && running.socket === socketFd && running.liveAdmission == null)
                            record.state = running.copy(liveAdmission = prelude.admission)
                        }
                    }
                }
                var connection = initial
                NativeArena.ofConfined().use { arena ->
                val pollFd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
                pollFd.setFd(socketFd.value)
                pollFd.setEvents(NativeConstants.POLLIN)
                val pollFdManaged = pollFd.managed

                while (!isGlobalShutdown()) {
                    val next = processConnectionStep(arena, connection, socketFd, pollFdManaged, record) ?: break
                    connection = next
                }
                }
            } finally {
                live?.retire()
            }
    }

    public fun processConnectionStep(
        arena: NativeArena,
        connection: SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pollFdManaged: ManagedSegment,
    ): SeccompConnection? = processConnectionStep(arena, connection, socketFd, pollFdManaged, null)

    private fun processConnectionStep(
        arena: NativeArena,
        connection: SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pollFdManaged: ManagedSegment,
        record: SeccompAdmissionRecord?,
    ): SeccompConnection? =
        when (val step = connectionStepper.nextStep(arena, connection, socketFd, pollFdManaged)) {
            SeccompConnectionStep.Stay -> connection
            is SeccompConnectionStep.Emit -> applyConnectionEvent(connection, step.event, record)
        }

    /**
     * Writes the one-byte handshake acknowledgement without allowing EINTR to turn into an
     * unbounded synchronous loop. The deadline is absolute and is never renewed by retries.
     */
    public fun writeHandshakeAck(
        socketFd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        ack: ManagedSegment,
        deadline: Deadline,
    ): HandshakeWriteOutcome {
        if (deadline.isExpired()) return HandshakeWriteOutcome.TimedOut
        return when (val result = handshakeWriter(socketFd, ack, ACK_BUF_SIZE)) {
            is LinuxNative.SyscallResult.Success -> if (result.value == ACK_BUF_SIZE) {
                HandshakeWriteOutcome.Sent
            } else {
                HandshakeWriteOutcome.Failed(NativeConstants.EIO)
            }
            is LinuxNative.SyscallResult.Error -> when (result.errno) {
                NativeConstants.EAGAIN, NativeConstants.EINTR -> HandshakeWriteOutcome.RetryAfterPoll
                else -> HandshakeWriteOutcome.Failed(result.errno)
            }
        }
    }

    private fun applyConnectionEvent(
        connection: SeccompConnection,
        event: SeccompConnectionEvent,
        record: SeccompAdmissionRecord?,
    ): SeccompConnection? {
        val transition = SeccompConnectionMachine.evaluate(connection, event)
        if (record != null) {
            synchronized(admissionGate) {
                val running = record.state as? SeccompAdmissionState.Running
                check(admissions.any { it === record } && running != null && running.current === connection && running.reactor === Thread.currentThread())
                transition.connection?.let { record.state = running.copy(current = it) }
            }
        }
        when (val outcome = transition.outcome) {
            SeccompConnectionOutcome.Advanced,
            SeccompConnectionOutcome.IdlePoll,
            SeccompConnectionOutcome.Terminated,
            -> Unit
            is SeccompConnectionOutcome.ProtocolViolation ->
                diagnostics.emit(DiagnosticLevel.ERROR, DIAGNOSTIC_TAG, "Terminating malformed connection protocol: ${outcome.state} + ${outcome.event}")
        }
        for (effect in transition.effects) {
            when (effect) {
                is SeccompConnectionEffect.RegisterListener -> {
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Received listener FD: ${effect.listenerFd.value}")
                    activeListeners.add(effect.listenerFd)
                }
                is SeccompConnectionEffect.LogAck ->
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Sending handshake ACK to socket ${connection.socketFd.value}")
                is SeccompConnectionEffect.RunSession -> {
                    val active = connection as SeccompConnection.Active
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Starting session reactor for listener ${active.listenerFd.value}")
                    checkNotNull(record) { "Session requires an admitted original connection" }
                    handleSession(active, record)
                    diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "Session reactor finished. Closing connection.")
                }
                is SeccompConnectionEffect.CloseRejectedListener ->
                    SeccompCleanupInterpreter.closeResources(
                        listOf({ socketManager.close(effect.listenerFd) }),
                        ::recordCleanup,
                    )
            }
        }
        return transition.connection?.also { it.socketManager = socketManager }
    }

    private fun handleSession(
        connection: SeccompConnection.Active,
        record: SeccompAdmissionRecord,
    ) {
        val live = synchronized(admissionGate) {
            val running = record.state as? SeccompAdmissionState.Running
            check(
                admissions.any { it === record } &&
                    running != null &&
                    running.current === connection &&
                    running.socket === connection.socketFd &&
                    running.reactor === Thread.currentThread() &&
                    running.session == null,
            )
            running.liveAdmission
        }
        val socketFd = connection.socketFd
        val listenerFd = connection.listenerFd
        val notifHandler = if (live == null) {
            notifHandlerFactory(socketFd, listenerFd)
        } else {
            checkNotNull(hooks.liveListenerFactory) { "Live listener factory unavailable" }(live, socketFd, listenerFd)
        }
        try {
            val sessionHandler = SeccompSessionHandler(
                socketFd = socketFd,
                listenerFd = listenerFd,
                notifHandler = notifHandler,
                onShutdown = this::triggerGlobalShutdown,
                onSocketClosed = connection::markSocketClosed,
                engine = engine,
                socketManager = socketManager,
            )
            synchronized(admissionGate) {
                val running = record.state as? SeccompAdmissionState.Running
                check(
                    admissions.any { it === record } &&
                        running != null &&
                        running.current === connection &&
                        running.session == null &&
                        running.reactor === Thread.currentThread(),
                )
                record.state = running.copy(session = sessionHandler)
            }
            try {
                SeccompSessionReactor.run(
                    sessionHandler = sessionHandler,
                    socketFd = socketFd,
                    listenerFd = listenerFd,
                    raw = raw,
                    isGlobalShutdown = ::isGlobalShutdown,
                    failPoll = failPoll,
                    triggerGlobalShutdown = ::triggerGlobalShutdown,
                )
            } finally {
                sessionHandler.closeWithResult { outcome -> publishSessionOutcome(record, connection, sessionHandler, outcome) }
            }
        } finally {
            SeccompCleanupInterpreter.closeResources(listOf({ (notifHandler as? AutoCloseable)?.close() }), ::recordCleanup)
            // The connection owner's finally block interprets listener descriptor cleanup.
        }
    }

    private fun publishSessionOutcome(
        record: SeccompAdmissionRecord,
        connection: SeccompConnection.Active,
        session: SeccompSessionHandler,
        outcome: SeccompCleanupOutcome,
    ) {
        val retirement = checkNotNull(session.completionRetirementSnapshot())
        val stop = synchronized(admissionGate) {
            val running = record.state as? SeccompAdmissionState.Running
            check(admissions.any { it === record } && running != null && running.current === connection && running.session === session && running.reactor === Thread.currentThread())
            record.state = running.copy(retirement = retirement)
            if (retirement is SessionRetirement.Unknown) {
                admissionState = admissionState.close()
                true
            } else {
                false
            }
        }
        recordCleanup(outcome)
        if (stop) triggerGlobalShutdown("eventfd retirement unknown")
    }
}

private fun publishFatalCleanup(
    afterConnectionClosed: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, SeccompCleanupOutcome) -> Unit)?,
    connection: SeccompConnection,
    fatal: Error,
    published: Boolean,
    publish: (SeccompCleanupOutcome) -> Unit,
) {
    if (published || afterConnectionClosed == null) return
    val cleanup = ResourceRetirement()
    cleanup.record(fatal)
    cleanup.attempt {
        publish(SeccompCleanupOutcome.Incomplete(listOf(IllegalStateException("Fatal connection cleanup", fatal)), connection.retryableOwnership()))
    }
}

private fun handleAcceptFailure(failure: Exception) {
    when (failure) {
        is InterruptedException, is java.nio.channels.ClosedByInterruptException -> Thread.currentThread().interrupt()
        is CancellationException -> throw failure
        else -> Unit
    }
}
