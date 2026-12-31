package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.ffi.networking.SeccompConnectionEffect
import dev.mazewall.ffi.networking.SeccompConnectionEvent
import dev.mazewall.ffi.networking.SeccompConnectionMachine
import dev.mazewall.ffi.networking.SeccompConnectionOutcome
import dev.mazewall.platform.daemon.DiagnosticLevel
import dev.mazewall.platform.daemon.DiagnosticSink
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.SocketManager
import java.util.concurrent.CancellationException
import java.util.concurrent.CopyOnWriteArrayList

internal class SeccompDaemonSessionOps(
    private val deps: SessionDeps,
    private val callbacks: SessionCallbacks,
) {
    internal class SessionDeps(
        val engine: NativeEngine,
        val socketManager: SocketManager,
        val raw: RawSyscallOperations,
        val hooks: SeccompConnectionHooks,
        val connectionStepper: SeccompConnectionStepper,
        val notifHandlerFactory: (
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        ) -> SeccompNotifHandler,
        val activeListeners: CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>>,
        val acceptWakeup: SeccompAcceptWakeup,
    )

    internal class SessionCallbacks(
        val admissionGate: Any,
        val getAdmissions: () -> List<SeccompAdmissionRecord>,
        val isAdmissionClosed: () -> Boolean,
        val closeAdmissionState: () -> Unit,
        val isGlobalShutdown: () -> Boolean,
        val triggerGlobalShutdown: (String) -> Unit,
        val recordCleanup: (SeccompCleanupOutcome) -> Unit,
        val cleanupConnection: (SeccompConnection) -> Unit,
        val failPoll: (String, Int) -> Nothing,
    )

    private val engine: NativeEngine get() = deps.engine
    private val socketManager: SocketManager get() = deps.socketManager
    private val raw: RawSyscallOperations get() = deps.raw
    private val hooks: SeccompConnectionHooks get() = deps.hooks
    private val connectionStepper: SeccompConnectionStepper get() = deps.connectionStepper
    private val notifHandlerFactory get() = deps.notifHandlerFactory
    private val activeListeners get() = deps.activeListeners
    private val acceptWakeup: SeccompAcceptWakeup get() = deps.acceptWakeup
    private val admissionGate: Any get() = callbacks.admissionGate
    private val getAdmissions get() = callbacks.getAdmissions
    private val isAdmissionClosed get() = callbacks.isAdmissionClosed
    private val closeAdmissionState get() = callbacks.closeAdmissionState
    private val isGlobalShutdown get() = callbacks.isGlobalShutdown
    private val triggerGlobalShutdown get() = callbacks.triggerGlobalShutdown
    private val recordCleanup get() = callbacks.recordCleanup
    private val cleanupConnection get() = callbacks.cleanupConnection
    private val failPoll get() = callbacks.failPoll
    private val diagnostics: DiagnosticSink get() = hooks.diagnostics

    private companion object {
        const val DIAGNOSTIC_TAG = "SeccompDaemonEngine"
        const val PRELUDE_TIMEOUT_MS = 5_000L
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Always runs cleanupConnection in finally while isolating connection-worker failures.
    @Suppress("TooGenericExceptionCaught")
    fun handleOwnedConnection(
        record: SeccompAdmissionRecord,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        val connection: SeccompConnection = SeccompConnection.Accepted(socketFd).apply {
            this.socketManager = this@SeccompDaemonSessionOps.socketManager
        }
        synchronized(admissionGate) {
            val starting = record.state as? SeccompAdmissionState.Starting
            check(getAdmissions().any { it === record } && starting?.socket === socketFd)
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
        if (synchronized(admissionGate) { isAdmissionClosed() } || isGlobalShutdown()) return
        val prelude = hooks.beforeListener?.invoke(socketFd, Deadline.afterMillis(PRELUDE_TIMEOUT_MS, hooks.liveness.nanoTime()))
        val live = (prelude as? PreludeOutcome.LiveListener)?.admission
        try {
            when (prelude) {
                PreludeOutcome.LegacyListener, null -> Unit
                PreludeOutcome.Handled -> return
                is PreludeOutcome.LiveListener -> {
                    synchronized(admissionGate) {
                        val running = record.state as? SeccompAdmissionState.Running
                        check(getAdmissions().any { it === record } && running != null && running.socket === socketFd && running.liveAdmission == null)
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

    fun processConnectionStep(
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

    private fun applyConnectionEvent(
        connection: SeccompConnection,
        event: SeccompConnectionEvent,
        record: SeccompAdmissionRecord?,
    ): SeccompConnection? {
        val transition = SeccompConnectionMachine.evaluate(connection, event)
        if (record != null) {
            synchronized(admissionGate) {
                val running = record.state as? SeccompAdmissionState.Running
                check(getAdmissions().any { it === record } && running != null && running.current === connection && running.reactor === Thread.currentThread())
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
                        recordCleanup,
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
                getAdmissions().any { it === record } &&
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
                onShutdown = triggerGlobalShutdown,
                onSocketClosed = connection::markSocketClosed,
                engine = engine,
                socketManager = socketManager,
                nanoTime = hooks.liveness.nanoTime,
            )
            synchronized(admissionGate) {
                val running = record.state as? SeccompAdmissionState.Running
                check(
                    getAdmissions().any { it === record } &&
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
                    isGlobalShutdown = isGlobalShutdown,
                    failPoll = failPoll,
                    triggerGlobalShutdown = triggerGlobalShutdown,
                    shutdownWakeupFd = acceptWakeup.pollFdOrMinusOne(),
                )
            } finally {
                sessionHandler.closeWithResult { outcome -> publishSessionOutcome(record, connection, sessionHandler, outcome) }
            }
        } finally {
            SeccompCleanupInterpreter.closeResources(listOf({ (notifHandler as? AutoCloseable)?.close() }), recordCleanup)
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
            check(getAdmissions().any { it === record } && running != null && running.current === connection && running.session === session && running.reactor === Thread.currentThread())
            record.state = running.copy(retirement = retirement)
            if (retirement is SessionRetirement.Unknown) {
                closeAdmissionState()
                true
            } else {
                false
            }
        }
        recordCleanup(outcome)
        if (stop) triggerGlobalShutdown("eventfd retirement unknown")
    }
}
