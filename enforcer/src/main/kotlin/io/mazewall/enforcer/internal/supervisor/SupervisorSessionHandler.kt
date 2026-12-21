package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.SeccompNotifications
import io.mazewall.platform.seccomp.daemon.NotificationWork
import io.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import java.util.concurrent.atomic.AtomicBoolean
import java.util.logging.Level
import java.util.logging.Logger

// @ref: docs/architecture/usernotif-liveness.md — USER_NOTIF ACK liveness, ID_VALID, and ADDFD lifecycle

/** Per-connection USER_NOTIF handler: issues kernel CONTINUE/EPERM/ADDFD verdicts via the nonblocking reactor path. */
internal class SupervisorSessionHandler internal constructor(
    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    engine: NativeEngine,
    socketManager: SocketManager,
    preparation: SupervisorRoutePreparation,
    socketHelpers: SocketHelperPool,
    admission: SupervisorAdmission,
    authorityRoots: List<String>?,
    ownership: ControlSocketOwnership,
) : SeccompNotifHandler,
    AutoCloseable {
    constructor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        engine: NativeEngine = LinuxNative,
        socketManager: SocketManager = RealSocketManager,
        preparation: SupervisorRoutePreparation = SupervisorRoutePreparation(),
        socketHelpers: SocketHelperPool = SupervisorSocketHelpers.pool,
        admission: SupervisorAdmission = SupervisorSocketHelpers.admission,
        authorityRoots: List<String>? = null,
    ) : this(socketFd, listenerFd, engine, socketManager, preparation, socketHelpers, admission, authorityRoots, ControlSocketOwnership.Owned)

    private val terminated = AtomicBoolean(false)
    private val replyGate = Any()
    private val exchange = JvmVerdictExchange(engine, socketFd, socketManager, ownership)
    private val descriptors = TraceeDescriptorImporter(engine)
    private val replies = SupervisorReplyInterpreter(engine, listenerFd, SupervisorExecRewriteExchange(engine, socketFd))
    private val routeCompletion = SupervisorRouteCompletion()
    private val notifications = SupervisorNotificationSession(
        admission,
        engine,
        descriptors,
        socketHelpers,
        preparation,
        exchange,
        replies,
        routeCompletion::reportUncaught,
        authorityRoots?.let { roots ->
            TraceeAuthorityWorkFactory(socketHelpers, roots, exchange, replies, routeCompletion::reportUncaught)::begin
        },
    )

    context(arena: NativeArena)
    override fun beginNotification(
        notif: ManagedSegment,
        resp: ManagedSegment,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: Deadline,
    ): NotificationWork = notifications.begin(SeccompNotifications.read(notif), resp, deadline)

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Logs close failure on supervisor control socket after closing notifications.
    @Suppress("TooGenericExceptionCaught")
    private fun recycle() {
        synchronized(replyGate) {
            if (!terminated.compareAndSet(false, true)) return
        }
        try {
            notifications.close()
        } finally {
            try {
                exchange.close()
            } catch (expectedCloseFailure: Exception) {
                logger.log(Level.WARNING, "Unable to close supervisor control socket", expectedCloseFailure)
            }
        }
    }

    override fun close() = recycle()

    private companion object {
        val logger: Logger = Logger.getLogger(SupervisorSessionHandler::class.java.name)
    }
}
