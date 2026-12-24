package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.SeccompNotifications
import io.mazewall.platform.seccomp.daemon.NotificationWork
import io.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import java.util.concurrent.atomic.AtomicBoolean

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
    Retireable {
    constructor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        engine: NativeEngine = LinuxNative.snapshot(),
        socketManager: SocketManager = RealSocketManager,
        preparation: SupervisorRoutePreparation = SupervisorRoutePreparation(TraceeMemoryReader.captured(engine)),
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
            val factory = TraceeAuthorityWorkFactory(socketHelpers, roots, exchange, replies, routeCompletion::reportUncaught)
            val callback: context(NativeArena) (
                io.mazewall.platform.seccomp.SeccompNotification,
                ManagedSegment,
                Deadline,
            ) -> NotificationWork = { notification, response, deadline ->
                factory.begin(notification, response, deadline)
            }
            callback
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

    private fun recycle() {
        synchronized(replyGate) {
            if (!terminated.compareAndSet(false, true)) return
        }
        ResourceRetirement.runWithCleanup(
            action = notifications::retire,
            cleanup = { attempt(exchange::close) },
        )
    }

    override fun retire() = recycle()
}
