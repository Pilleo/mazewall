package io.mazewall.enforcer.internal.supervisor
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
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
    socketHelpers: SocketHelperPool,
    admission: SupervisorAdmission,
    authorityRoots: List<String>,
    ownership: ControlSocketOwnership,
    nanoTime: () -> Long = System::nanoTime,
) : SeccompNotifHandler,
    Retireable {
    constructor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        engine: NativeEngine = LinuxNative.snapshot(),
        socketManager: SocketManager = RealSocketManager,
        socketHelpers: SocketHelperPool = SupervisorSocketHelpers.pool,
        admission: SupervisorAdmission = SupervisorSocketHelpers.admission,
        authorityRoots: List<String> = BypassPaths.safeBypassPaths.map { it.toString() },
    ) : this(socketFd, listenerFd, engine, socketManager, socketHelpers, admission, authorityRoots, ControlSocketOwnership.Owned)

    private val terminated = AtomicBoolean(false)
    private val replyGate = Any()
    private val exchange = JvmVerdictExchange(engine, socketFd, socketManager, ownership, nanoTime)
    private val replies = SupervisorReplyInterpreter(engine, listenerFd)
    private val routeCompletion = SupervisorRouteCompletion()
    private val authorityFactory = TraceeAuthorityWorkFactory(socketHelpers, authorityRoots, exchange, replies, routeCompletion::reportUncaught)
    private val notifications = SupervisorNotificationSession(
        admission,
        replies,
        authority = { notification, response, deadline ->
            authorityFactory.begin(notification, response, deadline)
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

/** One capacity owner per supervisor JVM, shared across all listener sessions. */
internal object SupervisorSocketHelpers {
    val admission = SupervisorAdmission()
    val pool: SocketHelperPool by lazy { SocketHelperPool(factory = SocketHelperProcess::start) }
}
