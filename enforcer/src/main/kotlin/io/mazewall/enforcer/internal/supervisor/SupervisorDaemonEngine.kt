package io.mazewall.enforcer.internal.supervisor

import io.mazewall.platform.daemon.UnixListenDaemonState
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.seccomp.daemon.SeccompConnectionHooks
import io.mazewall.platform.seccomp.daemon.SeccompDaemonEngine
import io.mazewall.platform.socket.SocketManager

/** Sidecar that CONTINUEs or EPERMs live syscalls for a sandboxed JVM. Not a profiler. */
internal class SupervisorDaemonEngine(
    socketPath: String,
    private val engine: NativeEngine = LinuxNative,
    socketManager: SocketManager = io.mazewall.platform.socket.RealSocketManager,
    private val socketHelpers: SocketHelperPool = SocketHelperPool(factory = SocketHelperProcess::start),
    private val confinedBootstrap: SocketHelperProcess.ConfinedStartup? = null,
) {
    private val admission = SupervisorAdmission()
    private var confinedControl: ConfinedHelperControl? = null

    // Capture daemon roots before listener admission; helper classpaths/agents cannot widen them.
    private val authorityRoots = BypassPaths.safeBypassPaths.map { it.toString() }
    private val delegate = SeccompDaemonEngine(
        socketPath = socketPath,
        readySentinel = SupervisorDaemon.DAEMON_READY_SENTINEL,
        notifHandlerFactory = { socketFd, listenerFd ->
            SupervisorSessionHandler(
                socketFd,
                listenerFd,
                engine,
                socketManager,
                SupervisorRoutePreparation(),
                io.mazewall.ffi.memory.NativeArena::ofConfined,
                socketHelpers,
                admission,
                authorityRoots,
                ControlSocketOwnership.Borrowed,
            )
        },
        handshakeAckByte = 0xAC.toByte(),
        maxConnections = MAX_CONNECTIONS,
        engine = engine,
        socketManager = socketManager,
        hooks = SeccompConnectionHooks(
            beforeListener = confinedBootstrap?.let { { socket, deadline -> requireNotNull(confinedControl).handle(socket, deadline) } },
            liveListenerFactory = { live, socket, listener ->
                val original = live as ConfinedHelperControl.LiveAdmission
                original.attach(socket)
                val replies = SupervisorReplyInterpreter(
                    engine,
                    listener,
                    SupervisorExecRewriteExchange(engine, socket),
                    TraceeDescriptorImporter(engine),
                )
                LiveListenerHandler(listener, replies, engine, original, authorizeEffects = true)
            },
            afterConnectionClosed = confinedBootstrap?.let { { socket, outcome -> requireNotNull(confinedControl).connectionClosed(socket, outcome) } },
        ),
    )

    @JvmField
    internal val clientSockets = delegate.clientSockets

    @OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)
    internal val cleanupOutcome: io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
        get() = delegate.cleanupOutcome

    val state: UnixListenDaemonState
        get() = delegate.state

    companion object {
        private const val MAX_CONNECTIONS = 200
    }

    fun run() {
        closeHelpersAfter {
            socketHelpers.prewarm()
            confinedBootstrap?.let { startup ->
                startup.requireCommon()
                confinedControl = ConfinedHelperControl(socketHelpers, startup, engine, stopping = { delegate.isGlobalShutdown() }, retryConnection = delegate::retryConnectionCleanup)
            }
            delegate.run()
        }
    }

    internal fun handleConnection(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        delegate.handleConnection(socketFd)
    }

    @JvmName("handleNewConnection")
    internal fun handleNewConnection(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        delegate.handleNewConnection(serverFd)
    }

    internal fun processConnectionStep(
        arena: io.mazewall.ffi.memory.NativeArena,
        connection: io.mazewall.ffi.networking.SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pollFdManaged: io.mazewall.ffi.memory.ManagedSegment,
    ): io.mazewall.ffi.networking.SeccompConnection? {
        return delegate.processConnectionStep(arena, connection, socketFd, pollFdManaged)
    }

    fun triggerGlobalShutdown(source: String = "unknown") {
        closeHelpersAfter { delegate.triggerGlobalShutdown(source) }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Folds helper-pool close failures into primary action failure via CleanupFailures.merge.
    @Suppress("TooGenericExceptionCaught")
    private fun closeHelpersAfter(action: () -> Unit) {
        val failure =
            try {
                action()
                null
            } catch (thrown: Throwable) {
                thrown
            }
        val cleanup =
            try {
                socketHelpers.close()
                null
            } catch (thrown: Throwable) {
                thrown
            }
        if (cleanup != null) throw CleanupFailures.merge(failure, cleanup)
        if (failure != null) throw failure
    }
}
