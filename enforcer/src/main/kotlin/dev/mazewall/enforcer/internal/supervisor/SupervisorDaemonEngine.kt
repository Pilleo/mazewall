package dev.mazewall.enforcer.internal.supervisor
import dev.mazewall.platform.daemon.UnixListenDaemonState
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.seccomp.daemon.DaemonLivenessConfig
import dev.mazewall.platform.seccomp.daemon.SeccompConnectionHooks
import dev.mazewall.platform.seccomp.daemon.SeccompDaemonEngine
import dev.mazewall.platform.socket.SocketManager

/** Sidecar that CONTINUEs or EPERMs live syscalls for a sandboxed JVM. Not a profiler. */
internal class SupervisorDaemonEngine(
    socketPath: String,
    private val engine: NativeEngine = LinuxNative.snapshot(),
    socketManager: SocketManager = dev.mazewall.platform.socket.RealSocketManager,
    private val socketHelpers: SocketHelperPool =
        SocketHelperPool.withRetention { retain ->
            SocketHelperProcess.start(retainOnIncompleteReap = retain)
        },
    private val confinedBootstrap: SocketHelperProcess.ConfinedStartup? = null,
    connectionExecutor: java.util.concurrent.ExecutorService? = null,
    peerAuthenticator: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit)? = null,
    private val onConfinedSealed: (() -> Unit)? = null,
    beforeReady: (() -> Unit)? = null,
    private val liveness: DaemonLivenessConfig = DaemonLivenessConfig.NONE,
) : Retireable {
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
            peerAuthenticator = peerAuthenticator,
            beforeReady = beforeReady,
            beforeListener = confinedBootstrap?.let { { socket, deadline -> requireNotNull(confinedControl).handle(socket, deadline) } },
            liveListenerFactory = { live, socket, listener ->
                val original = live as ConfinedHelperControl.LiveAdmission
                original.attach(socket)
                val replies = SupervisorReplyInterpreter(engine, listener)
                LiveListenerHandler(listener, replies, engine, original, authorizeEffects = true)
            },
            afterConnectionClosed = confinedBootstrap?.let { { socket, outcome -> requireNotNull(confinedControl).connectionClosed(socket, outcome) } },
            connectionExecutor = connectionExecutor,
            liveness = liveness,
        ),
    )

    @JvmField
    internal val clientSockets = delegate.clientSockets

    @OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
    internal val cleanupOutcome: dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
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
                confinedControl =
                    ConfinedHelperControl(
                        socketHelpers,
                        startup,
                        engine,
                        stopping = { delegate.isGlobalShutdown() },
                        retryConnection = delegate::retryConnectionCleanup,
                        onSealed = onConfinedSealed,
                        ownerPidfd = liveness.parentPidfd,
                    )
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
        arena: dev.mazewall.ffi.memory.NativeArena,
        connection: dev.mazewall.ffi.networking.SeccompConnection,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pollFdManaged: dev.mazewall.ffi.memory.ManagedSegment,
    ): dev.mazewall.ffi.networking.SeccompConnection? {
        return delegate.processConnectionStep(arena, connection, socketFd, pollFdManaged)
    }

    internal fun retryCleanupForTest(): dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome = delegate.retryCleanup()

    fun triggerGlobalShutdown(source: String = "unknown") {
        closeHelpersAfter { delegate.triggerGlobalShutdown(source) }
    }

    override fun retire() {
        ResourceRetirement.runWithCleanup(
            action = delegate::close,
            cleanup = { attempt(socketHelpers::retire) },
        )
    }

    private fun closeHelpersAfter(action: () -> Unit) {
        ResourceRetirement.runWithCleanup(
            action = action,
            cleanup = {
                attempt(socketHelpers::retire)
            },
        )
    }
}
