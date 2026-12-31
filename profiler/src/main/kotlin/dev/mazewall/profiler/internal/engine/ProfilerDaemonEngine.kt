package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.daemon.UnixListenDaemonState
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.seccomp.daemon.DaemonLivenessConfig
import dev.mazewall.platform.seccomp.daemon.SeccompDaemonEngine
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.ffi.NativeIoOperations
import dev.mazewall.profiler.ffi.ProfilerTransport
import dev.mazewall.profiler.ffi.RealProfilerTransport
import dev.mazewall.profiler.ffi.TransportNativeEngine

/**
 * Standalone observation daemon; structural/transport failures retain exactly-one terminal reply semantics.
 *
 * Communicates with the parent JVM via a [ProfilerTransport], sending binary [SyscallEvent]
 * structures whose memory is resolved off the reactor by [ProfilerPreparationPool].
 */
internal class ProfilerDaemonEngine internal constructor(
    socketPath: String,
    private val transport: ProfilerTransport = RealProfilerTransport,
    engine: NativeEngine = LinuxNative.snapshot(),
    socketManager: SocketManager = transport,
    private val prewarmPreparation: Boolean = false,
    connectionExecutor: java.util.concurrent.ExecutorService? = null,
    peerAuthenticator: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit)? = null,
    beforeReady: (() -> Unit)? = null,
    liveness: DaemonLivenessConfig = DaemonLivenessConfig.NONE,
) {
    constructor(socketPath: String) : this(socketPath, RealProfilerTransport)

    private val ioOps: NativeIoOperations = transport
    private val preparation = ProfilerPreparationPool()

    private val syscallMap = mutableMapOf<Int, String>()

    init {
        val arch = Arch.current()
        for (s in Syscall.entries) {
            val nr = s.numberFor(arch)
            if (nr >= 0) syscallMap[nr] = s.name
        }
    }

    private val delegate = SeccompDaemonEngine(
        socketPath = socketPath,
        readySentinel = DAEMON_READY_SENTINEL,
        notifHandlerFactory = { socketFd, listenerFd ->
            ProfilerSessionHandler(
                socketFd = socketFd,
                listenerFd = listenerFd,
                ioOps = ioOps,
                syscallMap = syscallMap,
                preparation = preparation,
                onShutdown = { source -> triggerGlobalShutdown(source) },
            )
        },
        maxConnections = MAX_CONNECTIONS,
        engine = TransportNativeEngine(transport, engine),
        socketManager = socketManager,
        raw = transport.raw,
        handshakeWriter = { fd, buffer, count -> transport.write(fd, buffer.native, count) },
        hooks = dev.mazewall.platform.seccomp.daemon
            .SeccompConnectionHooks(
                connectionAcceptor = if (transport === RealProfilerTransport) null else transport::accept,
                peerAuthenticator = peerAuthenticator,
                beforeReady =
                    beforeReady?.let { sealFn ->
                        {
                            preparation.sealNoReplenish()
                            sealFn()
                        }
                    },
                connectionExecutor = connectionExecutor,
                liveness = liveness,
            ),
    )

    @JvmField
    internal val clientSockets = delegate.clientSockets

    internal val state: UnixListenDaemonState
        get() = delegate.state

    internal val cleanupOutcome: dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
        get() = delegate.cleanupOutcome

    companion object {
        private const val MAX_CONNECTIONS = 200
    }

    fun run(block: (() -> Unit)? = null) {
        block?.invoke()
        preparation.retireAfter {
            if (prewarmPreparation) preparation.prewarm()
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

    internal fun retryCleanupForTest(): dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome = delegate.retryCleanup()

    fun triggerGlobalShutdown(source: String = "unknown") {
        delegate.triggerGlobalShutdown(source)
    }
}
