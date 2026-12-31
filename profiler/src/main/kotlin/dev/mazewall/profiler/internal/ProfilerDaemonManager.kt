package dev.mazewall.profiler.internal

import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.process.ChildProcessResources
import dev.mazewall.platform.process.ChildStartupTransaction
import dev.mazewall.platform.process.DaemonPtracer
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.profiler.ffi.ProfilerNativeCommandWriter
import dev.mazewall.profiler.internal.engine.SHUTDOWN_COMMAND_BYTE
import java.nio.file.Path
import java.time.Duration
import java.util.logging.Logger

/**
 * Context for a running Profiler Daemon.
 */
internal data class DaemonContext(
    val socketPath: String,
    val socketDir: Path,
    val daemonProcess: Process,
    val shutdownHook: Thread,
    val lifetime: ProfilerDaemonLifetime = ProfilerDaemonLifetime(),
)

/**
 * Manages the lifecycle of the shared Profiler Daemon.
 */
internal class ProfilerDaemonManager(
    private val engine: NativeEngine = LinuxNative.snapshot(),
    private val socketManager: SocketManager = RealSocketManager,
    private val processLauncher: ProcessLauncher = RealProcessLauncher,
) {
    private val logger = Logger.getLogger(ProfilerDaemonManager::class.java.name)
    private val daemonLock = Any()
    private var sharedDaemonContext: DaemonContext? = null
    private var ownedResources: ChildProcessResources? = null
    private var pendingStartup: ChildStartupTransaction? = null

    companion object {
        private const val SHUTDOWN_WAIT_MS = 100L
        private const val LATCH_TIMEOUT_SECONDS = 30L
        private const val SESSION_SHUTDOWN_GRACE_SECONDS = 30L
        private val INSTANCE_DEFAULT = ProfilerDaemonManager()

        @JvmStatic
        fun getInstance(): ProfilerDaemonManager = INSTANCE_DEFAULT
    }

    /**
     * Returns the existing shared daemon context or spawns a new one.
     */
    fun getOrSpawnSharedDaemon(): DaemonContext {
        synchronized(daemonLock) {
            retirePendingStartup()
            val existing = sharedDaemonContext
            if (existing != null && existing.daemonProcess.isAlive && ownedResources?.isClosed != true) {
                DaemonPtracer.authorize(engine, existing.daemonProcess)

                return existing
            }
            existing?.let { cleanupDaemonLocked(it) }
            val newContext = spawnDaemon()
            sharedDaemonContext = newContext
            return newContext
        }
    }

    /**
     * Stops the shared daemon and cleans up resources.
     */
    fun stop() {
        synchronized(daemonLock) {
            retirePendingStartup()
            sharedDaemonContext?.let {
                cleanupDaemonLocked(it)
                sharedDaemonContext = null
            }
        }
    }

    fun cleanupDaemon(context: DaemonContext) {
        synchronized(daemonLock) {
            cleanupDaemonLocked(context)
        }
    }

    internal fun setSharedContextForTest(context: DaemonContext?) {
        synchronized(daemonLock) {
            sharedDaemonContext = context
        }
    }

    internal fun sharedContextForTest(): DaemonContext? = synchronized(daemonLock) { sharedDaemonContext }

    private fun cleanupDaemonLocked(context: DaemonContext) {
        val resources = ownedResources
        if (resources != null) {
            require(resources.process === context.daemonProcess) { "Cannot retire a daemon not owned by this manager" }
        }
        if (resources == null) {
            try {
                DaemonPtracer.retire(engine, context.daemonProcess)
            } finally {
                if (sharedDaemonContext === context) sharedDaemonContext = null
            }
            return
        }
        DaemonPtracer.retire(engine, context.daemonProcess)
        // Retain sharedDaemonContext/ownedResources if retireAfter throws so retry finishes incomplete cleanup
        // (see DaemonStartupRollbackTest.`failed dead-profiler retirement remains owned until retry succeeds`).
        resources.retireAfter {
            if (context.daemonProcess.isAlive) triggerDaemonShutdown(context.socketPath, context.daemonProcess, resources.endpoint)
        }
        if (sharedDaemonContext === context) sharedDaemonContext = null
        if (ownedResources === resources) ownedResources = null
    }

    private fun retirePendingStartup() {
        pendingStartup?.retire()
        pendingStartup = null
    }

    private fun spawnDaemon(): DaemonContext {
        val startup = ChildStartupTransaction(processLauncher, "mazewall-profiler-", "profiler.sock")
        pendingStartup = startup
        val context = startup.runStartup(::startDaemon)
        pendingStartup = null
        return context
    }

    private fun startDaemon(startup: ChildStartupTransaction): DaemonContext {
        val endpoint = startup.endpoint
        val socketDir = endpoint.dir
        val socketPath = endpoint.path

        val spec =
            JvmChildSpec(
                mainClass = dev.mazewall.profiler.internal.engine.ProfilerDaemon::class.java.name,
                mainArgs = listOf(socketPath),
                maxHeap = "64m",
                javaAgents = JavaAgentSelection.JacocoOnly,
                extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS,
            )
        val pbArgs = JvmChildProcess.commandLine(spec)
        logger.info("Spawning ProfilerDaemon: ${pbArgs.joinToString(" ")}")

        val daemonProcess = startup.start(spec)

        DaemonPtracer.authorize(engine, daemonProcess)

        startup.startOutputPump(
                sentinel = dev.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL,
                onLine = { line ->
                    // Child diagnostics may include arbitrary tracee input. Readiness is
                    // consumed by the resource owner; ordinary output exposes only a size.
                    logger.fine("Profiler daemon diagnostic received (${line.length} characters)")
                },
                threadName = "profiler-daemon-output",
            )

        val lifetime = ProfilerDaemonLifetime()
        startup.registerShutdownHook {
            check(lifetime.awaitSessions(Duration.ofSeconds(SESSION_SHUTDOWN_GRACE_SECONDS))) { "Profiler sessions did not retire before daemon shutdown deadline" }
            startup.endpoint.retire()
        }
        startup.awaitReady(LATCH_TIMEOUT_SECONDS)
        val context = DaemonContext(socketPath, socketDir, daemonProcess, startup.shutdownHook, lifetime)
        val resources = startup.commit()
        ownedResources = resources
        return context
    }

    private fun triggerDaemonShutdown(
        socketPath: String,
        process: Process,
        endpoint: PrivateUnixEndpoint,
    ) {
        try {
            val fd = socketManager.connect(socketPath)
            try {
                try {
                    endpoint.retire()
                } finally {
                    val _ = ProfilerNativeCommandWriter.writeByte(engine.memory, fd, SHUTDOWN_COMMAND_BYTE)
                }
            } finally {
                socketManager.close(fd)
            }
        } catch (_: java.io.IOException) {
            // Caller escalates via destroyForcibly().
            return
        } catch (_: IllegalStateException) {
            // Caller escalates via destroyForcibly().
            return
        } catch (_: MazewallException) {
            // Caller escalates via destroyForcibly().
            return
        }
        try {
            process.waitFor(SHUTDOWN_WAIT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}
