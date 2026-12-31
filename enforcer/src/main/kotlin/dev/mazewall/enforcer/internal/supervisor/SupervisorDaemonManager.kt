package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.SupervisorDeathPolicy
import dev.mazewall.enforcer.diagnostics.requirePlatformThread
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.ChildProcessResources
import dev.mazewall.platform.process.ChildStartupTransaction
import dev.mazewall.platform.process.DaemonPtracer
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.subprocess.ParentPidfd
import java.nio.file.Path
import java.util.logging.Logger

/**
 * Context for a running Supervisor Daemon.
 */
internal data class SupervisorContext(
    val socketPath: String,
    val socketDir: Path,
    val daemonProcess: Process,
    val shutdownHook: Thread,
    val confinedBootstrap: SocketHelperProcess.ConfinedStartup? = null,
    val confinedHelper: HelperSecurityObservation.Observation? = null,
    val logTail: SupervisorLogTail = SupervisorLogTail(),
    val daemonPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>? = null,
)

/**
 * Manages the lifecycle of the shared Supervisor Daemon.
 */
internal class SupervisorDaemonManager
    @JvmOverloads
    internal constructor(
    private val engine: NativeEngine = LinuxNative.snapshot(),
    private val socketManager: SocketManager = RealSocketManager.capture(engine),
    private val processLauncher: ProcessLauncher = RealProcessLauncher,
    private val observations: HelperSecurityObservation = HelperSecurityObservation(),
    useRealShutdownWait: Boolean = processLauncher === RealProcessLauncher,
    initialDeathPolicy: SupervisorDeathPolicy = SupervisorDeathPolicy.QuarantineAndFailClosed,
    private val quarantineActive: (Throwable) -> Unit = {},
) {
    internal constructor(
        engine: NativeEngine = LinuxNative.snapshot(),
        socketManager: SocketManager = RealSocketManager.capture(engine),
        processLauncher: ProcessLauncher = RealProcessLauncher,
        observations: HelperSecurityObservation = HelperSecurityObservation(),
        useRealShutdownWait: Boolean = processLauncher === RealProcessLauncher,
        onUnexpectedExit: (exitCode: Int) -> Unit,
    ) : this(
        engine = engine,
        socketManager = socketManager,
        processLauncher = processLauncher,
        observations = observations,
        useRealShutdownWait = useRealShutdownWait,
        initialDeathPolicy = SupervisorDeathPolicy.Custom { exitCode -> onUnexpectedExit(exitCode) },
    )

    @Volatile private var deathPolicy: SupervisorDeathPolicy = initialDeathPolicy

    internal fun setDeathPolicy(policy: SupervisorDeathPolicy) {
        deathPolicy = policy
    }

    internal fun currentDeathPolicy(): SupervisorDeathPolicy = deathPolicy

    internal val isDefunct: Boolean
        get() = daemonHandle is DaemonHandle.Defunct
    private val logger = Logger.getLogger(SupervisorDaemonManager::class.java.name)
    private val daemonLock = Any()
    private val shutdownWaitMs: Long =
        if (useRealShutdownWait) SHUTDOWN_WAIT_MS else MOCK_SHUTDOWN_WAIT_MS

    private sealed interface DaemonHandle {
        data object NotStarted : DaemonHandle

        data class Running(
            val context: SupervisorContext,
            val provisioning: PoolProvisioning,
        ) : DaemonHandle

        data class Defunct(
            val context: SupervisorContext,
        ) : DaemonHandle
    }

    private sealed interface ConfinedTracking {
        val retirementViewOrNull: HelperSecurityObservation.RetirementView? get() = null

        data object Unused : ConfinedTracking

        data class Starting(
            val startup: ChildStartupTransaction,
            override val retirementViewOrNull: HelperSecurityObservation.RetirementView? = null,
            val process: Process? = null,
        ) : ConfinedTracking

        data class FailedBeforeCommit(
            val startup: ChildStartupTransaction,
            override val retirementViewOrNull: HelperSecurityObservation.RetirementView? = null,
            val process: Process? = null,
        ) : ConfinedTracking

        data class Committed(
            val originalContext: SupervisorContext,
            override val retirementViewOrNull: HelperSecurityObservation.RetirementView? = null,
        ) : ConfinedTracking
    }

    private val handleRef = java.util.concurrent.atomic
        .AtomicReference<DaemonHandle>(DaemonHandle.NotStarted)
    private var daemonHandle: DaemonHandle
        get() = handleRef.get()
        set(value) {
            handleRef.set(value)
        }

    @Volatile private var ownedResources: ChildProcessResources? = null
    private var legacyPendingStartup: ChildStartupTransaction? = null
    private var confined: ConfinedTracking = ConfinedTracking.Unused

    internal fun confinedOriginalContextForTest(): SupervisorContext? = synchronized(daemonLock) { (confined as? ConfinedTracking.Committed)?.originalContext }

    internal fun confinedRetirementViewForTest(): HelperSecurityObservation.RetirementView? = synchronized(daemonLock) { confined.retirementViewOrNull }

    internal val outputPumpThreadForTest: Thread?
        get() = ownedResources?.pump?.thread

    internal fun overrideRunningConfinedContextForTest(context: SupervisorContext) {
        synchronized(daemonLock) {
            val running = checkNotNull(daemonHandle as? DaemonHandle.Running) { "Expected running daemon handle" }
            daemonHandle = running.copy(context = context)
            confined = ConfinedTracking.Committed(context, confined.retirementViewOrNull)
        }
    }

    public companion object {
        private const val SHUTDOWN_COMMAND_BYTE = 0x53.toByte() // 'S'
        private const val SHUTDOWN_WAIT_MS = 2_000L
        private const val MOCK_SHUTDOWN_WAIT_MS = 100L
        private const val LATCH_TIMEOUT_SECONDS = 30L
        private val INSTANCE_DEFAULT = SupervisorDaemonManager(
            quarantineActive = SupervisorInstaller::quarantineAllActive,
        )

        @JvmStatic
        public fun getInstance(): SupervisorDaemonManager = INSTANCE_DEFAULT
    }

    internal fun prepareConfinedReadBootstrap(): SupervisorContext {
        requirePlatformThread()
        ContainmentChildLaunch.requireUnfiltered("SupervisorDaemon")
        return getOrSpawn(PoolProvisioning.PrestartedConfined, engine)
    }

    /**
     * Returns the existing shared daemon context or spawns a new one.
     */
    public fun getOrSpawnSharedDaemon(callerNative: NativeEngine = engine): SupervisorContext = getOrSpawn(PoolProvisioning.Legacy, callerNative)

    private sealed interface SpawnStep {
        class Ready(
            val context: SupervisorContext,
        ) : SpawnStep

        class ReportDefunct(
            val context: SupervisorContext,
            val exitCode: Int,
            val returnedContext: SupervisorContext?,
        ) : SpawnStep
    }

    private fun getOrSpawn(
        requested: PoolProvisioning,
        callerNative: NativeEngine,
    ): SupervisorContext {
        while (true) {
            val step = synchronized(daemonLock) { resolveOrSpawnLocked(requested, callerNative) }
            when (step) {
                is SpawnStep.Ready -> return step.context
                is SpawnStep.ReportDefunct -> {
                    reportUnexpectedExit(step.context, step.exitCode)
                    step.returnedContext?.let { return it }
                }
            }
        }
    }

    private fun resolveOrSpawnLocked(
        requested: PoolProvisioning,
        callerNative: NativeEngine,
    ): SpawnStep {
        val confinedAttempted = confined !== ConfinedTracking.Unused
        check(!confinedAttempted || requested == PoolProvisioning.PrestartedConfined) { "Confined daemon cannot switch to legacy mode" }
        val existing = checkExistingDaemonLocked(requested, callerNative)
        if (existing != null) return existing
        if (requested == PoolProvisioning.PrestartedConfined) {
            check(!confinedAttempted) { "Confined daemon startup is spent; no replacement is permitted" }
        }
        val spawned = spawnDaemon(requested)
        return if (!spawned.daemonProcess.isAlive && markDefunctIfRunning(spawned)) {
            SpawnStep.ReportDefunct(spawned, spawned.daemonProcess.exitValue(), spawned)
        } else {
            SpawnStep.Ready(spawned)
        }
    }

    private fun checkExistingDaemonLocked(
        requested: PoolProvisioning,
        callerNative: NativeEngine,
    ): SpawnStep? {
        when (val handle = daemonHandle) {
            is DaemonHandle.Running -> {
                check(requested == handle.provisioning) { "Supervisor daemon mode differs from requested bootstrap" }
                if (handle.context.daemonProcess.isAlive) {
                    DaemonPtracer.authorize(callerNative, handle.context.daemonProcess)
                    return SpawnStep.Ready(handle.context)
                }
                if (markDefunctIfRunning(handle.context)) {
                    return SpawnStep.ReportDefunct(handle.context, handle.context.daemonProcess.exitValue(), null)
                }
                cleanupDaemon(handle.context)
            }
            is DaemonHandle.Defunct -> cleanupDaemon(handle.context)
            DaemonHandle.NotStarted -> retirePendingResources()
        }
        return null
    }

    /**
     * Stops the shared daemon and cleans up resources.
     */
    public fun stop() {
        synchronized(daemonLock) {
            when (val handle = daemonHandle) {
                is DaemonHandle.Running -> cleanupDaemon(handle.context)
                is DaemonHandle.Defunct -> cleanupDaemon(handle.context)
                DaemonHandle.NotStarted -> retirePendingResources()
            }
            daemonHandle = DaemonHandle.NotStarted
        }
    }

    internal fun requireConfinedHelperRetired() {
        synchronized(daemonLock) {
            check(daemonHandle == DaemonHandle.NotStarted) { "Confined daemon has not stopped" }
            val committed = checkNotNull(confined as? ConfinedTracking.Committed)
            observations.requireRetiredHelper(checkNotNull(committed.retirementViewOrNull), checkNotNull(committed.originalContext.confinedHelper))
        }
    }

    /** Marks the current daemon dead exactly once, emits diagnostics, then applies the fail-closed policy. */
    private fun markDefunct(
        context: SupervisorContext,
        exitCode: Int,
    ) {
        if (!markDefunctIfRunning(context)) return
        reportUnexpectedExit(context, exitCode)
    }

    private fun markDefunctIfRunning(context: SupervisorContext): Boolean {
        val current = daemonHandle
        if (current !is DaemonHandle.Running || current.context.daemonProcess != context.daemonProcess) return false
        return handleRef.compareAndSet(current, DaemonHandle.Defunct(context))
    }

    private fun reportUnexpectedExit(
        context: SupervisorContext,
        exitCode: Int,
    ) {
        logger.severe("SupervisorDaemon (PID=${context.daemonProcess.pid()}) exited unexpectedly with exit code $exitCode!")
        logger.severe("Last daemon log lines:")
        val reportLines = context.logTail.reportLines()
        reportLines.forEach { line -> logger.severe("[SUPERVISOR-DAEMON-CRASH-LOG] $line") }
        dev.mazewall.enforcer.diagnostics.MazewallEvents.emit(
            dev.mazewall.enforcer.diagnostics.MazewallEvents.DaemonExited(
                pid = context.daemonProcess.pid(),
                exitCode = exitCode,
                lastLogLines = reportLines,
            ),
        )
        val cause = IllegalStateException(
            "SupervisorDaemon (PID=${context.daemonProcess.pid()}) exited unexpectedly with exit code $exitCode; active supervised installations quarantined",
        )
        quarantineActive(cause)
        when (val policy = deathPolicy) {
            SupervisorDeathPolicy.QuarantineAndFailClosed -> Unit
            is SupervisorDeathPolicy.HaltJvm -> Runtime.getRuntime().halt(policy.exitCode)
            is SupervisorDeathPolicy.Custom -> policy.handler.accept(exitCode)
        }
    }

    private fun cleanupDaemon(context: SupervisorContext) {
        val resources = if (confined !== ConfinedTracking.Unused) {
            checkNotNull(ownedResources)
        } else {
            ownedResources
        }
        val process = context.daemonProcess
        if (resources != null) {
            check(resources.process === process) { "Daemon resource ownership mismatch" }
            daemonHandle = DaemonHandle.NotStarted
        }
        val cleanup = ResourceRetirement()
        cleanup.attempt { DaemonPtracer.retire(engine, process) }
        cleanup.attempt {
            context.daemonPidfd?.let { if (it.isLiveForIo()) it.close(engine.fileSystem) }
        }
        if (resources != null) {
            cleanup.attempt {
                if (process.isAlive) triggerDaemonShutdown(context.socketPath, process)
            }
            cleanup.attempt {
                resources.retire()
                ownedResources = null
            }
        }
        cleanup.finish()
    }

    private fun retirePendingResources() {
        when (val current = confined) {
            is ConfinedTracking.Starting -> current.startup.retire()
            is ConfinedTracking.FailedBeforeCommit -> current.startup.retire()
            ConfinedTracking.Unused, is ConfinedTracking.Committed -> Unit
        }
        legacyPendingStartup?.retire()
        legacyPendingStartup = null
        ownedResources?.retire()
        ownedResources = null
    }

    private fun spawnDaemon(requested: PoolProvisioning): SupervisorContext {
        ContainmentChildLaunch.requireUnfiltered("SupervisorDaemon")
        val startup = when (requested) {
            PoolProvisioning.Legacy -> ChildStartupTransaction(processLauncher, "mazewall-supervisor-", "supervisor.sock")
            PoolProvisioning.PrestartedConfined -> ChildStartupTransaction.confined(processLauncher, "mazewall-supervisor-", "supervisor.sock")
        }
        val context = when (requested) {
            PoolProvisioning.Legacy -> {
                legacyPendingStartup = startup
                startup.runStartup { startDaemon(it, requested) }.also { legacyPendingStartup = null }
            }
            PoolProvisioning.PrestartedConfined -> {
                confined = ConfinedTracking.Starting(startup)
                runConfinedStartup(startup, requested)
            }
        }
        return context
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Retires uncommitted confined ptracer bookkeeping on any startup Throwable before rethrowing.
    private fun runConfinedStartup(
        startup: ChildStartupTransaction,
        requested: PoolProvisioning,
    ): SupervisorContext =
        try {
            startup.runStartup { startDaemon(it, requested) }
        } catch (failure: Throwable) {
            val starting = confined as? ConfinedTracking.Starting
            if (starting != null) {
                confined = ConfinedTracking.FailedBeforeCommit(starting.startup, starting.retirementViewOrNull, starting.process)
                val process = starting.process
                if (process != null) retireFailedStartupPtracer(process, failure) else throw failure
            } else {
                throw failure
            }
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Isolates ptracer-retire and addSuppressed metadata Throwables while keeping fatal Error precedence.
    private fun retireFailedStartupPtracer(process: Process, startupFailure: Throwable): Nothing {
        val bookkeepingFailure = retirePtracerCapturingError(engine, process)
        val selected =
            if (bookkeepingFailure == null) {
                startupFailure
            } else {
                val originalFatal = (startupFailure as? Error) ?: (bookkeepingFailure as? Error)
                try {
                    CleanupFailures.merge(startupFailure, bookkeepingFailure)
                } catch (metadataFailure: Error) {
                    throw (originalFatal ?: metadataFailure)
                } catch (_: Exception) {
                    originalFatal ?: startupFailure
                }
            }
        throw selected
    }

    private fun daemonLaunchSpec(
        socketPath: String,
        requested: PoolProvisioning,
    ): JvmChildSpec {
        val enforcerModule =
            SupervisorDaemon::class.java.module
                .takeIf { it.isNamed }
                ?.name
        val modulePath = if (enforcerModule != null) System.getProperty("jdk.module.path") else null
        return JvmChildSpec(
            mainClass = SupervisorDaemon::class.java.name,
            mainArgs = when (requested) {
                PoolProvisioning.Legacy -> listOf(socketPath)
                PoolProvisioning.PrestartedConfined -> listOf(socketPath, "--confined-read-v1")
            },
            maxHeap = "64m",
            javaAgents = JavaAgentSelection.JacocoOnly,
            classpath = null,
            modulePath = modulePath
                ?.split(java.io.File.pathSeparator)
                ?.filter(String::isNotBlank)
                ?.map(java.nio.file.Path::of)
                .orEmpty(),
            nativeAccessModules = if (enforcerModule != null) listOf("dev.mazewall.platform") else emptyList(),
            mainModule = enforcerModule,
            extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS + SupervisorPrewarmBudget.childArguments(System.getProperty(SupervisorPrewarmBudget.PROPERTY)),
        )
    }

    private fun startDaemon(
        startup: ChildStartupTransaction,
        requested: PoolProvisioning,
    ): SupervisorContext {
        val endpoint = startup.endpoint
        val socketDir = endpoint.dir
        val socketPath = endpoint.path

        val spec = daemonLaunchSpec(socketPath, requested)
        val pbArgs = JvmChildProcess.commandLine(spec)
        logger.info("Spawning SupervisorDaemon: ${pbArgs.joinToString(" ")}")

        val parent = when (requested) {
            PoolProvisioning.Legacy -> null
            PoolProvisioning.PrestartedConfined -> {
                val pid = Pid(ProcessHandle.current().pid().toInt())
                val bootstrap = observeConfined(pid, Tid(pid.value))
                observeConfined(pid, engine.process.gettid()).also {
                    check(it.identity == bootstrap.identity) { "Daemon spawning process changed" }
                    it.requireLineage(bootstrap, HelperSecurityObservation.Lineage.Bootstrap)
                }
            }
        }
        val retirementView = parent?.let { observations.captureRetirementView(it) }
        if (retirementView != null) {
            val starting = checkNotNull(confined as? ConfinedTracking.Starting)
            confined = starting.copy(retirementViewOrNull = retirementView)
        }
        val daemonProcess = startup.start(spec)
        if (requested == PoolProvisioning.PrestartedConfined) {
            val starting = checkNotNull(confined as? ConfinedTracking.Starting)
            confined = starting.copy(process = daemonProcess)
        }
        val confinedBootstrap = parent?.let {
            val pid = Pid(Math.toIntExact(daemonProcess.pid()))
            SocketHelperProcess.ConfinedStartup(it, observeConfined(pid, Tid(pid.value))).also(SocketHelperProcess.ConfinedStartup::requireCommon)
        }
        val daemonPidfd = acquireDaemonPidfd(requested, daemonProcess)
        return ResourceRetirement.runWithRollback(
            action = {
                DaemonPtracer.authorize(engine, daemonProcess)

                val logTail = SupervisorLogTail()
                startup.startBoundedOutputPump(
                    sentinel = SupervisorDaemon.DAEMON_READY_SENTINEL,
                    maxLineChars = SupervisorLogTail.MAX_LINE_CHARS,
                    onLine = { line ->
                        logTail.record(line)
                        System.err.println("[SUPERVISOR-DAEMON] $line")
                        System.err.flush()
                    },
                    onOversizedLine = logTail::recordOversizedLine,
                    threadName = "supervisor-daemon-output",
                    onStreamClosed = { observeDaemonExit(daemonProcess) },
                )

                startup.registerShutdownHook()
                startup.awaitReady(LATCH_TIMEOUT_SECONDS)
                verifyConfinedReadiness(confinedBootstrap, daemonPidfd)
                val confinedHelper = confinedBootstrap?.let { observations.observeOnlyChild(it.child) }
                val context = SupervisorContext(socketPath, socketDir, daemonProcess, startup.shutdownHook, confinedBootstrap, confinedHelper, logTail, daemonPidfd)
                val running = DaemonHandle.Running(context, requested)
                val resources = startup.commit()
                if (requested == PoolProvisioning.PrestartedConfined) {
                    confined = ConfinedTracking.Committed(context, confined.retirementViewOrNull)
                }
                ownedResources = resources
                daemonHandle = running
                context
            },
            rollback = {
                daemonPidfd?.let { if (it.isLiveForIo()) it.close(engine.fileSystem) }
            },
        )
    }

    private fun acquireDaemonPidfd(
        requested: PoolProvisioning,
        daemonProcess: Process,
    ): FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>? =
        if (requested == PoolProvisioning.PrestartedConfined) {
            engine.process
                .pidfdOpen(Pid(Math.toIntExact(daemonProcess.pid())), 0)
                .getFdOrThrow("pidfd_open(daemon=${daemonProcess.pid()})", FileDescriptorRole.Pid)
        } else {
            null
        }

    private fun verifyConfinedReadiness(
        confinedBootstrap: SocketHelperProcess.ConfinedStartup?,
        daemonPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>?,
    ) {
        confinedBootstrap?.let {
            val pid = it.child.identity.pid
            val current = observeConfined(pid, Tid(pid.value))
            check(current.identity == it.child.identity) { "Daemon incarnation changed before readiness" }
            current.requireLineage(it.child, HelperSecurityObservation.Lineage.Bootstrap)
        }
        daemonPidfd?.let { check(ParentPidfd.isParentAlive(engine, it)) { "Confined daemon exited before readiness" } }
    }

    private fun observeConfined(
        pid: Pid,
        tid: Tid,
    ): HelperSecurityObservation.Observation =
        ConfinedHelperRejection.classifyObservation {
            observations.observeAncestry(pid, tid, HelperSecurityObservation.Lineage.Bootstrap)
        }

    /** EOF can precede process exit; the owned output thread remains the lifetime observer. */
    private fun observeDaemonExit(process: Process) {
        val exitCode = try {
            process.waitFor()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return
        }
        val current = daemonHandle
        if (current is DaemonHandle.Running &&
            current.context.daemonProcess === process &&
            ownedResources?.isClosed != true &&
            !process.isAlive
        ) {
            markDefunct(current.context, exitCode)
        }
    }

    /**
     * Best-effort graceful shutdown: send the shutdown command, then wait (bounded) for the daemon
     * to observe it and exit on its own before the caller escalates to destroyForcibly
     * (issue-20260823-172000). Sleep-based waiting is replaced by a liveness poll so shutdown
     * success is observable and fast daemons are not delayed by a fixed 100ms.
     */
    private fun triggerDaemonShutdown(
        socketPath: String,
        process: Process,
    ) {
        try {
            process.outputStream.close()
        } catch (expectedStreamFailure: java.io.IOException) {
            logger.log(java.util.logging.Level.FINE, "Daemon stdin could not be closed", expectedStreamFailure)
        }
        try {
            sendShutdownCommand(socketPath)
        } catch (expectedTransportFailure: java.io.IOException) {
            logger.log(java.util.logging.Level.FINE, "Daemon shutdown command could not be delivered", expectedTransportFailure)
        } catch (expectedTransportFailure: IllegalStateException) {
            logger.log(java.util.logging.Level.FINE, "Daemon shutdown command could not be delivered", expectedTransportFailure)
        } catch (expectedTransportFailure: MazewallException) {
            logger.log(java.util.logging.Level.FINE, "Daemon shutdown command could not be delivered", expectedTransportFailure)
        } catch (expectedTransportFailure: IllegalArgumentException) {
            logger.log(java.util.logging.Level.FINE, "Daemon shutdown command could not be delivered", expectedTransportFailure)
        } catch (expectedTransportFailure: SecurityException) {
            logger.log(java.util.logging.Level.FINE, "Daemon shutdown command could not be delivered", expectedTransportFailure)
        }
        awaitDaemonExit(process)
    }

    private fun sendShutdownCommand(socketPath: String) {
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val fd = socketManager.connect(socketPath)
            try {
                val command = arena.allocate(1L)
                command.writeByte(0L, SHUTDOWN_COMMAND_BYTE)
                writeCommandUntilNotInterrupted(fd, command)
            } finally {
                socketManager.close(fd)
            }
        }
    }

    private fun writeCommandUntilNotInterrupted(
        fd: dev.mazewall.platform.fd.FileDescriptor<
            dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket,
            dev.mazewall.platform.fd.FdState.Open,
            dev.mazewall.platform.fd.FdOwnership.Owned,
        >,
        command: dev.mazewall.ffi.memory.ManagedSegment,
    ) {
        do {
            val result = engine.memory.write(fd, command, 1)
        } while (result is LinuxNative.SyscallResult.Error && result.errno == dev.mazewall.ffi.NativeConstants.EINTR)
    }

    private fun awaitDaemonExit(process: Process) {
        if (shutdownWaitMs <= 0L) return
        try {
            process.waitFor(shutdownWaitMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}

private fun retirePtracerCapturingError(
    engine: NativeEngine,
    process: Process,
): Throwable? =
    dev.mazewall.platform.fd.FailureBoundary.captureThrowable { DaemonPtracer.retire(engine, process) }?.also { failure ->
        if (failure is InterruptedException) Thread.currentThread().interrupt()
    }
