package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.networking.UnixPeerCredentials
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.DaemonLivenessConfig
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.seccomp.daemon.SeccompDaemonMainShell
import dev.mazewall.platform.subprocess.ParentPidfd
import java.io.IOException
import java.io.InputStream
import kotlin.system.exitProcess

/**
 * Main entry point for the Supervisor Daemon process.
 */
internal object SupervisorDaemon {
    public const val DAEMON_READY_SENTINEL: String = "MAZEWALL_SUPERVISOR_READY"
    private val logger: java.util.logging.Logger = java.util.logging.Logger
        .getLogger(SupervisorDaemon::class.java.name)

    internal fun observeConfinedBootstrap(
        parentPid: Pid,
        native: NativeEngine,
        observations: HelperSecurityObservation = HelperSecurityObservation(),
    ): SocketHelperProcess.ConfinedStartup =
        ConfinedHelperRejection.classifyObservation {
            val pid = Pid(ProcessHandle.current().pid().toInt())
            val self = observations.observeAncestry(pid, native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
            val parent = observations.observeAncestry(parentPid, Tid(parentPid.value), HelperSecurityObservation.Lineage.Bootstrap)
            SocketHelperProcess.ConfinedStartup(parent, self).also(SocketHelperProcess.ConfinedStartup::requireCommon)
        }

    internal fun provisioning(args: Array<String>): PoolProvisioning {
        require(args.size == 1 || (args.size == 2 && args[1] == "--confined-read-v1")) { "Usage: SupervisorDaemon <socket_path> [--confined-read-v1]" }
        require(args[0].isNotEmpty()) { "Supervisor socket path is empty" }
        return if (args.size == 1) PoolProvisioning.Legacy else PoolProvisioning.PrestartedConfined
    }

    @JvmStatic
    public fun main(args: Array<String>) {
        SeccompDaemonMainShell.run(
            args = args,
            execute = { cliArgs, _ ->
                try {
                    val rootLogger = java.util.logging.Logger
                        .getLogger("")
                    rootLogger.level = java.util.logging.Level.ALL
                    for (handler in rootLogger.handlers) {
                        handler.level = java.util.logging.Level.ALL
                    }
                } catch (failure: SecurityException) {
                    System.err.println("[SUPERVISOR-DAEMON] Unable to configure JUL root logger levels: ${failure.message ?: failure.javaClass.simpleName}")
                }

                val mode = provisioning(cliArgs)
                val socketPath = cliArgs[0]
                val native = LinuxNative.snapshot()
                val pinnedParent = ParentPidfd.pinCurrentParent(native)
                val exitCode =
                    try {
                        buildEngine(mode, socketPath, native, pinnedParent).retireAfter(::runEngine)
                    } finally {
                        pinnedParent.close(native)
                    }
                if (exitCode != 0) exitProcess(exitCode)
            },
        )
    }

    private fun buildEngine(
        mode: PoolProvisioning,
        socketPath: String,
        native: NativeEngine,
        pinnedParent: ParentPidfd.PinnedParent,
    ): SupervisorDaemonEngine {
        val parentPidInt = pinnedParent.pid
        val parentPid = parentPidInt.toLong()
        val liveness = DaemonLivenessConfig(parentPidfd = pinnedParent.pidfd, enableEventfdWakeup = true)
        val peerAuth: (
            dev.mazewall.platform.fd.FileDescriptor<
                dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket,
                dev.mazewall.platform.fd.FdState.Open,
                dev.mazewall.platform.fd.FdOwnership.Owned,
            >,
        ) -> Unit = { socket -> UnixPeerCredentials.verifyPeer(native, socket, parentPid) }
        val parentPgid =
            native.process
                .getpgid(parentPidInt)
                .getOrThrow("getpgid(parent=$parentPidInt)")
                .toInt()
        val lockAndInstallDaemon: () -> Unit = {
            dev.mazewall.seccomp.DaemonSecurityAttestation.lockAndInstall(
                engine = native,
                arch =
                    dev.mazewall.platform.syscall.Arch
                        .current(),
                role = dev.mazewall.seccomp.UserNotifDaemonRole.SupervisorDaemonConfined,
                hostTargetPid = parentPidInt,
                hostTargetPgid = parentPgid,
                installReadOnlyLandlock = true,
                lockNonDumpable = true,
                verifyProcTaskStatus = true,
            )
        }
        return when (mode) {
            PoolProvisioning.Legacy ->
                SupervisorDaemonEngine(
                    socketPath,
                    engine = native,
                    peerAuthenticator = peerAuth,
                    beforeReady = lockAndInstallDaemon,
                    liveness = liveness,
                )
            PoolProvisioning.PrestartedConfined -> {
                val startup = observeConfinedBootstrap(Pid(parentPidInt), native)
                SupervisorDaemonEngine(
                    socketPath,
                    engine = native,
                    socketHelpers =
                        SocketHelperPool.withRetention(mode) { retain ->
                            SocketHelperProcess.startConfined(retainOnIncompleteReap = retain)
                        },
                    confinedBootstrap = startup,
                    peerAuthenticator = peerAuth,
                    // Two-phase HelperSecurityObservation (Bootstrap pre-seal -> Sealed post-seal over mode-0444 /proc files)
                    // plus pinned daemonPidfd / ParentPidfd remove any need to read ptrace-gated ns/* or root magic symlinks.
                    onConfinedSealed = lockAndInstallDaemon,
                    liveness = liveness,
                )
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [daemon-boundary] Sidecar main boundary logs any uncaught Throwable and returns non-zero exit code fail-closed.
    internal fun runEngine(
        engine: SupervisorDaemonEngine,
        stdin: InputStream = System.`in`,
        registerShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::addShutdownHook,
        removeShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::removeShutdownHook,
    ): Int {
        val hook = Thread { engine.triggerGlobalShutdown("JVM Shutdown Hook") }
        registerShutdownHook(hook)
        startStdinMonitor(engine, stdin)
        return try {
            engine.run()
            evaluateCleanupOutcome(engine.cleanupOutcome)
        } catch (fatalFailure: Error) {
            logger.log(java.util.logging.Level.SEVERE, "[SUPERVISOR-FATAL] Fatal error in SupervisorDaemon", fatalFailure)
            throw fatalFailure
        } catch (fatalFailure: Exception) {
            logger.log(java.util.logging.Level.SEVERE, "[SUPERVISOR-FATAL] Fatal error in SupervisorDaemon", fatalFailure)
            1
        } finally {
            unregisterShutdownHook(hook, removeShutdownHook)
        }
    }

    private fun startStdinMonitor(
        engine: SupervisorDaemonEngine,
        stdin: InputStream,
    ) {
        Thread {
            try {
                while (stdin.read() != -1) {
                    // Drain stdin until parent closes its write end before initiating EOF shutdown.
                }
                engine.triggerGlobalShutdown("Stdin EOF")
            } catch (e: IOException) {
                engine.triggerGlobalShutdown("Stdin Error: ${e.message ?: e.javaClass.simpleName}")
            }
        }.apply {
            isDaemon = true
            name = "stdin-monitor"
        }.start()
    }

    private fun evaluateCleanupOutcome(outcome: SeccompCleanupOutcome): Int =
        when (outcome) {
            SeccompCleanupOutcome.Complete -> 0
            is SeccompCleanupOutcome.Incomplete -> {
                logger.severe(
                    "[SUPERVISOR-CLEANUP-INCOMPLETE] SupervisorDaemon finished with ${outcome.failures.size} " +
                        "cleanup failure(s) and ${outcome.retryableOwnership.size} unretired descriptor(s): " +
                        "${outcome.failures}",
                )
                1
            }
        }

    private fun unregisterShutdownHook(
        hook: Thread,
        removeShutdownHook: (Thread) -> Unit,
    ) {
        try {
            removeShutdownHook(hook)
        } catch (alreadyShuttingDown: IllegalStateException) {
            // Shutdown hook cannot be removed once JVM shutdown has already started.
            logger.log(java.util.logging.Level.FINE, "JVM shutdown already in progress", alreadyShuttingDown)
        }
    }
}
