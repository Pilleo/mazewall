package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.networking.UnixPeerCredentials
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.seccomp.daemon.DaemonLivenessConfig
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.seccomp.daemon.SeccompDaemonMainShell
import dev.mazewall.platform.subprocess.ParentPidfd
import java.io.IOException

internal interface DaemonRunner {
    fun runDaemon(args: Array<String>)
}

internal class RealDaemonRunner(
    private val exitFn: (Int) -> Unit = { kotlin.system.exitProcess(it) },
    // SUPPRESSION-RATIONALE: [host-boundary] Non-owning default reader over daemon stdin; closing it would close System.in.
    @Suppress("MissingUseCall")
    private val stdinReader: java.io.Reader = System.`in`.reader(),
    private val engineFactory: ((String) -> ProfilerDaemonEngine)? = null,
    private val registerShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::addShutdownHook,
    private val removeShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::removeShutdownHook,
) : DaemonRunner {
    override fun runDaemon(args: Array<String>) {
        when {
            args.isEmpty() -> {
                System.err.println("Usage: ProfilerDaemon <socket_path>")
                exitFn(1)
            }
            engineFactory != null -> runConfiguredEngine(engineFactory(args[0]))
            else -> runProductionDaemon(args, args[0])
        }
    }

    private fun runProductionDaemon(
        args: Array<String>,
        socketPath: String,
    ) {
        SeccompDaemonMainShell.run(
            args = args,
            onExit = exitFn,
            execute = { _, _ ->
                val native = LinuxNative.snapshot()
                val pinnedParent = ParentPidfd.pinCurrentParent(native)
                try {
                    runConfiguredEngine(createProductionEngine(socketPath, native, pinnedParent))
                } finally {
                    pinnedParent.close(native)
                }
            },
        )
    }

    private fun createProductionEngine(
        socketPath: String,
        native: NativeEngine,
        pinnedParent: ParentPidfd.PinnedParent,
    ): ProfilerDaemonEngine {
        val parentPidInt = pinnedParent.pid
        val parentPid = parentPidInt.toLong()
        val parentPgid =
            native.process
                .getpgid(parentPidInt)
                .getOrThrow("getpgid(parent=$parentPidInt)")
                .toInt()
        return ProfilerDaemonEngine(
            socketPath = socketPath,
            prewarmPreparation = true,
            peerAuthenticator = { socket -> UnixPeerCredentials.verifyPeer(native, socket, parentPid) },
            beforeReady = {
                dev.mazewall.seccomp.DaemonSecurityAttestation.lockAndInstall(
                    engine = native,
                    arch =
                        dev.mazewall.platform.syscall.Arch
                            .current(),
                    role = dev.mazewall.seccomp.UserNotifDaemonRole.ProfilerDaemon,
                    hostTargetPid = parentPidInt,
                    hostTargetPgid = parentPgid,
                )
            },
            liveness = DaemonLivenessConfig(parentPidfd = pinnedParent.pidfd, enableEventfdWakeup = true),
        )
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Daemon main boundary must fail closed on any uncaught startup/run error.
    @Suppress("TooGenericExceptionCaught")
    private fun runConfiguredEngine(engine: ProfilerDaemonEngine) {
        val hook = Thread { engine.triggerGlobalShutdown("JVM Shutdown Hook") }
        registerShutdownHook(hook)

        Thread {
            try {
                while (stdinReader.read() != -1) {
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

        val exitCode =
            try {
                engine.run()
                evaluateCleanupOutcome(engine.cleanupOutcome)
            } catch (e: InterruptedException) {
                System.err.println("[DAEMON] Main loop interrupted: ${e.message ?: e.javaClass.simpleName}")
                Thread.currentThread().interrupt()
                1
            } catch (e: java.nio.channels.ClosedByInterruptException) {
                System.err.println("[DAEMON] Main loop channel closed by interrupt: ${e.message ?: e.javaClass.simpleName}")
                Thread.currentThread().interrupt()
                1
            } catch (fatalFailure: Error) {
                System.err.println("[DAEMON] Fatal error in ProfilerDaemon: ${fatalFailure.message ?: fatalFailure.javaClass.simpleName}")
                throw fatalFailure
            } catch (fatalFailure: Exception) {
                System.err.println("[DAEMON] Fatal error in ProfilerDaemon: ${fatalFailure.message ?: fatalFailure.javaClass.simpleName}")
                1
            } finally {
                unregisterShutdownHook(hook, removeShutdownHook)
            }
        if (exitCode != 0) exitFn(exitCode)
    }

    private fun evaluateCleanupOutcome(outcome: SeccompCleanupOutcome): Int =
        when (outcome) {
            SeccompCleanupOutcome.Complete -> 0
            is SeccompCleanupOutcome.Incomplete -> {
                System.err.println(
                    "[DAEMON] Incomplete cleanup: ${outcome.failures.size} failure(s), " +
                        "${outcome.retryableOwnership.size} unretired descriptor(s)",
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
        } catch (_: IllegalStateException) {
            // Shutdown already in progress; JVM is running the hook.
        }
    }
}
