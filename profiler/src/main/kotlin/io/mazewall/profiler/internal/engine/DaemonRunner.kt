package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import java.io.IOException

internal interface DaemonRunner {
    fun runDaemon(args: Array<String>)
}

internal class RealDaemonRunner(
    private val exitFn: (Int) -> Unit = { kotlin.system.exitProcess(it) },
    // SUPPRESSION-RATIONALE: [host-boundary] Non-owning default reader over daemon stdin; closing it would close System.in.
    @Suppress("MissingUseCall")
    private val stdinReader: java.io.Reader = System.`in`.reader(),
    private val engineFactory: (String) -> ProfilerDaemonEngine = {
        val parentPid =
            ProcessHandle
                .current()
                .parent()
                .orElseThrow()
                .pid()
        val native = LinuxNative.snapshot()
        val parentPidInt = Math.toIntExact(parentPid)
        val parentPgid =
            native.process
                .getpgid(parentPidInt)
                .getOrThrow("getpgid(parent=$parentPidInt)")
                .toInt()
        ProfilerDaemonEngine(
            socketPath = it,
            prewarmPreparation = true,
            peerAuthenticator = { socket -> UnixPeerCredentials.verifyPeer(native, socket, parentPid) },
            beforeReady = {
                io.mazewall.seccomp.DaemonSecurityAttestation.lockAndInstall(
                    engine = native,
                    arch =
                        io.mazewall.platform.syscall.Arch
                            .current(),
                    role = io.mazewall.seccomp.UserNotifDaemonRole.ProfilerDaemon,
                    hostTargetPid = parentPidInt,
                    hostTargetPgid = parentPgid,
                )
            },
        )
    },
    private val registerShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::addShutdownHook,
    private val removeShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::removeShutdownHook,
) : DaemonRunner {
    // SUPPRESSION-RATIONALE: [daemon-boundary] Daemon main boundary must fail closed on any uncaught startup/run error.
    @Suppress("TooGenericExceptionCaught")
    override fun runDaemon(args: Array<String>) {
        if (args.isEmpty()) {
            System.err.println("Usage: ProfilerDaemon <socket_path>")
            exitFn(1)
            return
        }
        val socketPath = args[0]
        val engine = engineFactory(socketPath)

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
            } catch (expectedFatalFailure: Throwable) {
                System.err.println("[DAEMON] Fatal error in ProfilerDaemon: ${expectedFatalFailure.message ?: expectedFatalFailure.javaClass.simpleName}")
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
