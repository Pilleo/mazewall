package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.PrintStream
import kotlin.system.exitProcess

/**
 * Shared entrypoint shell for out-of-process `USER_NOTIF` daemon mains
 * (`SupervisorDaemon`, `DaemonRunner`). Handles fail-closed startup, shutdown hook
 * aggregation, and clean exit status reporting.
 */
@MazewallInternal
public object SeccompDaemonMainShell {
    // SUPPRESSION-RATIONALE: [host-boundary] Process entrypoint boundary reports non-fatal failures and exits cleanly.
    @Suppress("TooGenericExceptionCaught")
    public fun run(
        args: Array<String>,
        stderr: PrintStream = System.err,
        installShutdownHook: (Runnable) -> (() -> Unit) = { _ -> {} },
        execute: (args: Array<String>, registerShutdown: (() -> Unit) -> Unit) -> Unit,
        onExit: (Int) -> Unit = ::exitProcess,
    ) {
        val shutdownHooks = mutableListOf<() -> Unit>()
        val removeShutdownHook =
            installShutdownHook(
                Runnable {
                    synchronized(shutdownHooks) { shutdownHooks.toList() }.asReversed().forEach { hook ->
                        try {
                            hook()
                        } catch (fatal: Error) {
                            throw fatal
                        } catch (failure: Exception) {
                            stderr.println("Daemon shutdown hook failed: ${failure.message ?: failure::class.java.simpleName}")
                        }
                    }
                },
            )
        try {
            execute(args) { hook ->
                synchronized(shutdownHooks) { shutdownHooks.add(hook) }
            }
        } catch (fatal: Error) {
            throw fatal
        } catch (failure: Exception) {
            stderr.println("Daemon failed: ${failure.message ?: failure::class.java.simpleName}")
            try {
                removeShutdownHook()
            } catch (_: IllegalStateException) {
                // Shutdown already in progress.
            }
            onExit(1)
        }
    }
}
