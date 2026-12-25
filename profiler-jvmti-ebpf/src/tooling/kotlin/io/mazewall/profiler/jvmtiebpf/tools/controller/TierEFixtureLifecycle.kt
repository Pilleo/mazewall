package io.mazewall.profiler.jvmtiebpf.tools.controller

import java.nio.file.Path

/** Owns a short fixture until creation is settled; unresolved creation cannot trigger deletion. */
public class TierEFixtureLifecycle(
    private val owner: TierEContainerRun,
    private val creationLock: Path,
    private val settle: (Process?, Path) -> Unit = { controller, lock ->
        TierEFixtureController.awaitCreationQuiescence(controller, lock)
    },
    private val extraCleanup: () -> Unit = {},
    private val retainOnFailure: Boolean = false,
    private val retainOnSuccess: Boolean = false,
) {
    public fun run(exercise: () -> Unit) {
        runScoped(start = { null }) { exercise() }
    }

    public fun run(
        start: () -> Process,
        exercise: (Process) -> Unit,
    ) {
        runScoped(start) { controller -> exercise(requireNotNull(controller)) }
    }

    private fun runScoped(
        start: () -> Process?,
        exercise: (Process?) -> Unit,
    ) {
        var controller: Process? = null
        var primary: Throwable? = null
        try {
            controller = start()
            exercise(controller)
        } catch (
            @Suppress("TooGenericExceptionCaught")
            failure: Throwable,
        ) {
            // Lifecycle boundary must settle and reclaim containers on any Throwable, including Error.
            primary = failure
        } finally {
            var interrupted = Thread.interrupted()
            val failures = mutableListOf<Throwable>()

            fun attempt(block: () -> Unit) {
                interrupted = Thread.interrupted() || interrupted
                try {
                    block()
                } catch (failure: InterruptedException) {
                    interrupted = true
                    failures += failure
                } catch (
                    @Suppress("TooGenericExceptionCaught")
                    failure: Throwable,
                ) {
                    // Preserve every cleanup Throwable without skipping subsequent lifecycle stages.
                    failures += failure
                }
            }
            try {
                var settled = false
                attempt {
                    settle(controller, creationLock)
                    settled = true
                }
                if (!settled || retainOnSuccess || (retainOnFailure && primary != null)) {
                    attempt { owner.stopForRecovery() }
                } else {
                    attempt { owner.close() }
                }
                attempt(extraCleanup)
            } finally {
                if (Thread.interrupted() || interrupted) Thread.currentThread().interrupt()
            }
            if (primary != null) {
                failures.forEach(primary::addSuppressed)
            } else if (failures.isNotEmpty()) {
                val first = failures.first()
                failures.drop(1).forEach(first::addSuppressed)
                primary = first
            }
        }
        primary?.let { throw it }
    }
}
