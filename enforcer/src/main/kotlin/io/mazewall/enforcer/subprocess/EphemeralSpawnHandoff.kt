package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.atomic.AtomicReference

internal sealed interface SpawnOutcome<out T> {
    data class Completed<T>(
        val value: T,
    ) : SpawnOutcome<T>

    data class Failed(
        val failure: Exception,
    ) : SpawnOutcome<Nothing>
}

internal data class EphemeralSpawnResult<T>(
    val outcome: SpawnOutcome<T>,
    val spawnerThread: Thread,
)

/** Shared Loom-safe ephemeral platform-thread handoff and abandonment cleanup for subprocess launchers. */
internal object EphemeralSpawnHandoff {
    private sealed interface HandoffState<out T> {
        data object Pending : HandoffState<Nothing>

        data object CallerAbandoned : HandoffState<Nothing>

        data class Completed<T>(
            val outcome: SpawnOutcome<T>,
        ) : HandoffState<T>

        data object Consumed : HandoffState<Nothing>
    }

    init {
        val names =
            listOf(
                HandoffState.Pending::class.java.name,
                HandoffState.CallerAbandoned::class.java.name,
                HandoffState.Completed::class.java.name,
                HandoffState.Consumed::class.java.name,
                SpawnOutcome.Completed::class.java.name,
                SpawnOutcome.Failed::class.java.name,
                EphemeralSpawnResult::class.java.name,
            )
        for (name in names) {
            Class.forName(name)
        }
    }

    fun <T> runAndAwait(
        threadName: String,
        poller: SubprocessEpollPoller,
        interruptMessage: String,
        executionFailurePrefix: String,
        execute: (isAbandoned: () -> Boolean) -> T,
        onExecutionFailureCleanup: () -> Unit,
        cleanupAbandoned: (SpawnOutcome<T>?) -> Unit,
    ): EphemeralSpawnResult<T> {
        val future = CompletableFuture<SpawnOutcome<T>>()
        val handoff = AtomicReference<HandoffState<T>>(HandoffState.Pending)

        val spawnerThread =
            Thread
                .ofPlatform()
                .name(threadName)
                .daemon(true)
                .uncaughtExceptionHandler { _, error ->
                    poller.enqueueUnrestrictedTask { future.completeExceptionally(error) }
                }.start {
                    var outcome: SpawnOutcome<T>? = null
                    try {
                        outcome = SpawnOutcome.Completed(execute { handoff.get() === HandoffState.CallerAbandoned })
                    } catch (failure: IOException) {
                        outcome = SpawnOutcome.Failed(failure)
                    } catch (failure: ContainmentChildLaunch.Refused) {
                        outcome = SpawnOutcome.Failed(failure)
                    } catch (failure: UnsupportedKernelFeatureException) {
                        outcome = SpawnOutcome.Failed(failure)
                    } catch (failure: IllegalStateException) {
                        outcome = SpawnOutcome.Failed(failure)
                    } catch (failure: IllegalArgumentException) {
                        outcome = SpawnOutcome.Failed(failure)
                    } catch (failure: UnsupportedOperationException) {
                        outcome = SpawnOutcome.Failed(failure)
                    } finally {
                        completeHandoff(poller, future, handoff, outcome, cleanupAbandoned)
                    }
                }

        val outcome =
            try {
                future.get()
            } catch (interrupted: InterruptedException) {
                handleCallerInterruption(handoff, interrupted, interruptMessage, cleanupAbandoned)
            } catch (execution: ExecutionException) {
                onExecutionFailureCleanup()
                throw IOException("$executionFailurePrefix: ${execution.message ?: execution.javaClass.simpleName}", execution)
            }
        return EphemeralSpawnResult(outcome, spawnerThread)
    }

    private fun <T> completeHandoff(
        poller: SubprocessEpollPoller,
        future: CompletableFuture<SpawnOutcome<T>>,
        handoff: AtomicReference<HandoffState<T>>,
        outcome: SpawnOutcome<T>?,
        cleanupAbandoned: (SpawnOutcome<T>?) -> Unit,
    ) {
        if (outcome != null) {
            deliverOutcome(poller, future, handoff, outcome, cleanupAbandoned)
            return
        }
        if (handoff.compareAndSet(HandoffState.CallerAbandoned, HandoffState.Consumed)) {
            poller.enqueueUnrestrictedTask { cleanupAbandoned(null) }
        }
    }

    private fun <T> deliverOutcome(
        poller: SubprocessEpollPoller,
        future: CompletableFuture<SpawnOutcome<T>>,
        handoff: AtomicReference<HandoffState<T>>,
        outcome: SpawnOutcome<T>,
        cleanupAbandoned: (SpawnOutcome<T>?) -> Unit,
    ) {
        var settled = false
        while (!settled) {
            when (checkNotNull(handoff.get())) {
                HandoffState.Pending ->
                    if (handoff.compareAndSet(HandoffState.Pending, HandoffState.Completed(outcome))) {
                        poller.enqueueUnrestrictedTask { future.complete(outcome) }
                        settled = true
                    }
                HandoffState.CallerAbandoned ->
                    if (handoff.compareAndSet(HandoffState.CallerAbandoned, HandoffState.Consumed)) {
                        poller.enqueueUnrestrictedTask {
                            try {
                                cleanupAbandoned(outcome)
                            } finally {
                                future.complete(outcome)
                            }
                        }
                        settled = true
                    }
                is HandoffState.Completed, HandoffState.Consumed -> settled = true
            }
        }
    }

    private fun <T> handleCallerInterruption(
        handoff: AtomicReference<HandoffState<T>>,
        interrupted: InterruptedException,
        interruptMessage: String,
        cleanupAbandoned: (SpawnOutcome<T>?) -> Unit,
    ): Nothing {
        Thread.currentThread().interrupt()
        var settled = false
        while (!settled) {
            when (val current = checkNotNull(handoff.get())) {
                HandoffState.Pending ->
                    settled = handoff.compareAndSet(HandoffState.Pending, HandoffState.CallerAbandoned)
                is HandoffState.Completed ->
                    if (handoff.compareAndSet(current, HandoffState.Consumed)) {
                        cleanupAbandoned(current.outcome)
                        settled = true
                    }
                HandoffState.CallerAbandoned, HandoffState.Consumed -> settled = true
            }
        }
        val ioInterrupted = InterruptedIOException(interruptMessage)
        ioInterrupted.initCause(interrupted)
        throw ioInterrupted
    }
}
