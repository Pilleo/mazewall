package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.fd.FailureBoundary
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionException
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

/** Single-flight initializer keeping daemon startup, Future waits, and joins outside lifecycleLock. */
internal class SingleFlightSessionStarter<T : Any>(
    private val lifecycleLock: Any,
    private val lifecycleGate: RuntimeLifecycleGate,
    private val sessionRef: AtomicReference<T?>,
    private val onDiscard: (T) -> Unit,
) {
    private var state: SessionLifecycleState = SessionLifecycleState.Idle
    private var nextAttemptId: Long = 1L
    private var startupFuture: CompletableFuture<T>? = null
    private var shutdownFuture: CompletableFuture<Unit>? = null

    internal sealed interface ShutdownAttempt<out T : Any> {
        data object NotStarted : ShutdownAttempt<Nothing>

        data object AlreadyHandled : ShutdownAttempt<Nothing>

        class Started<T : Any>(
            val session: T?,
            val inFlightStartup: CompletableFuture<T>?,
            val doneSignal: CompletableFuture<Unit>,
        ) : ShutdownAttempt<T>
    }

    fun beginShutdown(): T? =
        when (val attempt = beginShutdownIfStarted(onlyIfStarted = false)) {
            ShutdownAttempt.NotStarted -> {
                lifecycleGate.markShutdown(hadSession = false)
                null
            }
            ShutdownAttempt.AlreadyHandled -> null
            is ShutdownAttempt.Started -> attempt.session
        }

    fun beginShutdownIfStarted(onlyIfStarted: Boolean = true): ShutdownAttempt<T> {
        val currentThreadId = Thread.currentThread().threadId()
        var waitForShutdown: CompletableFuture<Unit>? = null
        val attempt: ShutdownAttempt<T> =
            synchronized(lifecycleLock) {
                val transition = SessionLifecycleMachine.onShutdownRequested(state, currentThreadId, onlyIfStarted)
                state = transition.state
                when (val decision = transition.decision) {
                    SessionShutdownDecision.NotStarted -> ShutdownAttempt.NotStarted
                    SessionShutdownDecision.SelfThreadNoOp -> ShutdownAttempt.AlreadyHandled
                    SessionShutdownDecision.AlreadyShutdown -> ShutdownAttempt.AlreadyHandled
                    SessionShutdownDecision.AwaitInProgress -> {
                        waitForShutdown = shutdownFuture
                        ShutdownAttempt.AlreadyHandled
                    }
                    is SessionShutdownDecision.Begin -> {
                        lifecycleGate.markShutdown(hadSession = decision.hadSession)
                        val existing = sessionRef.getAndSet(null)
                        val inFlight = if (decision.awaitInFlightStartup) startupFuture else null
                        startupFuture = null
                        val done = CompletableFuture<Unit>()
                        shutdownFuture = done
                        ShutdownAttempt.Started(existing, inFlight, done)
                    }
                }
            }
        waitForShutdown?.let(::awaitShutdownCompletion)
        return attempt
    }

    fun completeShutdown(attempt: ShutdownAttempt.Started<T>) {
        synchronized(lifecycleLock) {
            state = SessionLifecycleMachine.onShutdownCompleted(state)
            shutdownFuture = null
        }
        attempt.doneSignal.complete(Unit)
    }

    fun awaitInFlightStartupQuietly(inFlight: CompletableFuture<T>?) {
        if (inFlight == null) return
        try {
            val _ = inFlight.get(STARTUP_SHUTDOWN_WAIT_SEC, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: TimeoutException) {
            // Bounded wait so shutdown never hangs permanently if a startup thread is stuck.
        } catch (_: CancellationException) {
            // Expected when startup is discarded during shutdown.
        } catch (_: ExecutionException) {
            // Expected when startup failed or was discarded during shutdown.
        } catch (_: CompletionException) {
            // Expected when startup failed or was discarded during shutdown.
        }
    }

    fun ensureStarted(factory: () -> T): T {
        val existingSession = sessionRef.get()
        if (existingSession != null) return existingSession
        return when (val claim = claimStartup()) {
            is Claim.Existing -> claim.session
            is Claim.Join -> claim.future.join()
            is Claim.Start -> runOwnedStartup(claim.attemptId, claim.future, factory)
        }
    }

    private sealed interface Claim<T : Any> {
        class Existing<T : Any>(
            val session: T,
        ) : Claim<T>

        class Join<T : Any>(
            val future: CompletableFuture<T>,
        ) : Claim<T>

        class Start<T : Any>(
            val attemptId: Long,
            val future: CompletableFuture<T>,
        ) : Claim<T>
    }

    private fun claimStartup(): Claim<T> =
        synchronized(lifecycleLock) {
            lifecycleGate.ensureUsable()
            val live = sessionRef.get()
            if (live != null) return@synchronized Claim.Existing(live)
            val attemptId = nextAttemptId
            val transition = SessionLifecycleMachine.onStartRequested(state, Thread.currentThread().threadId(), attemptId)
            when (val decision = transition.decision) {
                is SessionStartDecision.Launch -> {
                    nextAttemptId++
                    state = transition.state
                    CompletableFuture<T>().also { startupFuture = it }.let { Claim.Start(decision.attemptId, it) }
                }
                is SessionStartDecision.Join -> {
                    val existing = requireNotNull(startupFuture) { "Starting state missing startupFuture" }
                    Claim.Join(existing)
                }
                SessionStartDecision.UseExisting -> {
                    val currentLive = checkNotNull(sessionRef.get()) { "Running state missing sessionRef" }
                    Claim.Existing(currentLive)
                }
                is SessionStartDecision.Rejected -> error(decision.reason)
            }
        }

    private fun runOwnedStartup(
        attemptId: Long,
        inFlight: CompletableFuture<T>,
        factory: () -> T,
    ): T {
        val result =
            FailureBoundary.runCatchingAll(
                action = factory,
                onFailure = { failure ->
                    clearInFlight(attemptId, inFlight)
                    inFlight.completeExceptionally(failure)
                    throw failure
                },
            )
        val decision =
            synchronized(lifecycleLock) {
                val transition = SessionLifecycleMachine.onStartupSucceeded(state, attemptId)
                state = transition.state
                if (transition.decision == SessionStartupCompleteDecision.Commit && startupFuture === inFlight) {
                    sessionRef.set(result)
                    startupFuture = null
                    SessionStartupCompleteDecision.Commit
                } else {
                    if (startupFuture === inFlight) startupFuture = null
                    SessionStartupCompleteDecision.Discard
                }
            }
        return when (decision) {
            SessionStartupCompleteDecision.Commit -> {
                inFlight.complete(result)
                result
            }
            SessionStartupCompleteDecision.Discard -> {
                val err = IllegalStateException("KernelHound.shutdown() was called while the supervisor session was starting.")
                var finalFailure: Throwable = err
                try {
                    finalFailure = FailureBoundary.foldFailure(err) { onDiscard(result) } ?: err
                } finally {
                    inFlight.completeExceptionally(finalFailure)
                }
                throw finalFailure
            }
        }
    }

    private fun clearInFlight(
        attemptId: Long,
        inFlight: CompletableFuture<T>,
    ) {
        synchronized(lifecycleLock) {
            state = SessionLifecycleMachine.onStartupFailed(state, attemptId)
            if (startupFuture === inFlight) startupFuture = null
        }
    }

    private fun awaitShutdownCompletion(done: CompletableFuture<Unit>) {
        try {
            done.get(STARTUP_SHUTDOWN_WAIT_SEC, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: TimeoutException) {
            // Bounded wait so concurrent shutdown callers never deadlock indefinitely.
        } catch (_: ExecutionException) {
            // Owning shutdown caller already observed its failure.
        } catch (_: CancellationException) {
            // Ignore cancellation on auxiliary waiter.
        }
    }

    private companion object {
        private const val STARTUP_SHUTDOWN_WAIT_SEC = 10L
    }
}
