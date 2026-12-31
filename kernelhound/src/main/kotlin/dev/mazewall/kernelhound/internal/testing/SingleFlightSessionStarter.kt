package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.fd.FailureBoundary
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicReference

/** Single-flight initializer keeping daemon startup, Future waits, and joins outside lifecycleLock. */
internal class SingleFlightSessionStarter<T : Any>(
    private val lifecycleLock: Any,
    private val lifecycleGate: RuntimeLifecycleGate,
    private val sessionRef: AtomicReference<T?>,
    private val onDiscard: (T) -> Unit,
) {
    private var startupFuture: CompletableFuture<T>? = null

    internal sealed interface ShutdownAttempt<out T : Any> {
        data object NotStarted : ShutdownAttempt<Nothing>

        class Started<T : Any>(
            val session: T?,
        ) : ShutdownAttempt<T>
    }

    fun beginShutdown(): T? =
        when (val attempt = beginShutdownIfStarted()) {
            ShutdownAttempt.NotStarted -> {
                lifecycleGate.markShutdown(hadSession = false)
                null
            }
            is ShutdownAttempt.Started -> attempt.session
        }

    fun beginShutdownIfStarted(): ShutdownAttempt<T> =
        synchronized(lifecycleLock) {
            val existing = sessionRef.getAndSet(null)
            val hadSession = existing != null || startupFuture != null
            if (!hadSession) {
                ShutdownAttempt.NotStarted
            } else {
                lifecycleGate.markShutdown(hadSession = true)
                startupFuture = null
                ShutdownAttempt.Started(existing)
            }
        }

    fun ensureStarted(factory: () -> T): T {
        val existingSession = sessionRef.get()
        if (existingSession != null) return existingSession
        val claim = claimStartup()
        return when (claim) {
            is Claim.Existing -> claim.session
            is Claim.Join -> claim.future.join()
            is Claim.Start -> runOwnedStartup(claim.future, factory)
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
            val future: CompletableFuture<T>,
        ) : Claim<T>
    }

    private fun claimStartup(): Claim<T> =
        synchronized(lifecycleLock) {
            lifecycleGate.ensureUsable()
            val live = sessionRef.get()
            if (live != null) return@synchronized Claim.Existing(live)
            val existing = startupFuture
            if (existing != null) {
                Claim.Join(existing)
            } else {
                CompletableFuture<T>().also { startupFuture = it }.let { Claim.Start(it) }
            }
        }

    private fun runOwnedStartup(
        inFlight: CompletableFuture<T>,
        factory: () -> T,
    ): T {
        val result =
            dev.mazewall.platform.fd.FailureBoundary.runCatchingAll(
                action = factory,
                onFailure = { failure ->
                    clearInFlight(inFlight)
                    inFlight.completeExceptionally(failure)
                    throw failure
                },
            )
        val discard =
            synchronized(lifecycleLock) {
                if (startupFuture === inFlight) {
                    sessionRef.set(result)
                    startupFuture = null
                    false
                } else {
                    true
                }
            }
        if (discard) {
            val err = IllegalStateException("KernelHound.shutdown() was called while the supervisor session was starting.")
            var finalFailure: Throwable = err
            try {
                finalFailure = FailureBoundary.foldFailure(err) { onDiscard(result) } ?: err
            } finally {
                inFlight.completeExceptionally(finalFailure)
            }
            throw finalFailure
        }
        inFlight.complete(result)
        return result
    }

    private fun clearInFlight(inFlight: CompletableFuture<T>) {
        synchronized(lifecycleLock) {
            if (startupFuture === inFlight) startupFuture = null
        }
    }
}
