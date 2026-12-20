package io.mazewall.enforcer.internal.supervisor

import io.mazewall.platform.fd.ResourceRetirement
import java.util.concurrent.CompletableFuture

/** Cleanup attempts independent owners after failure; fatal errors retain primary identity and interruption is restored on [rethrow]. */
internal class SocketCleanup(
    initial: Throwable? = null,
) {
    private val retirement = ResourceRetirement().apply { initial?.let(::record) }

    val failure: Throwable?
        get() = retirement.failure

    fun attempt(action: () -> Unit) {
        retirement.attempt(action)
    }

    fun rethrow() {
        retirement.finish()
    }

    companion object {
        /** Cleanup owns the deadline even when interrupted; restore the flag after draining. */
        fun await(
            timeoutNanos: Long,
            timeoutMessage: String = "Socket helper cleanup timed out",
            wait: (Long) -> Boolean,
        ) {
            var interrupted = Thread.interrupted()
            val deadline = System.nanoTime() + timeoutNanos
            try {
                while (true) {
                    val remaining = deadline - System.nanoTime()
                    check(remaining > 0) { timeoutMessage }
                    try {
                        check(wait(remaining)) { timeoutMessage }
                        return
                    } catch (_: InterruptedException) {
                        interrupted = true
                    }
                }
            } finally {
                if (interrupted) Thread.currentThread().interrupt()
            }
        }
    }
}

// SUPPRESSION-RATIONALE: [cleanup-boundary] CompletableFuture callbacks swallow Throwables unless caught and forwarded to reportUncaught.
@Suppress("TooGenericExceptionCaught")
internal fun <T> CompletableFuture<T>.disposeWhenComplete(
    reportUncaught: (Throwable) -> Unit,
    dispose: (T) -> Unit,
) {
    whenComplete { value, _ ->
        try {
            if (value != null) dispose(value)
        } catch (expectedDisposalFailure: Throwable) {
            reportUncaught(expectedDisposalFailure)
        }
    }
}
