package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.platform.fd.CleanupFailures
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.CompletionException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Holds the handle so coroutine reentry resumes this receiver.
 * A top-level suspend function passes a null handle on that reentry.
 */
internal class OwnedResultAwait<R>(
    private val handle: InvocationHandle<R>,
) {
    // SUPPRESSION-RATIONALE: [cleanup-boundary] Must invoke handle.requestCancellation() before rethrowing on inactive caller and promote fatal request Error over CancellationException (preserved as primary or suppressed) via CleanupFailures.merge without mutating dispatcher thread interrupt state.
    @Suppress("TooGenericExceptionCaught", "SuspendFunSwallowedCancellation")
    suspend fun await(): R {
        val caller = currentCoroutineContext()
        try {
            return suspendCancellableCoroutine { continuation ->
                handle.result().whenComplete { value, failure ->
                    if (failure != null) {
                        continuation.resumeWithException(unwrapCompletion(failure))
                    } else {
                        continuation.resume(value)
                    }
                }
            }
        } catch (failure: Throwable) {
            if (!caller.isActive) {
                try {
                    val _ = handle.requestCancellation()
                } catch (requestFailure: Throwable) {
                    throw CleanupFailures.merge(failure, requestFailure)
                }
            }
            throw failure
        }
    }
}

internal fun unwrapCompletion(failure: Throwable): Throwable {
    var current = failure
    while (true) {
        val cause = (current as? CompletionException)?.cause ?: return current
        current = cause
    }
}
