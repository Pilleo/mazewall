package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.platform.fd.CleanupFailures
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
    // Request failure stays on this waiter, including Error; CancellationException is preserved directly or as suppressed.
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
                    handle.requestCancellation()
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
