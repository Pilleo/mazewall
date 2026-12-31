package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.internal.execution.OwnedResultAwait
import dev.mazewall.enforcer.internal.execution.unwrapCompletion
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Waits for [InvocationHandle.result] and requests cancellation on the original handle.
 * Cancelling this wait does not complete [InvocationHandle.executionEnd].
 */
public suspend fun <R> InvocationHandle<R>.awaitResult(): R = OwnedResultAwait(this).await()

/** Observes physical completion. Cancelling this wait does not cancel the invocation. */
public suspend fun InvocationHandle<*>.awaitExecutionEnd(): ExecutionEnd =
    suspendCancellableCoroutine { continuation ->
        executionEnd().whenComplete { value, failure ->
            if (failure != null) {
                continuation.resumeWithException(unwrapCompletion(failure))
            } else {
                continuation.resume(value)
            }
        }
    }
