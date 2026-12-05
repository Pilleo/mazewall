package io.mazewall.koog

import ai.koog.agents.core.tools.Tool
import ai.koog.serialization.TypeToken
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticsSource
import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.PreparedPortalOperation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.CompletionException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * A host-selected Koog tool bound to one owned Portal operation.
 *
 * Validation, codecs, mapping and coroutine result delivery execute in the host,
 * outside worker protection. Only the generated service invocation enters the
 * protected process. Cancellation requests retirement through the original handle;
 * caller cancellation is not proof of [InvocationHandle.executionEnd]. No fallback
 * or retry is performed, including after an unknown remote result.
 */
public class PortalToolAdapter<A, R>(
    private val operation: PreparedPortalOperation<A, R>,
    argsType: TypeToken,
    resultType: TypeToken,
    name: String,
    description: String,
    private val validateArguments: (A) -> Unit,
    private val validateResult: (R) -> Unit,
) : Tool<A, R>(argsType, resultType, name, description),
    ExecutionDiagnosticsSource {
    override fun operationId(): String = name

    override fun diagnostics(): ExecutionDiagnostics = operation.diagnostics()

    @OptIn(MazewallInternal::class)
    @Suppress("TooGenericExceptionCaught") // Cancellation cleanup can throw Error; deliver it to this waiter.
    override suspend fun execute(args: A): R {
        validateArguments(args)
        val caller = currentCoroutineContext()
        var submitted: InvocationHandle<R>? = null
        try {
            return suspendCancellableCoroutine { continuation ->
                if (!continuation.isActive) return@suspendCancellableCoroutine
                val handle = operation.submit(args)
                submitted = handle
                handle.result().whenComplete { value, failure ->
                    if (failure != null) {
                        continuation.resumeWithException(unwrapCompletion(failure))
                    } else {
                        val checked = runCatching {
                            validateResult(value)
                            value
                        }
                        checked.fold(continuation::resume, continuation::resumeWithException)
                    }
                }
            }
        } catch (failure: Throwable) {
            val handle = submitted
            if (handle != null && !caller.isActive) {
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

private fun unwrapCompletion(failure: Throwable): Throwable = if (failure is CompletionException && failure.cause != null) unwrapCompletion(checkNotNull(failure.cause)) else failure
