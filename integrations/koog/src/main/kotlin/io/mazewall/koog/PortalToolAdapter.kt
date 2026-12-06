package io.mazewall.koog

import ai.koog.agents.core.tools.Tool
import ai.koog.serialization.TypeToken
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticsSource
import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.enforcer.api.execution.awaitResult
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.PreparedPortalOperation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive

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
    override suspend fun execute(args: A): R {
        validateArguments(args)
        if (!currentCoroutineContext().isActive) throw CancellationException("Cancelled before submission")
        val value = operation.submit(args).awaitResult()
        validateResult(value)
        return value
    }
}
