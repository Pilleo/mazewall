package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.OperationBinding
import dev.mazewall.enforcer.internal.execution.OwnedDomain
import dev.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import java.util.concurrent.Callable

/** Opaque fixed-policy generation prepared by its exact runtime owner. */
public class InProcessDomain internal constructor(
    internal val owner: ManagedRuntime,
    internal val resource: OwnedDomain,
    public val operationBinding: OperationBinding? = null,
) {
    public val generation: Long get() = resource.generation
    public val limits: DomainLimits get() = resource.limits

    /** Verifies this domain belongs to [expectedOwner] before invoking an action. */
    public fun requireOwner(expectedOwner: ManagedRuntime): InProcessDomain {
        require(owner === expectedOwner) { "Domain does not belong to this runtime" }
        return this
    }

    /** Executes [action] synchronously on this domain's owned platform workers. */
    public fun <T> call(action: Callable<T>): T = owner.callContained(this, action)

    /** Executes [action] synchronously on this domain's owned platform workers, wrapping checked [java.io.IOException]s. */
    public fun <T> callUnchecked(action: Callable<T>): T =
        try {
            owner.callContained(this, action)
        } catch (e: java.io.IOException) {
            throw java.io.UncheckedIOException(e)
        }

    /** Executes [action] synchronously on this domain's owned platform workers. */
    public fun run(action: Runnable) {
        owner.callContained(this) { action.run() }
    }

    /** Executes [action] synchronously on this domain's owned platform workers. */
    public fun runUnchecked(action: Runnable) {
        owner.callContained(this) { action.run() }
    }

    /** Submits [action] to this domain's owned platform workers. */
    public fun <T> submit(action: Callable<T>): InvocationHandle<T> = owner.submit(this, action)

    /** Captures declared metadata now, outside lifecycle locks and before submission/admission. */
    public fun <T> captureInvocation(
        contexts: InvocationContextBridge,
        action: Callable<T>,
    ): Callable<T> = owner.captureInvocation(this, contexts, action)

    /** Observes this exact generation without admission, validation, native probing or drain. */
    public fun diagnostics(): ExecutionDiagnostics = owner.diagnostics(this)

    public companion object {
        /** Read-only observed evidence for supported completion gates such as synchronous transactions. */
        @JvmStatic
        public fun currentInvocationEvidence(): InvocationEvidence? = RuntimeWorkerContext.invocation?.evidence()
    }
}
