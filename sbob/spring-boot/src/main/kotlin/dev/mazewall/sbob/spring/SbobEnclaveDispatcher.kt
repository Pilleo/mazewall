package dev.mazewall.sbob.spring

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.runtime.ContainedThreadEnclaveExecutor
import dev.mazewall.sbob.runtime.DryRunEnclaveExecutor
import dev.mazewall.sbob.runtime.SbobEnclaveExecutor
import dev.mazewall.sbob.runtime.SbobEnclaveRunner
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.spring.internal.DryRunSpringKernelBackend
import java.util.concurrent.Callable

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Spring-managed dispatcher binding declared `@Tool`, `@SbobScope`, and handler
 * `ScopedEntrypoint`s from [SbobRuntimeContext] to [SbobEnclaveRunner], enforcing Stage K1
 * completion before running enclave actions.
 */
public class SbobEnclaveDispatcher
    @JvmOverloads
    public constructor(
        private val runtimeContext: SbobRuntimeContext,
        executor: SbobEnclaveExecutor = defaultExecutorFor(runtimeContext),
        requireStageK1: Boolean = true,
    ) {
    private val activeExecutor: SbobEnclaveExecutor = executor

    private val runner =
        SbobEnclaveRunner(
            profile = runtimeContext.profile,
            executor = activeExecutor,
            preExecutionCheck = {
                if (requireStageK1 && runtimeContext.stageK1Receipt() == null) {
                    throw SbobFailureException(
                        ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                        "Stage K1 steady-state ratchet has not completed; refusing scoped enclave dispatch",
                    )
                }
            },
        )

    /** Returns the [SbobEnclaveExecutor] active on this dispatcher. */
    public fun executor(): SbobEnclaveExecutor = activeExecutor

    /** Returns all statically declared `ScopedEntrypoint` IDs available in the active profile. */
    public fun declaredEntrypointIds(): Set<String> = runner.declaredEntrypointIds()

    /** Returns the precompiled thread-local policy for [entrypointId], failing closed if undeclared. */
    public fun policyFor(entrypointId: String): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = runner.policyFor(entrypointId)

    /** Dispatches [action] inside the enclave compiled for declared [entrypointId]. */
    public fun <T> execute(
        entrypointId: String,
        action: Callable<T>,
    ): T = runner.execute(entrypointId, action)

    private companion object {
        fun defaultExecutorFor(runtimeContext: SbobRuntimeContext): SbobEnclaveExecutor =
            if (runtimeContext.backend is DryRunSpringKernelBackend) {
                DryRunEnclaveExecutor()
            } else {
                ContainedThreadEnclaveExecutor()
            }
    }
}
