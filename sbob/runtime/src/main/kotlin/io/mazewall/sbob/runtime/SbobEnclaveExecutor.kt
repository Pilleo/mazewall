package io.mazewall.sbob.runtime

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.TriggerType
import java.util.concurrent.Callable
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Recorded invocation of a [SbobJvmProfile.ScopedEntrypoint] captured by [DryRunEnclaveExecutor]. */
public data class EnclaveExecutionRecord(
    public val entrypointId: String,
    public val triggerType: TriggerType,
    public val deniedEffects: List<JvmEffect>,
    public val policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
)

/** Execution strategy for confining a declared [SbobJvmProfile.ScopedEntrypoint] during action invocation. */
public interface SbobEnclaveExecutor {
    /** Executes [action] inside the confinement boundary compiled for [entrypoint] under [policy]. */
    public fun <T> execute(
        entrypoint: SbobJvmProfile.ScopedEntrypoint,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        action: Callable<T>,
    ): T
}

/**
 * Confines each scoped entrypoint invocation on a fresh ephemeral platform thread by installing
 * the thread-local `:enforcer` Seccomp policy before invoking the action.
 *
 * Ephemeral threads are never pooled because thread-local Seccomp filters are irreversible, and
 * virtual threads are avoided so carrier threads never inherit thread-local kernel confinement.
 */
public class ContainedThreadEnclaveExecutor
    @JvmOverloads
    public constructor(
        private val threadInstaller: (Policy<PolicyScope.ThreadLocalOnly, Uncompiled>) -> Unit = { policy ->
            ContainedExecutors.installOnCurrentThread(policy).requireInstalled()
        },
        private val threadNamePrefix: String = "sbob-enclave-",
    ) : SbobEnclaveExecutor {
    private val threadCounter = AtomicLong(0L)

    override fun <T> execute(
        entrypoint: SbobJvmProfile.ScopedEntrypoint,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        action: Callable<T>,
    ): T {
        val resultBoxRef = AtomicReference<ResultBox<T>?>()
        val failureRef = AtomicReference<Throwable?>()
        val worker =
            Thread
                .ofPlatform()
                .name("$threadNamePrefix${threadCounter.incrementAndGet()}")
                .daemon(true)
                .uncaughtExceptionHandler { _, error -> failureRef.set(error) }
                .unstarted {
                    threadInstaller(policy)
                    resultBoxRef.set(ResultBox(action.call()))
                }
        worker.start()
        try {
            worker.join()
        } catch (ex: InterruptedException) {
            Thread.currentThread().interrupt()
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Interrupted waiting for scoped enclave '${entrypoint.id}': ${ex.message.orEmpty()}",
                cause = ex,
            )
        }
        failureRef.get()?.let { error -> throw error }
        return checkNotNull(resultBoxRef.get()) {
            "Scoped enclave '${entrypoint.id}' completed without returning a result or failure"
        }.value
    }

    private class ResultBox<T>(
        val value: T,
    )
}

/**
 * Non-kernel enclave executor for `kernelMode=dry-run` and host tests that records each
 * dispatched entrypoint and its compiled thread-local policy before running [action].
 */
public class DryRunEnclaveExecutor : SbobEnclaveExecutor {
    private val records = CopyOnWriteArrayList<EnclaveExecutionRecord>()

    /** Returns an immutable snapshot of recorded enclave dispatches in invocation order. */
    public fun recordedExecutions(): List<EnclaveExecutionRecord> = records.toList()

    override fun <T> execute(
        entrypoint: SbobJvmProfile.ScopedEntrypoint,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        action: Callable<T>,
    ): T {
        records.add(
            EnclaveExecutionRecord(
                entrypointId = entrypoint.id,
                triggerType = entrypoint.triggerType,
                deniedEffects = entrypoint.deniedEffects.toList(),
                policy = policy,
            ),
        )
        return action.call()
    }
}

/**
 * Pre-compiles every declared [SbobJvmProfile.ScopedEntrypoint] in a verified [SbobJvmProfile]
 * and dispatches executions strictly for declared entrypoint IDs, failing closed otherwise.
 */
public class SbobEnclaveRunner
    @JvmOverloads
    public constructor(
        public val profile: SbobJvmProfile,
        private val executor: SbobEnclaveExecutor = ContainedThreadEnclaveExecutor(),
        private val preExecutionCheck: () -> Unit = {},
    ) {
    private val compiledEntrypoints: Map<String, Pair<SbobJvmProfile.ScopedEntrypoint, Policy<PolicyScope.ThreadLocalOnly, Uncompiled>>> =
        profile.scopedEntrypoints.associate { entrypoint ->
            entrypoint.id to (entrypoint to SbobPolicyCompiler.compileScopedEntrypointPolicy(profile, entrypoint))
        }

    /** Returns the set of all statically declared scoped entrypoint IDs permitted for dispatch. */
    public fun declaredEntrypointIds(): Set<String> = compiledEntrypoints.keys

    /** Returns the precompiled thread-local `:enforcer` policy for [entrypointId], failing closed if undeclared. */
    public fun policyFor(entrypointId: String): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = requireDeclared(entrypointId).second

    /** Executes [action] inside the confinement enclave for declared [entrypointId]. */
    public fun <T> execute(
        entrypointId: String,
        action: Callable<T>,
    ): T {
        preExecutionCheck()
        val (entrypoint, policy) = requireDeclared(entrypointId)
        return executor.execute(entrypoint, policy, action)
    }

    private fun requireDeclared(entrypointId: String): Pair<SbobJvmProfile.ScopedEntrypoint, Policy<PolicyScope.ThreadLocalOnly, Uncompiled>> =
        compiledEntrypoints[entrypointId]
            ?: throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Refusing dispatch for undeclared SBoB scoped entrypoint '$entrypointId'",
            )
}
