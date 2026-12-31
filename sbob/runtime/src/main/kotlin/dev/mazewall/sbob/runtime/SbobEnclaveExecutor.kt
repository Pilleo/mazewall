package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.platform.MazewallException
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.TriggerType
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
        private val threadInstaller: (Policy<PolicyScope.ThreadLocalOnly, Uncompiled>) -> Unit = DEFAULT_SECCOMP_INSTALLER,
        private val threadNamePrefix: String = "sbob-enclave-",
    ) : SbobEnclaveExecutor {
    private val threadCounter = AtomicLong(0L)
    private val readOnlyLandlockInstaller: ((SbobJvmProfile.ScopedEntrypoint) -> Unit)? =
        if (threadInstaller === DEFAULT_SECCOMP_INSTALLER) ::installThreadReadOnlyLandlock else null

    override fun <T> execute(
        entrypoint: SbobJvmProfile.ScopedEntrypoint,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        action: Callable<T>,
    ): T = executeWithInstallers(entrypoint, policy, action, readOnlyLandlockInstaller, threadInstaller)

    internal fun <T> executeWithInstallers(
        entrypoint: SbobJvmProfile.ScopedEntrypoint,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        action: Callable<T>,
        landlockInstaller: ((SbobJvmProfile.ScopedEntrypoint) -> Unit)?,
        seccompInstaller: (Policy<PolicyScope.ThreadLocalOnly, Uncompiled>) -> Unit,
        interruptJoinTimeoutMillis: Long = DEFAULT_INTERRUPT_JOIN_TIMEOUT_MILLIS,
    ): T {
        require(interruptJoinTimeoutMillis > 0L) {
            "interruptJoinTimeoutMillis must be positive (got $interruptJoinTimeoutMillis)"
        }
        val resultBoxRef = AtomicReference<ResultBox<T>?>()
        val failureRef = AtomicReference<Throwable?>()
        val worker =
            Thread
                .ofPlatform()
                .name("$threadNamePrefix${threadCounter.incrementAndGet()}")
                .daemon(true)
                .uncaughtExceptionHandler { _, error -> failureRef.set(error) }
                .unstarted {
                    // ADR-001: Landlock must be installed strictly before Seccomp on the worker thread.
                    if (landlockInstaller != null &&
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in entrypoint.deniedEffects &&
                        JvmEffect.JVM_EFFECT_FS_READ !in entrypoint.deniedEffects
                    ) {
                        landlockInstaller.invoke(entrypoint)
                    }
                    seccompInstaller(policy)
                    resultBoxRef.set(ResultBox(action.call()))
                }
        worker.start()
        try {
            worker.join()
        } catch (ex: InterruptedException) {
            worker.interrupt()
            try {
                worker.join(interruptJoinTimeoutMillis)
            } catch (_: InterruptedException) {
                // Caller interrupt status is restored immediately below.
            }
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

    private companion object {
        const val DEFAULT_INTERRUPT_JOIN_TIMEOUT_MILLIS: Long = 5_000L

        val DEFAULT_SECCOMP_INSTALLER: (Policy<PolicyScope.ThreadLocalOnly, Uncompiled>) -> Unit = { policy ->
            val _ = ContainedExecutors.installOnCurrentThread(policy).requireInstalled()
        }

        fun installThreadReadOnlyLandlock(entrypoint: SbobJvmProfile.ScopedEntrypoint) {
            try {
                val _ =
                    ProcessLockdown
                        .builder(ProcessLockdown.Preset.MAZEWALL)
                        .allowWritesOnlyUnder(SbobPolicyCompiler.w0SinkWritePaths)
                        .apply {
                            if (JvmEffect.JVM_EFFECT_PROCESS_EXEC in entrypoint.deniedEffects) denyExecute()
                            if (JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in entrypoint.deniedEffects) denyTcpBind()
                            landlockScope(ProcessLockdown.LandlockProcessScope.CALLING_THREAD_ONLY)
                        }.install()
            } catch (ex: UnsupportedKernelFeatureException) {
                failEnclaveLandlock(entrypoint.id, ex)
            } catch (ex: MazewallException) {
                failEnclaveLandlock(entrypoint.id, ex)
            } catch (ex: IllegalStateException) {
                failEnclaveLandlock(entrypoint.id, ex)
            } catch (ex: IllegalArgumentException) {
                failEnclaveLandlock(entrypoint.id, ex)
            } catch (ex: UnsupportedOperationException) {
                failEnclaveLandlock(entrypoint.id, ex)
            }
        }

        fun failEnclaveLandlock(
            entrypointId: String,
            cause: Throwable,
        ): Nothing {
            val detail = cause.message?.let { ": $it" }.orEmpty()
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Read-only Landlock unavailable for scoped enclave '$entrypointId'$detail",
                cause = cause,
            )
        }
    }
}

/**
 * Non-kernel enclave executor for `kernelMode=dry-run` and host tests that records each
 * dispatched entrypoint and its compiled thread-local policy before running `action`.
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
