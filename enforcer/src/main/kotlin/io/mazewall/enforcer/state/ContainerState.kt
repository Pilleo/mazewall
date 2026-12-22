package io.mazewall.enforcer.state

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.SandboxedPath
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.seccomp.SeccompInstallationState

/**
 * Immutable security state of a container (process or thread).
 */
@MazewallInternal
public data class ContainerState(
    val filterDepth: Int = 0,
    val defaultAction: SeccompAction = SeccompAction.ACT_ALLOW,
    val syscallActions: Map<Syscall, SeccompAction> = emptyMap(),
    val landlockPolicy: PolicyDefinition<*>? = null,
    val engineState: SeccompInstallationState = SeccompInstallationState.Uninitialized,
    val allowsMmapExec: Boolean = true,
    val allowsNonThreadClone: Boolean = true,
    val allowsUnsafePrctl: Boolean = true,
    /** Terminal installation failure; independent of applied-policy and engine-state strength. */
    val installationEvidence: InstallationEvidence = InstallationEvidence(),
) {
    public val installationFailure: Throwable? get() = installationEvidence.failure

    public val allowedSyscalls: Set<Syscall>?
        get() =
            if (defaultAction == SeccompAction.ACT_ALLOW) {
                null
            } else {
                syscallActions.filterValues { it == SeccompAction.ACT_ALLOW }.keys
            }

    /** Returns the effective [SeccompAction] for [syscall], falling back to [defaultAction]. */
    public fun effectiveAction(syscall: Syscall): SeccompAction = syscallActions[syscall] ?: defaultAction

    /** Returns true if the given [syscall] is unconditionally allowed by this state. */
    public fun isSyscallAllowed(syscall: Syscall): Boolean = effectiveAction(syscall) == SeccompAction.ACT_ALLOW

    /**
     * Returns the effective [SeccompAction] for a given syscall number on the specified [arch].
     * This method is used for union-aware self-verification (issue-20260824-011900).
     *
     * It performs a reverse lookup by iterating through all [Syscall] enum values and finding
     * the one whose syscall number matches [nr] for the given [arch]. If found, returns the
     * corresponding action from [syscallActions] or [defaultAction]. If not found (e.g.,
     * synthetic syscall numbers), returns [defaultAction].
     */
    public fun getEffectiveAction(
        nr: Int,
        arch: Arch,
    ): SeccompAction {
        val syscall = Syscall.fromNumber(arch, nr)
        return if (syscall != null) {
            syscallActions[syscall] ?: defaultAction
        } else {
            defaultAction
        }
    }

    public fun withAppliedFilter(installedFilter: PolicyDefinition<*>): ContainerState {
        // Linux evaluates stacked seccomp filters newest-first and keeps the lowest action class
        // with strict `<`, so the incoming (most recently installed) filter wins equal-rank ties.
        val nextDefaultAction = installedFilter.defaultAction.stricter(defaultAction)
        val mergedActions = LinkedHashMap<Syscall, SeccompAction>()
        for (sys in syscallActions.keys + installedFilter.syscallActions.keys) {
            val current = effectiveAction(sys)
            val incoming = installedFilter.syscallActions[sys] ?: installedFilter.defaultAction
            mergedActions[sys] = incoming.stricter(current)
        }

        return copy(
            filterDepth = filterDepth + 1,
            syscallActions = mergedActions.toMap(),
            defaultAction = nextDefaultAction,
            allowsMmapExec = allowsMmapExec && installedFilter.allowMmapExec,
            allowsNonThreadClone = allowsNonThreadClone && installedFilter.allowNonThreadClone,
            allowsUnsafePrctl = allowsUnsafePrctl && installedFilter.allowUnsafePrctl,
        )
    }

    public fun withNewSeccompPolicy(
        toInstall: PolicyDefinition<*>,
        newBlocks: Map<Syscall, SeccompAction>,
        newDefaultAction: SeccompAction,
    ): ContainerState {
        val incomingDefault = toInstall.defaultAction.stricter(newDefaultAction)
        val incomingActions = LinkedHashMap(toInstall.syscallActions)
        for ((sys, action) in newBlocks) {
            val existing = incomingActions[sys]
            incomingActions[sys] = existing?.stricter(action) ?: action
        }
        return withAppliedFilter(
            toInstall.copy(
                defaultAction = incomingDefault,
                syscallActions = incomingActions.toMap(),
            ),
        )
    }

    public fun withLandlockPolicy(policy: PolicyDefinition<*>): ContainerState =
        copy(
        landlockPolicy = policy,
    )

    public fun withEngineState(next: SeccompInstallationState): ContainerState = copy(engineState = next)

    public fun withInstallationFailure(failure: Throwable): ContainerState = if (installationFailure == null) copy(installationEvidence = installationEvidence.copy(failure = failure)) else this

    public fun withCetProof(proof: CetThreadProof): ContainerState = copy(installationEvidence = installationEvidence.copy(cet = proof))

    public fun withRetainedInstallationEvidence(prior: InstallationEvidence): ContainerState =
        copy(installationEvidence = InstallationEvidence(prior.failure ?: installationFailure, prior.cet ?: installationEvidence.cet))

    @MazewallInternal
    public companion object {
        /**
         * Resolves the cumulative security state of the current thread,
         * merging both thread-local and global process-wide restrictions.
         *
         * Thread-Safety and Concurrency:
         * This function reads the thread-local state (`ContainmentStateRegistry.threadState`) and the
         * global process state (`ContainmentStateRegistry.processState`). Because [ContainerState] and
         * its contained collections (e.g. [syscallActions], [allowedSyscalls]) are immutable,
         * and [ContainmentStateRegistry.processState] is managed via an atomic reference, this function
         * is fully thread-safe and robust against concurrent modifications of global policies.
         *
         * However, modifying process-wide global policies concurrently while task executors
         * are active or shutting down is unsupported, as the state resolution of late-running
         * tasks may interleave with global state transitions.
         */
        public fun resolveCurrentState(): ContainerState {
            return ContainmentStateRegistry.resolveCurrentState()
        }
    }
}
