package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.platform.engine.RuntimeSnapshot

internal enum class DirectClaimAction {
    CLAIM,
    ALLOCATE_LANDLOCK,
    PREPARE_LANDLOCK,
    APPLY_WORKER,
    ROLLBACK_RULESET,
    RETIRE_DOMAIN,
}

internal sealed interface DirectPermitProof

internal class DirectClaimPermit(
    private val runtime: ManagedRuntime,
    private val acquisition: LegacyAcquisition,
    private val operation: PreparedOperationResources,
    private val environment: InstallationEnvironment,
    private val abi: Int,
    private val gate: Any,
) : DirectPermitProof {
    fun matchesLocked(
        candidateRuntime: ManagedRuntime,
        candidateOperation: Any,
        action: DirectClaimAction,
    ): Boolean = Thread.holdsLock(gate) && candidateRuntime === runtime && candidateOperation === operation && acquisition.matchesDirectPermit(this, action)

    fun matches(
        candidateRuntime: ManagedRuntime,
        candidateOperation: Any,
        action: DirectClaimAction,
    ): Boolean = synchronized(gate) { matchesLocked(candidateRuntime, candidateOperation, action) }

    fun attach(
        candidateRuntime: ManagedRuntime,
        candidateOperation: PreparedOperationResources,
    ): Boolean =
        synchronized(gate) {
            matchesLocked(candidateRuntime, candidateOperation, DirectClaimAction.CLAIM) && acquisition.commitDirectClaim(this, candidateOperation)
        }

    fun matchesResources(
        candidateRuntime: ManagedRuntime,
        candidateOperation: PreparedOperationResources,
        candidateEnvironment: InstallationEnvironment,
        resources: Any,
    ): Boolean =
        synchronized(gate) {
            candidateEnvironment === environment &&
                matchesLocked(candidateRuntime, candidateOperation, DirectClaimAction.ALLOCATE_LANDLOCK) &&
                candidateOperation.matchesDirectResources(this, resources)
        }

    fun matchesClaim(
        candidateRuntime: ManagedRuntime,
        candidateOperation: PreparedOperationResources,
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
        engine: RuntimeSnapshot,
        candidateAbi: Int,
    ): Boolean =
        synchronized(gate) {
            matchesLocked(candidateRuntime, candidateOperation, DirectClaimAction.CLAIM) &&
                environment.native.engineIdentity === engine.engineIdentity &&
                abi == candidateAbi &&
                acquisition.matchesDirectBinding(binding, policy)
        }

    fun beginValidation(
        candidateRuntime: ManagedRuntime,
        candidateOperation: PreparedOperationResources,
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
        engine: RuntimeSnapshot,
        candidateAbi: Int,
    ): Boolean =
        synchronized(gate) {
            matchesClaim(candidateRuntime, candidateOperation, binding, policy, engine, candidateAbi) &&
                candidateOperation.beginDirectValidation(candidateRuntime, this, engine)
        }

    fun matchesShell(
        candidateRuntime: ManagedRuntime,
        candidateOperation: PreparedOperationResources,
        shell: Any,
        action: DirectClaimAction,
    ): Boolean = synchronized(gate) { matchesLocked(candidateRuntime, candidateOperation, action) && acquisition.matchesDirectShell(shell) }

    fun matchesCarrierRetirement(
        candidateRuntime: ManagedRuntime,
        candidateOperation: PreparedOperationResources,
        action: DirectClaimAction,
    ): Boolean =
        synchronized(gate) {
            matchesLocked(candidateRuntime, candidateOperation, action) &&
                when (action) {
                    DirectClaimAction.ROLLBACK_RULESET -> acquisition.mayRetireDirectCarrier()
                    DirectClaimAction.RETIRE_DOMAIN -> acquisition.hasDirectRulesetReceipt
                    DirectClaimAction.CLAIM, DirectClaimAction.ALLOCATE_LANDLOCK,
                    DirectClaimAction.PREPARE_LANDLOCK, DirectClaimAction.APPLY_WORKER,
                    -> false
                }
        }

    fun rulesetStored(
        candidateRuntime: ManagedRuntime,
        candidateOperation: PreparedOperationResources,
        shell: Any,
    ) {
        check(candidateRuntime === runtime && candidateOperation === operation)
        acquisition.directRulesetStored(this, shell)
    }
}

internal fun ManagedRuntime.matchesDirectPermit(
    permit: Any,
    operation: Any,
    action: DirectClaimAction,
): Boolean = permit is DirectClaimPermit && permit.matches(this, operation, action)

internal fun ManagedRuntime.matchesDirectPermitLocked(
    permit: Any,
    operation: Any,
    action: DirectClaimAction,
): Boolean = permit is DirectClaimPermit && permit.matchesLocked(this, operation, action)

internal fun ManagedRuntime.attachDirectPermit(
    permit: Any,
    operation: PreparedOperationResources,
): Boolean = permit is DirectClaimPermit && permit.attach(this, operation)

internal fun ManagedRuntime.matchesDirectResources(
    permit: Any,
    operation: PreparedOperationResources,
    environment: InstallationEnvironment,
    resources: Any,
): Boolean = permit is DirectClaimPermit && permit.matchesResources(this, operation, environment, resources)

internal fun ManagedRuntime.matchesDirectClaim(
    permit: Any,
    operation: PreparedOperationResources,
    binding: OperationBinding,
    policy: CanonicalPolicyArtifact.Worker,
    engine: RuntimeSnapshot,
    abi: Int,
): Boolean = permit is DirectClaimPermit && permit.matchesClaim(this, operation, binding, policy, engine, abi)

internal fun ManagedRuntime.beginDirectValidation(
    permit: Any,
    operation: PreparedOperationResources,
    binding: OperationBinding,
    policy: CanonicalPolicyArtifact.Worker,
    engine: RuntimeSnapshot,
    abi: Int,
): Boolean = permit is DirectClaimPermit && permit.beginValidation(this, operation, binding, policy, engine, abi)

internal fun ManagedRuntime.matchesDirectShell(
    permit: Any,
    operation: PreparedOperationResources,
    shell: Any,
    action: DirectClaimAction,
): Boolean = permit is DirectClaimPermit && permit.matchesShell(this, operation, shell, action)

internal fun ManagedRuntime.matchesDirectCarrierRetirement(
    permit: Any,
    operation: PreparedOperationResources,
    action: DirectClaimAction,
): Boolean = permit is DirectClaimPermit && permit.matchesCarrierRetirement(this, operation, action)

internal fun ManagedRuntime.directRulesetStored(
    permit: Any,
    operation: PreparedOperationResources,
    shell: Any,
) {
    check(permit is DirectClaimPermit)
    permit.rulesetStored(this, operation, shell)
}
