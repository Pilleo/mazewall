package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.enforcer.internal.execution.DirectClaimAction
import io.mazewall.enforcer.internal.execution.DirectClaimPermit
import io.mazewall.enforcer.internal.execution.DirectResolutionCapture
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.ffi.enforcer.internal.ImplementationArtifact
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RuntimeSnapshot
import io.mazewall.platform.fd.CleanupFailures
import java.lang.invoke.MethodType
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

/**
 * Genuine resource acquisitions and measured deployment identity, resolved before review/setup.
 * Compare identities with external trusted expectations; digests never supply review authority.
 * Successful preparation transfers cleanup to the runtime until physical retirement. Closing this
 * value afterwards does not revoke its domain. Unconsumed values must be closed by the caller.
 * O_PATH pins objects, not immutable bytes: validation detects observed changes, but cannot stop
 * concurrent sibling writes, agents/redefinition, existing descriptors or mappings.
 */
public class PreparedOperationResources private constructor(
    public val runtime: RuntimeProfile,
    internal val definition: PolicyDefinition<*>,
    private val storage: Storage,
    private val strictRecipe: Boolean,
    private val policyJson: String,
) : AutoCloseable {
    private enum class LegacyPhase { AVAILABLE, TRANSFERRED, CLOSED }

    private sealed interface Storage {
        class Legacy(
            val native: RuntimeSnapshot,
            val resources: PreparedResourceSet,
            val artifact: ImplementationArtifact,
        ) : Storage {
            var phase: LegacyPhase = LegacyPhase.AVAILABLE
            var retirementStarted: Boolean = false
        }

        class Direct(
            val owner: DirectResolutionCapture,
            val metadata: DirectResolutionCapture.Metadata,
        ) : Storage
    }

    private constructor(
        runtime: RuntimeProfile,
        definition: PolicyDefinition<*>,
        native: RuntimeSnapshot,
        resources: PreparedResourceSet,
        artifact: ImplementationArtifact,
        strictRecipe: Boolean,
        policyJson: String,
    ) : this(runtime, definition, Storage.Legacy(native, resources, artifact), strictRecipe, policyJson)

    private constructor(owner: DirectResolutionCapture, metadata: DirectResolutionCapture.Metadata) :
        this(metadata.runtime, metadata.definition, Storage.Direct(owner, metadata), metadata.strict, metadata.policyJson) {
        check(owner.permitsPublication(metadata))
    }

    internal val native: RuntimeSnapshot
        get() = when (storage) {
            is Storage.Legacy -> storage.native
            is Storage.Direct -> error("Direct result has no native alias")
        }

    internal val resources: PreparedResourceSet
        get() = when (storage) {
            is Storage.Legacy -> storage.resources
            is Storage.Direct -> error("Direct result has no resource alias")
        }

    internal fun legacyArtifactForTest(): ImplementationArtifact =
        when (storage) {
            is Storage.Legacy -> storage.artifact
            is Storage.Direct -> error("Direct result has no legacy artifact alias")
        }

    internal fun phaseNameForTest(): String =
        when (storage) {
            is Storage.Legacy -> storage.phase.name
            is Storage.Direct -> error("Direct result has no legacy phase")
        }

    private fun directOwnerOrNull(): DirectResolutionCapture? = (storage as? Storage.Direct)?.owner

    private fun requireDirectOwner(): DirectResolutionCapture =
        when (storage) {
            is Storage.Direct -> storage.owner
            is Storage.Legacy -> error("Operation resources are not backed by direct capture")
        }

    internal fun isDirectResult(): Boolean = storage is Storage.Direct

    internal fun attachDirectPermit(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
    ): Boolean = directOwnerOrNull()?.attachDirectPermit(runtime, permit, this) == true

    internal fun beginDirectValidation(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        engine: RuntimeSnapshot,
    ): Boolean = directOwnerOrNull()?.beginDirectValidation(runtime, permit, this, engine) == true

    internal fun matchesDirectResources(
        permit: DirectClaimPermit,
        resources: PreparedResourceSet,
    ): Boolean = directOwnerOrNull()?.matchesDirectResources(permit, this, resources) == true

    internal fun requireDirectSource(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        resources: PreparedResourceSet,
    ) = requireDirectOwner().requireDirectSource(runtime, permit, this, resources)

    internal fun allocateDirectLandlock(
        runtime: ManagedRuntime,
        permit: DirectClaimPermit,
        environment: io.mazewall.enforcer.api.InstallationEnvironment,
    ): io.mazewall.landlock.PreparedLandlock = requireDirectOwner().allocateDirectLandlock(runtime, permit, this, environment)

    internal fun awaitDirectValidators(action: DirectClaimAction) = requireDirectOwner().awaitDirectValidators(this, action)

    internal fun retireDirect(action: DirectClaimAction) = requireDirectOwner().retireDirect(this, action)

    internal fun requireDirectRetirementReady(action: DirectClaimAction) = requireDirectOwner().requireDirectRetirementReady(this, action)

    internal fun directRetirementPending(): Boolean = directOwnerOrNull()?.directRetirementPending(this) == true

    public val implementationClass: Class<*>
        get() = when (storage) {
            is Storage.Legacy -> storage.artifact.type
            is Storage.Direct -> storage.metadata.implementation
        }

    public val implementationSha256: String =
        when (storage) {
            is Storage.Legacy -> storage.artifact.sha256
            is Storage.Direct -> storage.metadata.sha256
        }

    public val resourceGeneration: String =
        when (storage) {
            is Storage.Direct -> storage.metadata.generation
            is Storage.Legacy -> HexFormat.of().formatHex(
                MessageDigest
                    .getInstance("SHA-256")
                    .digest((storage.resources.generation + "\u0000" + storage.artifact.generation + "\u0000" + implementationClass.name + "\u0000" + implementationSha256).toByteArray()),
            )
        }

    /** Revalidates retained object identities and selected content snapshots without installing. */
    public fun validate() {
        when (storage) {
            is Storage.Direct -> storage.owner.validate(this)
            is Storage.Legacy -> synchronized(this) {
                check(!storage.retirementStarted) { "Prepared operation resource owner is closed" }
                storage.resources.validate()
                storage.artifact.validate()
            }
        }
    }

    @Synchronized
    internal fun claim(
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
        engine: RuntimeSnapshot,
        abi: Int,
    ) {
        val legacy = when (storage) {
            is Storage.Direct -> error("Direct result runtime claim is not available")
            is Storage.Legacy -> storage
        }
        check(legacy.phase == LegacyPhase.AVAILABLE && !legacy.retirementStarted) { "Prepared operation resources have already been consumed or closed" }
        require(runtime == policy.runtime && policyJson == policy.toJson()) { "Prepared resources do not match reviewed policy/runtime" }
        check(legacy.native.engineIdentity === engine.engineIdentity) { "Prepared resources belong to a different native engine" }
        require(
            binding.implementationSha256 == implementationSha256 && binding.resourceGeneration == resourceGeneration,
        ) { "Reviewed implementation/resource generation does not match actual acquisitions" }
        if (strictRecipe || definition.allowedFsWritePaths.isNotEmpty()) require(abi >= TRUNCATE_ABI) { "Read-only/read-write recipes require Landlock ABI 3+ for truncate coverage" }
        if (definition.requiresLandlockNet) require(abi >= io.mazewall.landlock.LandlockRules.ABI_NET) { "TCP port policies require Landlock ABI 4+ (Linux 6.7+)" }
        validateMember(binding, legacy.artifact)
        validate()
        legacy.phase = LegacyPhase.TRANSFERRED
    }

    internal fun claimDirect(
        runtimeOwner: ManagedRuntime,
        permit: DirectClaimPermit,
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
        engine: RuntimeSnapshot,
        abi: Int,
    ) {
        requireDirectOwner().claimDirect(runtimeOwner, permit, this, binding, policy, engine, abi)
    }

    internal fun validateDirectClaim(
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
        abi: Int,
    ) {
        require(runtime == policy.runtime && policyJson == policy.toJson()) { "Prepared resources do not match reviewed policy/runtime" }
        require(
            binding.implementationSha256 == implementationSha256 && binding.resourceGeneration == resourceGeneration,
        ) { "Reviewed implementation/resource generation does not match actual acquisitions" }
        if (strictRecipe || definition.allowedFsWritePaths.isNotEmpty()) require(abi >= TRUNCATE_ABI) { "Read-only/read-write recipes require Landlock ABI 3+ for truncate coverage" }
        if (definition.requiresLandlockNet) require(abi >= io.mazewall.landlock.LandlockRules.ABI_NET) { "TCP port policies require Landlock ABI 4+ (Linux 6.7+)" }
    }

    private fun validateMember(
        binding: OperationBinding,
        artifact: ImplementationArtifact,
    ) {
        when (binding.adapter) {
            OperationAdapter.CALLABLE -> requireMember(checkNotNull(binding.adapterIdentity["entryPoint"]), artifact)
            OperationAdapter.SPRING_METHOD -> {
                require(binding.adapterIdentity["className"] == implementationClass.name) { "Reviewed target class differs from actual selected class" }
                requireMember(checkNotNull(binding.adapterIdentity["methodDescriptor"]), artifact)
            }
            OperationAdapter.KOOG_TOOL -> throw IllegalArgumentException("Koog actual tool binding belongs to the process adapter")
        }
    }

    private fun requireMember(
        descriptor: String,
        artifact: ImplementationArtifact,
    ) {
        val method = requireNotNull(
            implementationClass.methods.singleOrNull { method ->
            method.name + MethodType.methodType(method.returnType, method.parameterTypes.toList()).toMethodDescriptorString() ==
            descriptor
        },
        ) {
            "Reviewed JVM method descriptor does not resolve on actual implementation"
        }
        artifact.requireMemberOrigin(method.declaringClass)
    }

    override fun close() {
        when (storage) {
            is Storage.Direct -> when (val outcome = storage.owner.retire()) {
                is DirectResolutionCapture.Retirement.Complete -> Unit
                is DirectResolutionCapture.Retirement.Pending -> throw DirectPendingException()
                is DirectResolutionCapture.Retirement.Unknown -> throw DirectUnknownException(outcome.history)
                DirectResolutionCapture.Retirement.Transferred -> Unit
            }
            is Storage.Legacy -> synchronized(this) { if (storage.phase == LegacyPhase.AVAILABLE) retireLegacy(storage) }
        }
    }

    internal fun retire() {
        when (storage) {
            is Storage.Direct -> close()
            is Storage.Legacy -> synchronized(this) { retireLegacy(storage) }
        }
    }

    @Suppress("TooGenericExceptionCaught") // release every acquisition and report the original cleanup failure
    private fun retireLegacy(legacy: Storage.Legacy) {
        if (legacy.phase == LegacyPhase.CLOSED) return
        legacy.retirementStarted = true
        var failure: Throwable? = null
        try {
            legacy.resources.close()
        } catch (problem: Throwable) {
            failure = problem
        }
        try {
            legacy.artifact.close()
        } catch (problem: Throwable) {
            failure = CleanupFailures.merge(failure, problem)
        }
        failure?.let { throw it }
        legacy.phase = LegacyPhase.CLOSED
    }

    public companion object {
        private const val TRUNCATE_ABI = 3

        internal fun direct(
            owner: DirectResolutionCapture,
            metadata: DirectResolutionCapture.Metadata,
        ): PreparedOperationResources = PreparedOperationResources(owner, metadata)

        /**
         * Resolve exact grants and an ordinary/Boot finished JAR or explicit exploded tree (256 MiB).
         * Strict read-only paths must be explicitly readable and cannot overlap writable grants.
         * Future output requires an explicitly allowed existing directory. Directory identities
         * cover the directory object, not an immutable recursive snapshot of its descendants.
         * With writable grants, strict read-only recipes require singly-linked regular files;
         * directory recipes reject because descendant writable aliases cannot be excluded.
         * Exploded trees require explicit directory reads, no descendant symlinks and bounded
         * complete snapshots. Boot supports the pinned 4.1.1 launcher hierarchy in one finished
         * outer JAR, application classes and one-level stored nested libraries. Other loaders,
         * versioned resources and unsupported packaging reject; no dependency on Spring is needed.
         */
        @JvmStatic
        @Suppress("TooGenericExceptionCaught") // acquisition boundary owns all rollback before publication
        public fun resolve(runtime: RuntimeProfile, policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>, implementation: Class<*>, readOnlyPaths: Set<Path>): PreparedOperationResources {
            requirePlatformThread()
            require(policy.allowMmapExec == runtime.allowsExecutableMappings) { "Policy runtime mappings contradict selected runtime" }
            val definition = policy.definition.frozenCopy()
            val native = LinuxNative.snapshot()
            val strictPaths = java.util.Set.copyOf(readOnlyPaths)
            val resources = PreparedResourceSet.capture(definition, native, strictPaths)
            var artifact: ImplementationArtifact? = null
            try {
                val selected = ImplementationArtifact.resolve(implementation, native, resources::allowsExplicitDirectoryRead)
                artifact = selected
                require(resources.allowsRead(selected.path.resolved)) { "Selected implementation artifact lacks an exact or explicitly reviewed directory read grant" }
                return PreparedOperationResources(runtime, definition, native, resources, selected, strictPaths.isNotEmpty(), CanonicalPolicyArtifact.worker(runtime, policy).toJson())
            } catch (failure: Throwable) {
                var primary = failure
                try {
                    artifact?.close()
                } catch (cleanup: Throwable) {
                    primary = CleanupFailures.merge(primary, cleanup)
                }
                try {
                    resources.close()
                } catch (cleanup: Throwable) {
                    primary = CleanupFailures.merge(primary, cleanup)
                }
                throw primary
            }
        }
    }
}
