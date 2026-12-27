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
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.ffi.enforcer.internal.ImplementationArtifact
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RuntimeSnapshot
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.ResourceRetirement
import java.lang.invoke.MethodType
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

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
    internal val native: RuntimeSnapshot,
    internal val resources: PreparedResourceSet,
    private val artifact: ImplementationArtifact,
    private val slots: List<PreparedPath.TrackedOPathSlot>,
    private val strictRecipe: Boolean,
    private val policyJson: String,
) : AutoCloseable {
    private sealed interface Phase {
        data object Available : Phase

        data object Transferred : Phase

        data object Closed : Phase

        data class CloseFailed(
            val failure: Throwable,
        ) : Phase
    }

    private val lock = ReentrantReadWriteLock()
    private var phase: Phase = Phase.Available
    private var retirementStarted: Boolean = false

    internal fun legacyArtifactForTest(): ImplementationArtifact = artifact

    internal fun phaseNameForTest(): String =
        lock.read {
            when (phase) {
                Phase.Available -> "AVAILABLE"
                Phase.Transferred -> "TRANSFERRED"
                Phase.Closed -> "CLOSED"
                is Phase.CloseFailed -> "CLOSE_FAILED"
            }
        }

    internal fun readLockForTest(): ReentrantReadWriteLock.ReadLock = lock.readLock()

    public val implementationClass: Class<*> get() = artifact.type

    public val implementationSha256: String = artifact.sha256

    public val resourceGeneration: String =
        resourceGeneration(resources.generation, artifact.generation, implementationClass, implementationSha256)

    /** Revalidates retained object identities and selected content snapshots without installing. */
    public fun validate() {
        lock.read {
            check(!retirementStarted) { "Prepared operation resource owner is closed" }
            resources.validate()
            artifact.validate()
        }
    }

    internal fun claim(
        binding: OperationBinding,
        policy: CanonicalPolicyArtifact.Worker,
        engine: RuntimeSnapshot,
        abi: Int,
    ) {
        lock.write {
            check(phase == Phase.Available && !retirementStarted) { "Prepared operation resources have already been consumed or closed" }
            check(native.engineIdentity === engine.engineIdentity) { "Prepared resources belong to a different native engine" }
            validateClaim(binding, policy, abi)
            validateMember(binding)
            check(!retirementStarted) { "Prepared operation resource owner is closed" }
            resources.validate()
            artifact.validate()
            phase = Phase.Transferred
        }
    }

    private fun validateClaim(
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

    private fun validateMember(binding: OperationBinding) {
        val declaring = resolveBoundMethodDeclaringClass(
            binding,
            implementationClass,
            classMismatchMessage = "Reviewed target class differs from actual selected class",
            missingMethodMessage = "Reviewed JVM method descriptor does not resolve on actual implementation",
        )
        artifact.requireMemberOrigin(declaring)
    }

    override fun close() {
        lock.write {
            if (phase == Phase.Available) retireLocked()
        }
    }

    internal fun retire() {
        lock.write { retireLocked() }
    }

    private fun retireLocked() {
        when (val current = phase) {
            Phase.Closed -> return
            is Phase.CloseFailed -> throw current.failure
            Phase.Available, Phase.Transferred -> Unit
        }
        retirementStarted = true
        var failure: Throwable? = null
        synchronized(resources) {
            for (index in slots.indices.reversed()) {
                val observed = slots[index].closeOwned()
                if (observed != null) {
                    failure = CleanupFailures.merge(failure, observed.cause)
                }
            }
        }
        val artifactCleanup = ResourceRetirement()
        artifactCleanup.attempt(artifact::retire)
        io.mazewall.platform.fd.FailureBoundary.captureThrowable { artifactCleanup.finish() }?.let { problem ->
            failure = CleanupFailures.merge(failure, problem)
        }
        if (failure != null) {
            phase = Phase.CloseFailed(failure)
            throw failure
        }
        phase = Phase.Closed
    }

    public companion object {
        private const val TRUNCATE_ABI = 3

        private fun resourceGeneration(
            resources: String,
            artifact: String,
            implementation: Class<*>,
            sha256: String,
        ): String =
            HexFormat.of().formatHex(
                MessageDigest
                    .getInstance("SHA-256")
                    .digest((resources + "\u0000" + artifact + "\u0000" + implementation.name + "\u0000" + sha256).toByteArray()),
            )

        private fun resolveBoundMethodDeclaringClass(
            binding: OperationBinding,
            implementation: Class<*>,
            classMismatchMessage: String,
            missingMethodMessage: String,
        ): Class<*> {
            val descriptor = when (binding.adapter) {
                OperationAdapter.CALLABLE -> checkNotNull(binding.adapterIdentity["entryPoint"])
                OperationAdapter.SPRING_METHOD -> {
                    require(binding.adapterIdentity["className"] == implementation.name) { classMismatchMessage }
                    checkNotNull(binding.adapterIdentity["methodDescriptor"])
                }
            }
            val matched = implementation.methods.singleOrNull { method ->
                method.name + MethodType.methodType(method.returnType, method.parameterTypes.toList()).toMethodDescriptorString() == descriptor
            }
            return requireNotNull(matched) { missingMethodMessage }.declaringClass
        }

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
        public fun resolve(
            runtime: RuntimeProfile,
            policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
            implementation: Class<*>,
            readOnlyPaths: Set<Path>,
        ): PreparedOperationResources {
            requirePlatformThread()
            require(policy.allowMmapExec == runtime.allowsExecutableMappings) { "Policy runtime mappings contradict selected runtime" }
            val definition = policy.definition.frozenCopy()
            val native = LinuxNative.snapshot()
            val strictPaths = java.util.Set.copyOf(readOnlyPaths)
            val slots = mutableListOf<PreparedPath.TrackedOPathSlot>()
            val resources = PreparedResourceSet.capture(definition, native, strictPaths, slots)
            return ResourceRetirement.runWithRollback(
                action = {
                    val selected = ImplementationArtifact.resolve(implementation, native, resources::allowsExplicitDirectoryRead)
                    ResourceRetirement.runWithRollback(
                        action = {
                            require(resources.allowsRead(selected.path.resolved)) { "Selected implementation artifact lacks an exact or explicitly reviewed directory read grant" }
                            PreparedOperationResources(
                                runtime,
                                definition,
                                native,
                                resources,
                                selected,
                                slots.toList(),
                                strictPaths.isNotEmpty(),
                                CanonicalPolicyArtifact.worker(runtime, policy).toJson(),
                            )
                        },
                        rollback = selected::retire,
                    )
                },
                rollback = {
                    var failure: Throwable? = null
                    slots.asReversed().forEach { slot ->
                        slot.closeOwned()?.let { observed ->
                            failure = CleanupFailures.merge(failure, observed.cause)
                        }
                    }
                    failure?.let { throw it }
                },
            )
        }
    }
}
