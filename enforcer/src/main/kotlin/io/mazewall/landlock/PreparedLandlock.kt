package io.mazewall.landlock

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import java.nio.file.Path

/** One immutable ruleset and pinned object set, reused by every worker in a physical generation. */
internal class PreparedLandlock private constructor(
    private val resources: PreparedResourceSet,
    private val environment: InstallationEnvironment?,
    private val ownsResources: Boolean,
    private var ruleset: LandlockRuleset<RulesetState.Building>? = null,
) : Retireable {
    private var acquiredRuleset: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>? = null

    internal val acquiredRulesetForTest: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>?
        get() = acquiredRuleset

    internal fun matchesRetained(
        resources: PreparedResourceSet,
        environment: InstallationEnvironment,
    ): Boolean = this.resources === resources && this.environment === environment && acquiredRuleset == null && ruleset == null

    internal fun requireAcquisitionReady(environment: InstallationEnvironment) {
        check(this.environment === environment && acquiredRuleset == null && ruleset == null) {
            "Prepared Landlock shell is not ready for acquisition"
        }
    }

    internal fun requireAcquisitionReady(): io.mazewall.platform.engine.RuntimeSnapshot {
        val env = checkNotNull(environment) { "Prepared Landlock shell has no environment" }
        requireAcquisitionReady(env)
        return env.native
    }

    private fun retainAcquiredRuleset(fd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>) {
        acquiredRuleset = fd
    }

    internal fun mapRetainedAcquisition(
        result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        afterTypedStore: () -> Unit,
    ): LandlockFdOutcome =
        when (result) {
            is LinuxNative.SyscallResult.Success -> {
                val fd = result.getFdOrThrow("create ruleset", FileDescriptorRole.Ruleset)
                retainAcquiredRuleset(fd)
                afterTypedStore()
                LandlockFdOutcome.Ok(fd)
            }
            is LinuxNative.SyscallResult.Error -> LandlockFdOutcome.Err(result.errno, result.rawValue)
        }

    fun validate() {
        synchronized(this) { resources.validate() }
    }

    fun apply(onRestrictionApplied: () -> Unit): LandlockApplyResult =
        when (val result = Landlock.tryEnforceRuleset(checkNotNull(ruleset), onRestrictionApplied = onRestrictionApplied)) {
            is LandlockRestrictOutcome.Ok -> LandlockApplyResult.Applied
            is LandlockRestrictOutcome.Err -> LandlockApplyResult.Rejected("Prepared Landlock restriction rejected", errno = result.errno)
        }

    @Synchronized
    override fun retire() {
        val target = ruleset
        val fdToClose = target?.fd ?: acquiredRuleset
        val nativeToClose = target?.native ?: environment?.native
        val cleanup = ResourceRetirement()
        if (fdToClose != null && nativeToClose != null) {
            cleanup.attempt {
                if (fdToClose.isLiveForIo()) {
                    val result = nativeToClose.fileSystem.close(fdToClose)
                    fdToClose.markClosed()
                    result.getOrThrow("close prepared Landlock ruleset")
                }
            }
        }
        if (ownsResources) {
            cleanup.attempt { resources.retire() }
        }
        cleanup.finish()
    }

    companion object {
        internal fun allocate(
            resources: PreparedResourceSet,
            environment: InstallationEnvironment,
            ownsResources: Boolean = false,
        ): PreparedLandlock = PreparedLandlock(resources, environment, ownsResources)

        internal fun prepare(
            policy: PolicyDefinition<*>,
            environment: InstallationEnvironment,
            retained: PreparedLandlock,
            afterTypedStore: () -> Unit = {},
            excludedPaths: Set<Path> = emptySet(),
        ): PreparedLandlock? {
            retained.requireAcquisitionReady(environment)
            if (!policy.enforceLandlock) return null
            retained.resources.validate()
            val abi = requireSupportedAbi(policy, environment)
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val outcome = Landlock.tryCreateRulesetRetainedWithPostStore(
                        Landlock.getAccessMask(abi, policy, environment.fallback),
                        Landlock.getNetAccessMask(abi, policy),
                        abi,
                        retained,
                        afterTypedStore,
                    )
                    val fd = when (outcome) {
                        is LandlockFdOutcome.Ok -> outcome.fd
                        is LandlockFdOutcome.Err -> error("Create prepared Landlock ruleset failed with errno=${outcome.errno}")
                    }
                    val building = LandlockRuleset<RulesetState.Building>(fd, environment.native)
                    retained.ruleset = building
                    addGrants(building, retained.resources, policy, abi, excludedPaths = excludedPaths)
                }
            }
            retained.validate()
            return retained
        }

        private fun requireSupportedAbi(
            policy: PolicyDefinition<*>,
            environment: InstallationEnvironment,
        ): Int {
            val abi = environment.platform.capabilities.matrix.landlockAbiVersion
            check(abi >= 1) { "Prepared filesystem containment requires Landlock" }
            if (policy.requiresLandlockNet) check(abi >= LandlockRules.ABI_NET) { "Prepared TCP port containment requires Landlock ABI 4+" }
            return abi
        }

        context(arena: NativeArena)
        private fun addGrants(
            ruleset: LandlockRuleset<RulesetState.Building>,
            resources: PreparedResourceSet,
            policy: PolicyDefinition<*>,
            abi: Int,
            excludedPaths: Set<Path> = emptySet(),
        ) {
            resources.grants.forEach { grant ->
                val isExcludedProtectedRoot =
                    grant.purpose == PreparedResourceSet.GrantPurpose.Explicit &&
                        grant.read &&
                        !grant.write &&
                        grant.path.directory &&
                        grant.path.resolved in excludedPaths
                if (isExcludedProtectedRoot) return@forEach
                when (val added = Landlock.addRuleToRuleset(ruleset, grant.path.descriptor, grantAccess(grant, abi))) {
                    is Landlock.AddRuleResult.Success -> Unit
                    is Landlock.AddRuleResult.Error -> error("Add prepared Landlock resource ${grant.path.requested} failed with errno=${added.errno}")
                }
            }
            LandlockRules.applyNetPortRules(ruleset, policy, abi)
        }

        private fun grantAccess(
            grant: PreparedResourceSet.Grant,
            abi: Int,
        ): Long {
            val read = if (grant.read) Landlock.LANDLOCK_ACCESS_FS_READ_FILE or (if (grant.path.directory) Landlock.LANDLOCK_ACCESS_FS_READ_DIR else 0) else 0
            val write = if (grant.write) LandlockRules.writeRights(abi, grant.path.directory) else 0
            return read or write or (if (grant.execute) Landlock.LANDLOCK_ACCESS_FS_EXECUTE else 0)
        }

        internal fun allocateForTest(
            resources: PreparedResourceSet,
            ruleset: LandlockRuleset<RulesetState.Building>?,
        ): PreparedLandlock = PreparedLandlock(resources, environment = null, ownsResources = true, ruleset = ruleset)
    }
}
