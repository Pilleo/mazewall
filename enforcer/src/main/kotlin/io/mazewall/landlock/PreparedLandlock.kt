package io.mazewall.landlock

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.internal.execution.DirectClaimAction
import io.mazewall.enforcer.internal.execution.DirectClaimPermit
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.enforcer.internal.execution.directRulesetStored
import io.mazewall.enforcer.internal.execution.matchesDirectResources
import io.mazewall.enforcer.internal.execution.matchesDirectShell
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.LandlockRulesetAttrSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RuntimeSnapshot
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.syscall.NativeArg

/** One immutable ruleset and pinned object set, reused by every worker in a physical generation. */
internal class PreparedLandlock private constructor(
    private val resources: PreparedResourceSet,
    private val mode: Mode,
    private var ruleset: LandlockRuleset<RulesetState.Building>? = null,
) : Retireable {
    private enum class ResourceOwnership { Owned, Borrowed }

    private enum class DirectPhase {
        Unprepared,
        Reserved,
        Dispatched,
        FailedWithoutFd,
        Acquired,
        CloseDispatched,
    }

    private sealed interface Mode {
        val ownership: ResourceOwnership

        class Borrowed(
            val environment: InstallationEnvironment,
        ) : Mode {
            override val ownership: ResourceOwnership = ResourceOwnership.Borrowed
        }

        class OwnedAcquisition(
            val environment: InstallationEnvironment,
            val claimedOperation: PreparedOperationResources?,
        ) : Mode {
            override val ownership: ResourceOwnership = ResourceOwnership.Owned
        }

        class Direct(
            val environment: InstallationEnvironment,
            val runtime: ManagedRuntime,
            val permit: DirectClaimPermit,
            val operation: PreparedOperationResources,
            var phase: DirectPhase = DirectPhase.Unprepared,
        ) : Mode {
            override val ownership: ResourceOwnership = ResourceOwnership.Owned
        }

        object PrebuiltForTest : Mode {
            override val ownership: ResourceOwnership = ResourceOwnership.Owned
        }
    }

    private val ownership: ResourceOwnership = mode.ownership

    private var acquiredRuleset: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>? = null

    internal val acquiredRulesetForTest: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>?
        get() = acquiredRuleset

    internal fun matchesRetained(
        resources: PreparedResourceSet,
        environment: InstallationEnvironment,
    ): Boolean = this.resources === resources && mode is Mode.Borrowed && mode.environment === environment && acquiredRuleset == null && ruleset == null

    internal fun requireAcquisitionReady(environment: InstallationEnvironment) {
        when (mode) {
            is Mode.Direct -> error("Direct shell requires its guarded operation")
            is Mode.Borrowed ->
                check(mode.environment === environment && acquiredRuleset == null && ruleset == null) {
                    "Retained Landlock shell is not ready for acquisition"
                }
            is Mode.OwnedAcquisition ->
                check(mode.environment === environment && acquiredRuleset == null && ruleset == null) {
                    "Retained Landlock shell is not ready for acquisition"
                }
            Mode.PrebuiltForTest -> error("Retained Landlock shell is not ready for acquisition")
        }
    }

    internal fun requireAcquisitionReady(): RuntimeSnapshot {
        val environment = when (mode) {
            is Mode.Borrowed -> mode.environment
            is Mode.OwnedAcquisition -> mode.environment
            is Mode.Direct -> mode.environment
            Mode.PrebuiltForTest -> error("Prepared Landlock shell has no environment")
        }
        requireAcquisitionReady(environment)
        return environment.native
    }

    private fun retainAcquiredRuleset(fd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>) {
        acquiredRuleset = fd
    }

    @Synchronized
    internal fun closeOwnedRuleset() {
        val environment = when (mode) {
            is Mode.Direct -> error("Direct shell requires guarded close")
            is Mode.OwnedAcquisition -> mode.environment
            is Mode.Borrowed,
            Mode.PrebuiltForTest,
            -> error("Expected owned acquisition ruleset")
        }
        val fd = acquiredRuleset ?: return
        check(fd.isLiveForIo()) { "Owned acquisition ruleset has already retired" }
        val result = environment.native.fileSystem.close(fd)
        fd.markClosed()
        result.getOrThrow("close failed prepared ruleset")
    }

    internal fun mapRetainedAcquisition(
        result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        afterTypedStore: () -> Unit,
    ): LandlockFdOutcome {
        check(mode !is Mode.Direct) { "Direct shell requires its guarded operation" }
        return when (result) {
            is LinuxNative.SyscallResult.Success -> {
                val fd = result.getFdOrThrow("create ruleset", FileDescriptorRole.Ruleset)
                retainAcquiredRuleset(fd)
                afterTypedStore()
                LandlockFdOutcome.Ok(fd)
            }
            is LinuxNative.SyscallResult.Error -> LandlockFdOutcome.Err(result.errno, result.rawValue)
        }
    }

    internal fun prepareDirect() {
        val direct = mode as? Mode.Direct ?: error("Direct preparation requires a direct shell")
        check(direct.runtime.matchesDirectShell(direct.permit, direct.operation, this, DirectClaimAction.PREPARE_LANDLOCK))
        check(direct.phase == DirectPhase.Unprepared && acquiredRuleset == null && ruleset == null)
        direct.phase = DirectPhase.Reserved
        val policy = direct.operation.definition
        direct.operation.requireDirectSource(direct.runtime, direct.permit, resources)
        resources.validate()
        val abi = requireSupportedAbi(policy, direct.environment)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val attr = LandlockRulesetAttrSegment.allocate()
                attr.setHandledAccessFs(Landlock.getAccessMask(abi, policy, direct.environment.fallback))
                attr.setHandledAccessNet(Landlock.getNetAccessMask(abi, policy))
                attr.setScoped(0L)
                check(direct.runtime.matchesDirectShell(direct.permit, direct.operation, this@PreparedLandlock, DirectClaimAction.PREPARE_LANDLOCK))
                direct.phase = DirectPhase.Dispatched
                val result = direct.environment.native.raw.syscall(
                    NativeConstants.LANDLOCK_CREATE_RULESET_NR,
                    NativeArg.MemoryArg(attr.managed),
                    NativeArg.LongArg(Landlock.rulesetAttrSize(abi)),
                    NativeArg.MemoryArg(ManagedSegment.NULL),
                )
                when (result) {
                    is LinuxNative.SyscallResult.Success -> {
                        val fd = result.getFdOrThrow("create ruleset", FileDescriptorRole.Ruleset)
                        acquiredRuleset = fd
                        direct.phase = DirectPhase.Acquired
                        direct.runtime.directRulesetStored(direct.permit, direct.operation, this@PreparedLandlock)
                        val building = LandlockRuleset<RulesetState.Building>(fd, direct.environment.native)
                        ruleset = building
                        addGrants(building, resources, policy, abi) {
                            check(direct.runtime.matchesDirectShell(direct.permit, direct.operation, this@PreparedLandlock, DirectClaimAction.PREPARE_LANDLOCK))
                        }
                    }
                    is LinuxNative.SyscallResult.Error -> {
                        direct.phase = DirectPhase.FailedWithoutFd
                        error("Create prepared Landlock ruleset failed with errno=${result.errno}")
                    }
                }
            }
        }
        check(direct.runtime.matchesDirectShell(direct.permit, direct.operation, this, DirectClaimAction.PREPARE_LANDLOCK))
        resources.validate()
    }

    fun validate() {
        when (mode) {
            is Mode.Direct -> {
                check(mode.runtime.matchesDirectShell(mode.permit, mode.operation, this, DirectClaimAction.PREPARE_LANDLOCK))
                mode.operation.validate()
            }
            is Mode.Borrowed,
            is Mode.OwnedAcquisition,
            Mode.PrebuiltForTest,
            -> synchronized(this) { resources.validate() }
        }
    }

    fun apply(onRestrictionApplied: () -> Unit): LandlockApplyResult {
        (mode as? Mode.Direct)?.let { direct ->
            check(direct.runtime.matchesDirectShell(direct.permit, direct.operation, this, DirectClaimAction.APPLY_WORKER))
        }
        return when (val result = Landlock.tryEnforceRuleset(checkNotNull(ruleset), onRestrictionApplied = onRestrictionApplied)) {
            is LandlockRestrictOutcome.Ok -> LandlockApplyResult.Applied
            is LandlockRestrictOutcome.Err -> LandlockApplyResult.Rejected("Prepared Landlock restriction rejected", errno = result.errno)
        }
    }

    internal fun closeDirect(action: DirectClaimAction) {
        val direct = mode as? Mode.Direct ?: error("Direct close requires a direct shell")
        check(direct.runtime.matchesDirectShell(direct.permit, direct.operation, this, action))
        check(action == DirectClaimAction.ROLLBACK_RULESET || action == DirectClaimAction.RETIRE_DOMAIN)
        check(direct.phase != DirectPhase.CloseDispatched)
        val fd = acquiredRuleset
        if (fd == null) {
            check(direct.phase != DirectPhase.Dispatched) { "Direct ruleset acquisition outcome is unknown" }
            return
        }
        check(fd.isLiveForIo())
        direct.phase = DirectPhase.CloseDispatched
        val result =
            direct.environment.native.fileSystem
                .close(fd)
        fd.markClosed()
        result.getOrThrow("close direct Landlock ruleset")
    }

    @Synchronized
    override fun retire() {
        when (mode) {
            is Mode.Direct -> error("Direct shell requires guarded close")
            is Mode.Borrowed -> {
                check(ownership == ResourceOwnership.Borrowed)
                val fd = acquiredRuleset ?: return
                check(fd.isLiveForIo()) { "Retained Landlock ruleset is not live for its first close" }
                val result =
                    mode.environment.native.fileSystem
                        .close(fd)
                fd.markClosed()
                result.getOrThrow("close retained Landlock ruleset")
            }
            is Mode.OwnedAcquisition -> closeOwned(closeResources = mode.claimedOperation == null)
            Mode.PrebuiltForTest -> closeOwned(closeResources = true)
        }
    }

    private fun closeOwned(closeResources: Boolean) {
        val target = ruleset
        val fdToClose = target?.fd ?: acquiredRuleset
        val nativeToClose = target?.native ?: (mode as? Mode.OwnedAcquisition)?.environment?.native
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
        if (closeResources) {
            cleanup.attempt { resources.retire() }
        }
        cleanup.finish()
    }

    companion object {
        init {
            val preloaded = arrayOf(
                Mode::class.java,
                Mode.Borrowed::class.java,
                Mode.OwnedAcquisition::class.java,
                Mode.Direct::class.java,
                Mode.PrebuiltForTest::class.java,
                DirectPhase::class.java,
            )
            for (type in preloaded) {
                Class.forName(type.name)
            }
        }

        internal fun allocateDirect(
            resources: PreparedResourceSet,
            environment: InstallationEnvironment,
            runtime: ManagedRuntime,
            permit: DirectClaimPermit,
            operation: PreparedOperationResources,
        ): PreparedLandlock {
            check(runtime.matchesDirectResources(permit, operation, environment, resources))
            return PreparedLandlock(resources, Mode.Direct(environment, runtime, permit, operation))
        }

        internal fun allocateRetained(
            resources: PreparedResourceSet,
            environment: InstallationEnvironment,
        ): PreparedLandlock = PreparedLandlock(resources, Mode.Borrowed(environment))

        internal fun allocateOwnedAcquisition(
            resources: PreparedResourceSet,
            environment: InstallationEnvironment,
        ): PreparedLandlock = PreparedLandlock(resources, Mode.OwnedAcquisition(environment, null))

        internal fun allocateOwnedAcquisition(
            operation: PreparedOperationResources,
            environment: InstallationEnvironment,
        ): PreparedLandlock {
            check(operation.native.engineIdentity === environment.native.engineIdentity)
            return PreparedLandlock(operation.resources, Mode.OwnedAcquisition(environment, operation))
        }

        internal fun prepareOwnedAcquisitionWithPostStore(
            policy: PolicyDefinition<*>,
            environment: InstallationEnvironment,
            retained: PreparedLandlock,
            afterTypedStore: () -> Unit,
        ): PreparedLandlock? {
            val owned = when (val mode = retained.mode) {
                is Mode.Direct -> error("Direct shell requires its guarded operation")
                is Mode.OwnedAcquisition -> mode
                is Mode.Borrowed,
                Mode.PrebuiltForTest,
                -> error("Expected owned acquisition Landlock shell")
            }
            check(owned.environment === environment)
            retained.requireAcquisitionReady(environment)
            val operation = owned.claimedOperation
            if (operation == null) {
                retained.resources.requireSource(policy, environment.native)
            } else {
                check(retained.resources === operation.resources && operation.native.engineIdentity === environment.native.engineIdentity)
                retained.resources.requireSource(policy, operation.native)
            }
            return prepareRetainedWithPostStore(policy, environment, retained, afterTypedStore)
        }

        internal fun prepareRetainedWithPostStore(
            policy: PolicyDefinition<*>,
            environment: InstallationEnvironment,
            retained: PreparedLandlock,
            afterTypedStore: () -> Unit,
        ): PreparedLandlock? = prepareRetainedWithPostStore(policy, environment, retained, afterTypedStore, emptySet())

        internal fun prepareRetainedWithPostStore(
            policy: PolicyDefinition<*>,
            environment: InstallationEnvironment,
            retained: PreparedLandlock,
            afterTypedStore: () -> Unit,
            excludedPaths: Set<java.nio.file.Path>,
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
            excludedPaths: Set<java.nio.file.Path> = emptySet(),
            beforeGrant: () -> Unit = {},
        ) {
            resources.grants.forEach { grant ->
                val isExcludedProtectedRoot =
                    grant.purpose == PreparedResourceSet.GrantPurpose.Explicit &&
                        grant.read &&
                        !grant.write &&
                        grant.path.directory &&
                        grant.path.resolved in excludedPaths
                if (isExcludedProtectedRoot) return@forEach
                beforeGrant()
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
        ): PreparedLandlock = PreparedLandlock(resources, Mode.PrebuiltForTest, ruleset)
    }
}
