package dev.mazewall.landlock

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.ffi.LandlockAbi
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.LandlockRulesetAttrSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.syscall.NativeArg

// @ref: docs/architecture/enforcer-landlock-workers.md — Unified Landlock ABI profile, masks, and ruleset applier

/**
 * Single source of truth for Linux Landlock ABI capability flags, `landlock_ruleset_attr`
 * struct sizing, and least-privilege access masks across all Landlock appliers.
 */
internal data class LandlockAbiProfile(
    val abi: Int,
) {
    val isSupported: Boolean get() = abi >= ABI_MIN
    val supportsRefer: Boolean get() = abi >= ABI_REFER
    val supportsTruncate: Boolean get() = abi >= ABI_TRUNCATE
    val supportsNet: Boolean get() = abi >= ABI_NET
    val supportsIoctlDev: Boolean get() = abi >= ABI_IOCTL_DEV
    val supportsIpcScoping: Boolean get() = abi >= ABI_IPC_SCOPING
    val supportsAuditLog: Boolean get() = abi >= ABI_AUDIT_LOG
    val supportsTsync: Boolean get() = abi >= ABI_TSYNC

    /** Kernel requires `size` to match the fields supported by the running ABI. */
    val rulesetAttrSize: Long
        get() =
            when (val probed = LandlockAbi.fromProbe(abi, 0)) {
                is LandlockAbi.Unsupported -> Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE
                is LandlockAbi.Supported ->
                    when (probed.attrTier) {
                        LandlockAbi.Supported.AttrTier.V6 -> Layouts.LANDLOCK_RULESET_ATTR_SIZE
                        LandlockAbi.Supported.AttrTier.V4 -> Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE
                        LandlockAbi.Supported.AttrTier.V1 -> Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE
                    }
            }

    fun fullFsAccessMask(): Long {
        if (!isSupported) return 0L
        var mask =
            Landlock.LANDLOCK_ACCESS_FS_READ_FILE or
                Landlock.LANDLOCK_ACCESS_FS_READ_DIR or
                Landlock.LANDLOCK_ACCESS_FS_EXECUTE or
                Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or
                Landlock.LANDLOCK_ACCESS_FS_REMOVE_DIR or
                Landlock.LANDLOCK_ACCESS_FS_REMOVE_FILE or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_CHAR or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_DIR or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_REG or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_SOCK or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_FIFO or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_BLOCK or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_SYM
        if (supportsRefer) mask = mask or Landlock.LANDLOCK_ACCESS_FS_REFER
        if (supportsTruncate) mask = mask or Landlock.LANDLOCK_ACCESS_FS_TRUNCATE
        if (supportsIoctlDev) mask = mask or Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV
        return mask
    }

    fun fullNetAccessMask(): Long =
        if (supportsNet) {
            Landlock.LANDLOCK_ACCESS_NET_BIND_TCP or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0L
        }

    /**
     * `handled_access_fs` for write-allowlist lockdown. Intentionally handles special-file
     * creation (`MAKE_CHAR`, `MAKE_BLOCK`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_SYM`) and `IOCTL_DEV`
     * so they are denied everywhere unless explicitly granted.
     */
    fun handledWriteFsMask(handleExecute: Boolean): Long {
        if (!isSupported) return 0L
        var mask =
            Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or
                Landlock.LANDLOCK_ACCESS_FS_REMOVE_DIR or
                Landlock.LANDLOCK_ACCESS_FS_REMOVE_FILE or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_CHAR or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_DIR or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_REG or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_SOCK or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_FIFO or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_BLOCK or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_SYM
        if (handleExecute) {
            mask = mask or Landlock.LANDLOCK_ACCESS_FS_EXECUTE
        }
        if (supportsRefer) {
            mask = mask or Landlock.LANDLOCK_ACCESS_FS_REFER
        }
        if (supportsTruncate) {
            mask = mask or Landlock.LANDLOCK_ACCESS_FS_TRUNCATE
        }
        if (supportsIoctlDev) {
            mask = mask or Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV
        }
        return mask
    }

    /**
     * Least-privilege write rights granted by default. Excludes special-file creation
     * (`MAKE_CHAR`, `MAKE_BLOCK`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_SYM`) and `IOCTL_DEV`.
     */
    fun writeRights(directory: Boolean): Long {
        if (!isSupported) return 0L
        val file =
            Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or
                if (supportsTruncate) Landlock.LANDLOCK_ACCESS_FS_TRUNCATE else 0L
        return if (directory) {
            file or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_REG or
                Landlock.LANDLOCK_ACCESS_FS_MAKE_DIR or
                Landlock.LANDLOCK_ACCESS_FS_REMOVE_FILE or
                Landlock.LANDLOCK_ACCESS_FS_REMOVE_DIR or
                if (supportsRefer) Landlock.LANDLOCK_ACCESS_FS_REFER else 0L
        } else {
            file
        }
    }

    fun writeAllowlistFileMask(): Long = writeRights(directory = false)

    fun writeAllowlistDirMask(): Long = writeRights(directory = true)

    fun subprocessFileRwMask(): Long = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or writeRights(directory = false)

    fun subprocessDirRwMask(): Long =
        Landlock.LANDLOCK_ACCESS_FS_READ_FILE or
            Landlock.LANDLOCK_ACCESS_FS_READ_DIR or
            writeRights(directory = true)

    fun readOnlyMask(directory: Boolean): Long =
        if (directory) {
            Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR
        } else {
            Landlock.LANDLOCK_ACCESS_FS_READ_FILE
        }

    fun defaultIpcScope(): LandlockIpcScope = if (supportsIpcScoping) LandlockIpcScope.SIGNALS_AND_ABSTRACT_UNIX else LandlockIpcScope.NONE

    fun restrictFlags(
        processWide: Boolean,
        logNewExec: Boolean = false,
    ): Long =
        (if (processWide) LANDLOCK_RESTRICT_SELF_TSYNC else 0L) or
            (if (logNewExec && supportsAuditLog) LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON else 0L)

    companion object {
        const val ABI_MIN: Int = 1
        const val ABI_REFER: Int = 2
        const val ABI_TRUNCATE: Int = 3
        const val ABI_NET: Int = 4
        const val ABI_IOCTL_DEV: Int = 5
        const val ABI_IPC_SCOPING: Int = 6
        const val ABI_AUDIT_LOG: Int = 7
        const val ABI_TSYNC: Int = 8

        /** Enable audit logging for restrictions after execve(). ABI v7+ (Linux 6.15+). */
        const val LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON: Long = 1L shl 1

        /** Apply ruleset to all threads of the process. ABI v8+ (Linux 7.0+). */
        const val LANDLOCK_RESTRICT_SELF_TSYNC: Long = 1L shl 3
    }
}

/** Declarative Landlock ruleset plan consumed by [LandlockApplier]. */
internal data class LandlockPlan(
    val profile: LandlockAbiProfile,
    val handledFs: Long,
    val handledNet: Long = 0L,
    val ipcScope: LandlockIpcScope = LandlockIpcScope.NONE,
    val processWide: Boolean = false,
    val logNewExec: Boolean = false,
    val description: String = "landlock ruleset",
) {
    init {
        require(ipcScope == LandlockIpcScope.NONE || profile.supportsIpcScoping) {
            "Landlock IPC scoping requires ABI ${LandlockAbiProfile.ABI_IPC_SCOPING}+ (got ${profile.abi})"
        }
    }
}

/**
 * Single marshalling and enforcement boundary for `landlock_create_ruleset`, `add_rule`,
 * and `landlock_restrict_self` across all Landlock appliers.
 */
internal object LandlockApplier {
    context(arena: NativeArena)
    fun <R> createRulesetMapped(
        profile: LandlockAbiProfile,
        handledFs: Long,
        handledNet: Long,
        ipcScope: LandlockIpcScope,
        native: NativeEngine,
        mapper: (LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>) -> R,
    ): R {
        require(ipcScope == LandlockIpcScope.NONE || profile.supportsIpcScoping) {
            "Landlock IPC scoping requires ABI ${LandlockAbiProfile.ABI_IPC_SCOPING}+"
        }
        val rulesetAttr = LandlockRulesetAttrSegment.allocate()
        rulesetAttr.setHandledAccessFs(handledFs)
        rulesetAttr.setHandledAccessNet(handledNet)
        rulesetAttr.setScoped(ipcScope.kernelMask)
        val res =
            native.raw.syscall(
                NativeConstants.LANDLOCK_CREATE_RULESET_NR,
                NativeArg.MemoryArg(rulesetAttr.managed),
                NativeArg.LongArg(profile.rulesetAttrSize),
                NativeArg.MemoryArg(ManagedSegment.NULL),
            )
        return mapper(res)
    }

    context(arena: NativeArena)
    fun createRuleset(
        profile: LandlockAbiProfile,
        handledFs: Long,
        handledNet: Long = 0L,
        ipcScope: LandlockIpcScope = LandlockIpcScope.NONE,
        native: NativeEngine,
    ): LandlockFdOutcome = createRulesetMapped(profile, handledFs, handledNet, ipcScope, native, ::mapCreateRulesetOutcome)

    context(arena: NativeArena)
    fun createBuildingRuleset(
        plan: LandlockPlan,
        native: NativeEngine,
        onError: (errno: Int) -> Nothing = { errno ->
            error("landlock_create_ruleset failed for ${plan.description} with errno=$errno")
        },
    ): LandlockRuleset<RulesetState.Building> =
        when (val created = createRuleset(plan.profile, plan.handledFs, plan.handledNet, plan.ipcScope, native)) {
            is LandlockFdOutcome.Ok -> LandlockRuleset(created.fd, native)
            is LandlockFdOutcome.Err -> onError(created.errno)
        }

    fun enforce(
        ruleset: LandlockRuleset<RulesetState.Building>,
        profile: LandlockAbiProfile,
        processWide: Boolean = false,
        logNewExec: Boolean = false,
        onRestrictionApplied: () -> Unit = {},
    ): LandlockRestrictOutcome {
        val extraFlags = if (logNewExec && profile.supportsAuditLog) LandlockAbiProfile.LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON else 0L
        return Landlock.tryEnforceRuleset(
            ruleset = ruleset,
            processWide = processWide,
            onRestrictionApplied = onRestrictionApplied,
            extraFlags = extraFlags,
        )
    }

    /**
     * Executes fail-fast capability checks -> create -> [populate] -> enforce with rollback-safe
     * ruleset FD closure.
     */
    fun apply(
        plan: LandlockPlan,
        native: NativeEngine,
        fallback: Platform.FallbackBehavior = Platform.FallbackBehavior.FAIL,
        onRestrictionApplied: () -> Unit = {},
        populate: context(NativeArena) (LandlockRuleset<RulesetState.Building>) -> Unit,
    ): LandlockApplyResult {
        if (!plan.profile.isSupported) {
            return Landlock.handleUnsupportedLandlockOutcome(fallback)
        }
        if (plan.processWide && !plan.profile.supportsTsync) {
            return LandlockApplyResult.Rejected(
                "Process-wide Landlock (${plan.description}) requires ABI v${LandlockAbiProfile.ABI_TSYNC} " +
                    "(LANDLOCK_RESTRICT_SELF_TSYNC); kernel supports ABI v${plan.profile.abi}.",
                unsupportedFeature = true,
            )
        }
        return NativeArena.ofConfined().use { arena ->
            with(arena) {
                when (val created = createRuleset(plan.profile, plan.handledFs, plan.handledNet, plan.ipcScope, native)) {
                    is LandlockFdOutcome.Err ->
                        Landlock.classifyLandlockErrno("create ${plan.description}", created.errno, fallback)
                    is LandlockFdOutcome.Ok ->
                        populateAndEnforce(created.fd, plan, native, fallback, onRestrictionApplied, populate)
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun populateAndEnforce(
        rulesetFd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>,
        plan: LandlockPlan,
        native: NativeEngine,
        fallback: Platform.FallbackBehavior,
        onRestrictionApplied: () -> Unit,
        populate: context(NativeArena) (LandlockRuleset<RulesetState.Building>) -> Unit,
    ): LandlockApplyResult =
        rulesetFd.use(native.fileSystem) { ownedFd ->
            val ruleset = LandlockRuleset<RulesetState.Building>(ownedFd, native)
            populate(ruleset)
            when (
                val enforced =
                    enforce(
                        ruleset = ruleset,
                        profile = plan.profile,
                        processWide = plan.processWide,
                        logNewExec = plan.logNewExec,
                        onRestrictionApplied = onRestrictionApplied,
                    )
            ) {
                is LandlockRestrictOutcome.Ok -> LandlockApplyResult.Applied
                is LandlockRestrictOutcome.Err ->
                    Landlock.classifyLandlockErrno("enforce ${plan.description}", enforced.errno, fallback)
            }
        }

    internal fun mapCreateRulesetOutcome(res: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>): LandlockFdOutcome =
        when (res) {
            is LinuxNative.SyscallResult.Success ->
                LandlockFdOutcome.Ok(res.getFdOrThrow("create ruleset", FileDescriptorRole.Ruleset))
            is LinuxNative.SyscallResult.Error -> LandlockFdOutcome.Err(res.errno, res.rawValue)
        }
}
