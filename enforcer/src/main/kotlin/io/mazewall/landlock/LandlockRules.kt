package io.mazewall.landlock

import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.TcpPortPolicy
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.LandlockNetPortAttrSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.openPath
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.lifecycle.SandboxedPath
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import java.io.File
import java.util.TreeMap
import java.util.logging.Logger

// @ref: docs/architecture/enforcer-landlock-workers.md — Landlock ruleset construction, ABI checks, and TCP port scoping

internal object LandlockRules {
    internal const val ABI_REFER: Int = 2
    internal const val ABI_TRUNCATE: Int = 3
    internal const val ABI_NET: Int = 4
    internal const val ABI_IOCTL_DEV: Int = 5

    private val logger = Logger.getLogger(LandlockRules::class.java.name)

    private sealed interface OpenResult {
        data class Success(
            val fd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
            val isFallback: Boolean,
        ) : OpenResult

        data class Error(
            val errno: Int,
        ) : OpenResult
    }

    internal fun handlesFilesystemWhenApplied(policy: PolicyDefinition<*>): Boolean = policy.enforceFilesystemLandlock || !policy.requiresLandlockNet

    internal fun getFilesystemAccessMask(
        abi: Int,
        policy: PolicyDefinition<*>,
        fallback: Platform.FallbackBehavior,
    ): Long {
        if (!handlesFilesystemWhenApplied(policy)) return 0L
        Landlock.validateFilesystemAbiSupport(abi, policy, fallback)
        return Landlock.getFullAccessMask(abi)
    }

    internal fun getNetAccessMask(
        abi: Int,
        policy: PolicyDefinition<*>,
    ): Long {
        if (abi < ABI_NET) return 0L
        var mask = 0L
        if (!policy.isSyscallAllowed(Syscall.BIND) || policy.tcpBindPolicy is TcpPortPolicy.AllowPorts) {
            mask = mask or Landlock.LANDLOCK_ACCESS_NET_BIND_TCP
        }
        if (!policy.isSyscallAllowed(Syscall.CONNECT) || policy.tcpConnectPolicy is TcpPortPolicy.AllowPorts) {
            mask = mask or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP
        }
        return mask
    }

    internal fun collectNetPortGrants(policy: PolicyDefinition<*>): Map<Int, Long> {
        val grants = TreeMap<Int, Long>()
        val connectPolicy = policy.tcpConnectPolicy
        if (policy.isSyscallAllowed(Syscall.CONNECT) && connectPolicy is TcpPortPolicy.AllowPorts) {
            for (port in connectPolicy.ports) {
                grants[port] = (grants[port] ?: 0L) or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP
            }
        }
        val bindPolicy = policy.tcpBindPolicy
        if (policy.isSyscallAllowed(Syscall.BIND) && bindPolicy is TcpPortPolicy.AllowPorts) {
            for (port in bindPolicy.ports) {
                grants[port] = (grants[port] ?: 0L) or Landlock.LANDLOCK_ACCESS_NET_BIND_TCP
            }
        }
        return grants
    }

    context(arena: NativeArena)
    internal fun applyUserRules(
        ruleset: LandlockRuleset<RulesetState.Building>,
        policy: PolicyDefinition<*>,
        abi: Int,
        allFsRead: Long,
    ) {
        if (policy.enforceFilesystemLandlock) {
            policy.allowedFsReadPaths.forEach { addPathRule(ruleset, it, allFsRead) }
            val writeFlags =
                Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or
                    Landlock.LANDLOCK_ACCESS_FS_MAKE_REG or
                    Landlock.LANDLOCK_ACCESS_FS_MAKE_DIR or
                    Landlock.LANDLOCK_ACCESS_FS_REMOVE_FILE or
                    Landlock.LANDLOCK_ACCESS_FS_REMOVE_DIR or
                    if (abi >= ABI_TRUNCATE) Landlock.LANDLOCK_ACCESS_FS_TRUNCATE else 0L
            policy.allowedFsWritePaths.forEach { addPathRule(ruleset, it, writeFlags) }
            policy.allowedFsExecutePaths.forEach { addPathRule(ruleset, it, Landlock.LANDLOCK_ACCESS_FS_EXECUTE) }
        }
        applyNetPortRules(ruleset, policy, abi)
    }

    context(arena: NativeArena)
    private fun addPathRule(
        ruleset: LandlockRuleset<RulesetState.Building>,
        path: SandboxedPath,
        allowedAccess: Long,
    ) {
        val resolvedPath = path.value
        val openFlags = OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW)
        val initialResult = openPath(resolvedPath, openFlags, ruleset.native)

        val openRes = handleInitialOpenFailure(initialResult, resolvedPath, openFlags, allowedAccess, ruleset.native)
        val (pathFd, isFallback) =
            when (openRes) {
                is OpenResult.Success -> openRes.fd to openRes.isFallback
                is OpenResult.Error -> {
                    if (openRes.errno != NativeConstants.ENOENT) {
                        error("Could not open path $resolvedPath for landlock rule: errno ${openRes.errno}")
                    }
                    logger.warning("Could not open path $resolvedPath for landlock rule: errno ${openRes.errno}")
                    return
                }
            }

        pathFd.use(ruleset.native.fileSystem) {
            val finalAccess = Landlock.calculateFinalAccess(allowedAccess, isFallback, resolvedPath)
            addRuleToRulesetAndVerify(ruleset, pathFd, finalAccess, resolvedPath)
        }
    }

    context(arena: NativeArena)
    private fun handleInitialOpenFailure(
        res: LinuxNative.SyscallResult<Long, *>,
        resolvedPath: String,
        flags: OpenFlags,
        allowedAccess: Long,
        native: NativeEngine,
    ): OpenResult =
        when (res) {
            is LinuxNative.SyscallResult.Success -> OpenResult.Success(res.getFdOrThrow("open path", FileDescriptorRole.OPath), false)
            is LinuxNative.SyscallResult.Error ->
                if (res.errno == NativeConstants.ENOENT) {
                    openWriteFallbackParent(res.errno, resolvedPath, flags, allowedAccess, native)
                } else {
                    OpenResult.Error(res.errno)
                }
        }

    context(arena: NativeArena)
    private fun openWriteFallbackParent(
        errno: Int,
        resolvedPath: String,
        flags: OpenFlags,
        allowedAccess: Long,
        native: NativeEngine,
    ): OpenResult {
        val parentPath = File(resolvedPath).parent ?: "/"
        val hasCreationRights =
            (
                allowedAccess and (
                    Landlock.LANDLOCK_ACCESS_FS_MAKE_REG or
                        Landlock.LANDLOCK_ACCESS_FS_MAKE_DIR or
                        Landlock.LANDLOCK_ACCESS_FS_MAKE_CHAR or
                        Landlock.LANDLOCK_ACCESS_FS_MAKE_SOCK or
                        Landlock.LANDLOCK_ACCESS_FS_MAKE_FIFO or
                        Landlock.LANDLOCK_ACCESS_FS_MAKE_BLOCK or
                        Landlock.LANDLOCK_ACCESS_FS_MAKE_SYM
                )
            ) != 0L
        if (resolvedPath.endsWith(" (deleted)") || !hasCreationRights || parentPath == "/") {
            return OpenResult.Error(errno)
        }
        logger.info("Path $resolvedPath does not exist, falling back to parent directory: $parentPath")
        val fallbackFlags =
            OpenFlags((flags.value or NativeConstants.O_PATH or NativeConstants.O_CLOEXEC) and NativeConstants.O_NOFOLLOW.inv())
        return when (val openResult = openPath(parentPath, fallbackFlags, native)) {
            is LinuxNative.SyscallResult.Success -> OpenResult.Success(openResult.getFdOrThrow("open path", FileDescriptorRole.OPath), true)
            is LinuxNative.SyscallResult.Error -> OpenResult.Error(openResult.errno)
        }
    }

    context(arena: NativeArena)
    private fun addRuleToRulesetAndVerify(
        ruleset: LandlockRuleset<RulesetState.Building>,
        pathFd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
        access: Long,
        path: String,
    ) {
        when (val res = Landlock.addRuleToRuleset(ruleset, pathFd, access)) {
            is Landlock.AddRuleResult.Success -> Unit
            is Landlock.AddRuleResult.Error -> error("landlock_add_rule failed for $path with errno ${res.errno}")
        }
    }

    context(arena: NativeArena)
    internal fun applyNetPortRules(
        ruleset: LandlockRuleset<RulesetState.Building>,
        policy: PolicyDefinition<*>,
        abi: Int,
    ) {
        val grants = collectNetPortGrants(policy)
        if (grants.isEmpty()) return
        check(abi >= ABI_NET) { "Landlock TCP port rules require Landlock ABI 4+ (current ABI v$abi)" }
        val handledNet = getNetAccessMask(abi, policy)
        for ((port, accessMask) in grants) {
            check((handledNet and accessMask) == accessMask) {
                "Landlock net port rule mask $accessMask is not covered by handled_access_net $handledNet"
            }
            when (val added = addNetPortRule(ruleset, port, accessMask)) {
                is Landlock.AddRuleResult.Success -> Unit
                is Landlock.AddRuleResult.Error ->
                    error("landlock_add_rule(NET_PORT=$port, access=$accessMask) failed with errno=${added.errno}")
            }
        }
    }

    context(arena: NativeArena)
    internal fun addNetPortRule(
        ruleset: LandlockRuleset<RulesetState.Building>,
        port: Int,
        accessMask: Long,
    ): Landlock.AddRuleResult {
        val portAttr = LandlockNetPortAttrSegment.allocate()
        portAttr.setAllowedAccess(accessMask)
        portAttr.setPort(port.toLong())
        val res =
            ruleset.native.raw.syscall(
                NativeConstants.LANDLOCK_ADD_RULE_NR,
                NativeArg.FdArg(ruleset.fd),
                NativeArg.LongArg(NativeConstants.LANDLOCK_RULE_NET_PORT.toLong()),
                NativeArg.MemoryArg(portAttr.managed),
                NativeArg.IntArg(0),
            )
        return when (res) {
            is LinuxNative.SyscallResult.Success -> Landlock.AddRuleResult.Success
            is LinuxNative.SyscallResult.Error -> {
                if (res.errno == NativeConstants.ENOSYS ||
                    res.errno == NativeConstants.EOPNOTSUPP ||
                    res.errno == NativeConstants.ENOPKG
                ) {
                    val errnoName =
                        when (res.errno) {
                            NativeConstants.ENOSYS -> "ENOSYS"
                            NativeConstants.EOPNOTSUPP -> "EOPNOTSUPP"
                            NativeConstants.ENOPKG -> "ENOPKG"
                            else -> "UNKNOWN"
                        }
                    throw UnsupportedKernelFeatureException(
                        "landlock_add_rule failed with $errnoName. Landlock network port rules require Linux 6.7+ (ABI v4+).",
                    )
                }
                Landlock.AddRuleResult.Error(res.errno)
            }
        }
    }
}
