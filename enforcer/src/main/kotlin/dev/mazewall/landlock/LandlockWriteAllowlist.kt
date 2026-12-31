package dev.mazewall.landlock

import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.enforcer.api.TcpPortPolicy
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.diagnostics.MazewallEvents
import dev.mazewall.enforcer.diagnostics.requirePlatformThread
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.openPath
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.SandboxedPath
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/**
 * Installs an irreversible process-wide or thread-local Landlock write-allowlist lockdown.
 *
 * Unlike read+write worker sandboxes, write-allowlist lockdown only places write/mutation rights
 * (and optional `EXECUTE` / `NET_BIND_TCP` / `NET_CONNECT_TCP`) in `handled_access_*`. Unhandled
 * read rights (`READ_FILE`, `READ_DIR`) remain implicitly unrestricted across the process without
 * duplicating classpath or JDK rules.
 */
internal object LandlockWriteAllowlist {
    internal const val ABI_TSYNC: Int = LandlockAbiProfile.ABI_TSYNC

    private val STDIO_SYMLINK_PATHS: Set<String> = setOf("/dev/stdin", "/dev/stdout", "/dev/stderr")

    internal data class WriteAllowlistReceipt(
        val abiVersion: Int,
        val processWide: Boolean,
        val appliedRuleCount: Int,
        val deniedTcpBind: Boolean,
        val handledFilesystemAccessMask: Long,
        val handledNetworkAccessMask: Long = 0L,
    )

    internal fun install(spec: ProcessLockdown.LandlockSpec): WriteAllowlistReceipt =
        ContainmentStateRegistry.withProcessWriteLock {
            install(spec, underProcessWriteLock = true)
        }

    internal fun install(
        spec: ProcessLockdown.LandlockSpec,
        underProcessWriteLock: Boolean,
    ): WriteAllowlistReceipt {
        check(underProcessWriteLock) { "Caller must hold ContainmentStateRegistry.withProcessWriteLock" }
        requirePlatformThread()
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        if (!environment.platform.isLinux) {
            throw UnsupportedOperationException("Mazewall Landlock process write-allowlist requires Linux.")
        }
        val tsync = spec.scope == ProcessLockdown.LandlockProcessScope.PROCESS_WIDE_TSYNC
        val abi = requireLandlockAbi(environment.platform.capabilities.landlockCapability, tsync)
        val handleFsWrites = spec.readOnlyFilesystem || spec.writablePaths.isNotEmpty()
        val handleExecute = spec.denyExecute || spec.allowedExecutePaths.isNotEmpty()
        val handledFs =
            if (handleFsWrites) {
                handledWriteFsMask(abi, handleExecute)
            } else if (handleExecute) {
                Landlock.LANDLOCK_ACCESS_FS_EXECUTE
            } else {
                0L
            }
        val handledNet = handledNetMask(abi, spec)
        val resolvedRules = resolveRules(spec, abi)
        val netPortRules = resolveNetPortRules(spec)

        return enforceLocked(
            native = environment.native,
            spec = spec,
            tsync = tsync,
            profile = LandlockAbiProfile(abi),
            handledFs = handledFs,
            handledNet = handledNet,
            resolvedRules = resolvedRules,
            netPortRules = netPortRules,
        )
    }

    internal fun handledWriteFsMask(
        abi: Int,
        handleExecute: Boolean,
    ): Long = LandlockAbiProfile(abi).handledWriteFsMask(handleExecute)

    internal fun dirWriteMask(abi: Int): Long = LandlockAbiProfile(abi).writeAllowlistDirMask()

    internal fun fileWriteMask(abi: Int): Long = LandlockAbiProfile(abi).writeAllowlistFileMask()

    internal fun handledNetMask(
        abi: Int,
        denyTcpBind: Boolean,
    ): Long {
        if (!denyTcpBind) return 0L
        requireNetAbi(abi, "Landlock TCP bind restriction")
        return Landlock.LANDLOCK_ACCESS_NET_BIND_TCP
    }

    internal fun handledNetMask(
        abi: Int,
        spec: ProcessLockdown.LandlockSpec,
    ): Long {
        var mask = 0L
        if (spec.denyTcpBind || spec.allowedTcpBindPorts.isNotEmpty()) {
            mask = mask or Landlock.LANDLOCK_ACCESS_NET_BIND_TCP
        }
        if (spec.allowedTcpConnectPorts.isNotEmpty()) {
            mask = mask or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP
        }
        if (mask != 0L) {
            requireNetAbi(abi, "Landlock TCP port restriction")
        }
        return mask
    }

    private fun requireNetAbi(
        abi: Int,
        description: String,
    ) {
        if (abi < LandlockRules.ABI_NET) {
            throw UnsupportedKernelFeatureException(
                "$description requires Landlock ABI v${LandlockRules.ABI_NET} (Linux 6.7+); " +
                    "kernel supports ABI v$abi.",
            )
        }
    }

    private fun requireLandlockAbi(
        capability: KernelCapability<Int>,
        tsync: Boolean,
    ): Int {
        val abi = resolveAvailableAbi(capability)
        if (tsync && abi < ABI_TSYNC) {
            throw UnsupportedKernelFeatureException(
                "Process-wide Landlock requires ABI v$ABI_TSYNC with LANDLOCK_RESTRICT_SELF_TSYNC. " +
                    "This kernel supports ABI v$abi.",
            )
        }
        return abi
    }

    private fun resolveAvailableAbi(capability: KernelCapability<Int>): Int {
        val abi =
            when (capability) {
                is KernelCapability.Available -> capability.value
                KernelCapability.Unsupported -> 0
                is KernelCapability.Rejected ->
                    error("Landlock capability probe rejected (errno=${capability.errno}).")
                is KernelCapability.ProbeFailed ->
                    throw IllegalStateException("Landlock capability probe failed.", capability.cause)
            }
        if (abi < 1) {
            throw UnsupportedKernelFeatureException("Landlock LSM is not supported on this kernel.")
        }
        return abi
    }

    private data class PathRuleMasks(
        val fileMask: Long,
        val dirMask: Long,
    ) {
        fun resolve(isDir: Boolean): Long = if (isDir) dirMask else fileMask
    }

    private fun resolveRules(
        spec: ProcessLockdown.LandlockSpec,
        abi: Int,
    ): Map<Path, PathRuleMasks> {
        val rules = LinkedHashMap<Path, PathRuleMasks>()
        val fileWrite = fileWriteMask(abi)
        val dirWrite = dirWriteMask(abi)
        for (rawPath in spec.writablePaths) {
            val resolved = resolvePathOrNullIfStdio(rawPath) ?: continue
            val existing = rules[resolved]
            rules[resolved] =
                if (existing == null) {
                    PathRuleMasks(fileWrite, dirWrite)
                } else {
                    PathRuleMasks(existing.fileMask or fileWrite, existing.dirMask or dirWrite)
                }
        }
        for (rawPath in spec.allowedExecutePaths) {
            val resolved = resolvePathOrNullIfStdio(rawPath) ?: continue
            val existing = rules[resolved]
            val exec = Landlock.LANDLOCK_ACCESS_FS_EXECUTE
            rules[resolved] =
                if (existing == null) {
                    PathRuleMasks(exec, exec)
                } else {
                    PathRuleMasks(existing.fileMask or exec, existing.dirMask or exec)
                }
        }
        return rules
    }

    private fun resolveNetPortRules(spec: ProcessLockdown.LandlockSpec): Map<Int, Long> {
        val grants = LinkedHashMap<Int, Long>()
        if (!spec.denyTcpBind) {
            for (port in spec.allowedTcpBindPorts) {
                grants[port] = (grants[port] ?: 0L) or Landlock.LANDLOCK_ACCESS_NET_BIND_TCP
            }
        }
        for (port in spec.allowedTcpConnectPorts) {
            grants[port] = (grants[port] ?: 0L) or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP
        }
        return grants
    }

    private fun resolvePathOrNullIfStdio(rawPath: Path): Path? {
        val normalizedText = rawPath.normalize().toString()
        val isStdio = normalizedText in STDIO_SYMLINK_PATHS
        return try {
            val resolved = rawPath.toRealPath()
            if (Files.exists(resolved, LinkOption.NOFOLLOW_LINKS)) resolved else missingPathResult(rawPath, isStdio, null)
        } catch (ioe: IOException) {
            missingPathResult(rawPath, isStdio, ioe)
        }
    }

    private fun missingPathResult(
        rawPath: Path,
        isStdio: Boolean,
        cause: IOException?,
    ): Path? {
        if (isStdio) return null
        throw IllegalArgumentException("Write-allowlist path does not exist or cannot be resolved: $rawPath", cause)
    }

    private fun enforceLocked(
        native: NativeEngine,
        spec: ProcessLockdown.LandlockSpec,
        tsync: Boolean,
        profile: LandlockAbiProfile,
        handledFs: Long,
        handledNet: Long,
        resolvedRules: Map<Path, PathRuleMasks>,
        netPortRules: Map<Int, Long>,
    ): WriteAllowlistReceipt {
        var appliedRuleCount = 0
        val plan =
            LandlockPlan(
                profile = profile,
                handledFs = handledFs,
                handledNet = handledNet,
                processWide = tsync,
                description = "write-allowlist ruleset",
            )
        LandlockApplier
            .apply(plan = plan, native = native, fallback = Platform.FallbackBehavior.FAIL) { ruleset ->
                appliedRuleCount = addPathRules(ruleset, resolvedRules, native) + addNetPortRules(ruleset, netPortRules)
            }.orThrow()
        recordContainmentState(spec, tsync, handledFs)
        MazewallEvents.emit(MazewallEvents.LandlockApplied(processWide = tsync, abiVersion = profile.abi))
        return WriteAllowlistReceipt(
            abiVersion = profile.abi,
            processWide = tsync,
            appliedRuleCount = appliedRuleCount,
            deniedTcpBind = spec.denyTcpBind && (handledNet and Landlock.LANDLOCK_ACCESS_NET_BIND_TCP) != 0L,
            handledFilesystemAccessMask = handledFs,
            handledNetworkAccessMask = handledNet,
        )
    }

    private fun recordContainmentState(
        spec: ProcessLockdown.LandlockSpec,
        tsync: Boolean,
        handledFs: Long,
    ) {
        val bindPolicy =
            when {
                spec.denyTcpBind -> TcpPortPolicy.DENY_ALL
                spec.allowedTcpBindPorts.isNotEmpty() -> TcpPortPolicy.AllowPorts(spec.allowedTcpBindPorts)
                else -> TcpPortPolicy.Unrestricted
            }
        val connectPolicy =
            if (spec.allowedTcpConnectPorts.isNotEmpty()) {
                TcpPortPolicy.AllowPorts(spec.allowedTcpConnectPorts)
            } else {
                TcpPortPolicy.Unrestricted
            }
        val marker =
            PolicyDefinition<PolicyScope.ProcessWideSafe>(
                defaultAction = dev.mazewall.platform.syscall.SeccompAction.ACT_ALLOW,
                syscallActions = emptyMap(),
                allowMmapExec = true,
                allowNonThreadClone = true,
                allowUnsafePrctl = true,
                lockIntelCet = false,
                allowedFsReadPaths = emptySet(),
                allowedFsWritePaths = spec.writablePaths.map { SandboxedPath.of(it.toString(), true) }.toSet(),
                enforceFilesystemLandlock = handledFs != 0L,
                customViolationPhrases = emptyList(),
                customViolationRegexes = emptyList(),
                allowedFsExecutePaths = spec.allowedExecutePaths.map { SandboxedPath.of(it.toString(), true) }.toSet(),
                tcpConnectPolicy = connectPolicy,
                tcpBindPolicy = bindPolicy,
            )
        if (tsync) {
            ContainmentStateRegistry.updateProcessState { it.withLandlockPolicy(marker) }
        } else {
            ContainmentStateRegistry.threadState = ContainmentStateRegistry.threadState.withLandlockPolicy(marker)
        }
    }

    context(arena: NativeArena)
    private fun addPathRules(
        ruleset: LandlockRuleset<RulesetState.Building>,
        resolvedRules: Map<Path, PathRuleMasks>,
        native: NativeEngine,
    ): Int {
        val openFlags = OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW)
        var applied = 0
        for ((resolved, ruleMasks) in resolvedRules) {
            val openResult = openPath(resolved.toString(), openFlags, native)
            val pathFd = openResult.getFdOrThrow("open write-allowlist path '$resolved'", FileDescriptorRole.OPath)
            val _ = pathFd.use(native.fileSystem) { fd ->
                val isDir = Landlock.classifyOpenedPathOrThrow(fd, resolved.toString(), native)
                val mask = ruleMasks.resolve(isDir)
                when (val added = Landlock.addRuleToRuleset(ruleset, fd, mask)) {
                    Landlock.AddRuleResult.Success -> {
                        applied++
                    }
                    is Landlock.AddRuleResult.Error -> {
                        Landlock
                            .classifyLandlockErrno(
                                "add write-allowlist rule for '$resolved'",
                                added.errno,
                                Platform.FallbackBehavior.FAIL,
                            ).orThrow()
                    }
                }
            }
        }
        return applied
    }

    context(arena: NativeArena)
    private fun addNetPortRules(
        ruleset: LandlockRuleset<RulesetState.Building>,
        netPortRules: Map<Int, Long>,
    ): Int {
        var applied = 0
        for ((port, mask) in netPortRules) {
            when (val added = LandlockRules.addNetPortRule(ruleset, port, mask)) {
                Landlock.AddRuleResult.Success -> {
                    applied++
                }
                is Landlock.AddRuleResult.Error -> {
                    Landlock
                        .classifyLandlockErrno(
                            "add TCP port rule for port $port",
                            added.errno,
                            Platform.FallbackBehavior.FAIL,
                        ).orThrow()
                }
            }
        }
        return applied
    }
}
