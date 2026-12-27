package io.mazewall.landlock

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.KernelCapability
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.TcpPortPolicy
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.diagnostics.MazewallEvents
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.openPath
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.lifecycle.SandboxedPath
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/**
 * Installs an irreversible process-wide or thread-local Landlock write-allowlist lockdown.
 *
 * Unlike read+write worker sandboxes, write-allowlist lockdown only places write/mutation rights
 * (and optional `EXECUTE` / `NET_BIND_TCP`) in `handled_access_*`. Unhandled read rights
 * (`READ_FILE`, `READ_DIR`) remain implicitly unrestricted across the process without duplicating
 * classpath or JDK rules.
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
    )

    internal fun install(spec: ProcessLockdown.WriteAllowlistSpec): WriteAllowlistReceipt {
        requirePlatformThread()
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        if (!environment.platform.isLinux) {
            throw UnsupportedOperationException("Mazewall Landlock process write-allowlist requires Linux.")
        }
        val abi = requireLandlockAbi(environment.platform.capabilities.landlockCapability, spec.tsync)
        val handleExecute = spec.denyExecute || spec.allowedExecutePaths.isNotEmpty()
        val handledFs = handledWriteFsMask(abi, handleExecute)
        val handledNet = handledNetMask(abi, spec.denyTcpBind)
        val resolvedRules = resolveRules(spec, abi)

        return ContainmentStateRegistry.withProcessWriteLock {
            enforceLocked(
                native = environment.native,
                spec = spec,
                profile = LandlockAbiProfile(abi),
                handledFs = handledFs,
                handledNet = handledNet,
                resolvedRules = resolvedRules,
            )
        }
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
        if (abi < LandlockRules.ABI_NET) {
            throw UnsupportedKernelFeatureException(
                "Landlock TCP bind restriction requires Landlock ABI v${LandlockRules.ABI_NET} (Linux 6.7+); " +
                    "kernel supports ABI v$abi.",
            )
        }
        return Landlock.LANDLOCK_ACCESS_NET_BIND_TCP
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
        spec: ProcessLockdown.WriteAllowlistSpec,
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
        spec: ProcessLockdown.WriteAllowlistSpec,
        profile: LandlockAbiProfile,
        handledFs: Long,
        handledNet: Long,
        resolvedRules: Map<Path, PathRuleMasks>,
    ): WriteAllowlistReceipt {
        var appliedRuleCount = 0
        val plan =
            LandlockPlan(
                profile = profile,
                handledFs = handledFs,
                handledNet = handledNet,
                processWide = spec.tsync,
                description = "write-allowlist ruleset",
            )
        LandlockApplier
            .apply(plan = plan, native = native, fallback = Platform.FallbackBehavior.FAIL) { ruleset ->
                appliedRuleCount = addPathRules(ruleset, resolvedRules, native)
            }.orThrow()
        recordContainmentState(spec)
        MazewallEvents.emit(MazewallEvents.LandlockApplied(processWide = spec.tsync, abiVersion = profile.abi))
        return WriteAllowlistReceipt(
            abiVersion = profile.abi,
            processWide = spec.tsync,
            appliedRuleCount = appliedRuleCount,
            deniedTcpBind = handledNet != 0L,
            handledFilesystemAccessMask = handledFs,
        )
    }

    private fun recordContainmentState(spec: ProcessLockdown.WriteAllowlistSpec) {
        val marker =
            PolicyDefinition<PolicyScope.ProcessWideSafe>(
                defaultAction = io.mazewall.platform.syscall.SeccompAction.ACT_ALLOW,
                syscallActions = emptyMap(),
                allowMmapExec = true,
                allowNonThreadClone = true,
                allowUnsafePrctl = true,
                lockIntelCet = false,
                allowedFsReadPaths = emptySet(),
                allowedFsWritePaths = spec.writablePaths.map { SandboxedPath.of(it.toString(), true) }.toSet(),
                enforceFilesystemLandlock = true,
                customViolationPhrases = emptyList(),
                customViolationRegexes = emptyList(),
                allowedFsExecutePaths = spec.allowedExecutePaths.map { SandboxedPath.of(it.toString(), true) }.toSet(),
                tcpConnectPolicy = TcpPortPolicy.Unrestricted,
                tcpBindPolicy = if (spec.denyTcpBind) TcpPortPolicy.DENY_ALL else TcpPortPolicy.Unrestricted,
            )
        if (spec.tsync) {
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
}
