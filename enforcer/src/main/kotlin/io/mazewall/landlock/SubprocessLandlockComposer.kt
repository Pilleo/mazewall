@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.landlock

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.PathPin
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.openPath
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.fd.close
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.subprocess.ElfLinkage
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.logging.Logger

internal data class SealedHelperLandlockConfig(
    val javaHome: Path,
    val helperClasspath: List<Path>,
    val catalogSpecs: List<ProcessSandboxSpec>,
    val executableLinkages: Map<Path, ElfLinkage>,
)

internal sealed interface SubprocessLandlockRuleset : Retireable {
    data object Skipped : SubprocessLandlockRuleset {
        override fun retire() = Unit
    }

    class Prepared internal constructor(
        internal val ruleset: LandlockRuleset<RulesetState.Building>,
        internal val abi: Int,
        internal val netRestricted: Boolean,
        internal val ipcScoped: Boolean,
    ) : SubprocessLandlockRuleset {
        fun enforce(logNewExec: Boolean = false): LandlockApplyResult =
            when (val outcome = LandlockApplier.enforce(ruleset, LandlockAbiProfile(abi), processWide = false, logNewExec = logNewExec)) {
                is LandlockRestrictOutcome.Ok -> LandlockApplyResult.Applied
                is LandlockRestrictOutcome.Err ->
                    Landlock.classifyLandlockErrno(
                        op = "landlock_restrict_self",
                        errno = outcome.errno,
                        fallback = Platform.FallbackBehavior.FAIL,
                    )
            }

        override fun retire() {
            if (ruleset.fd.isLiveForIo()) {
                ruleset.fd.close(ruleset.native.fileSystem)
            }
        }
    }
}

/**
 * Discovers system TLS CA trust roots and resolves symlink target ancestors so
 * Landlock `O_NOFOLLOW` rules cover both `/etc/ssl/certs` and RPM `/etc/pki/ca-trust` layouts.
 */
internal object SystemTlsCertDiscovery {
    private const val MAX_CERT_WALK_DEPTH = 2

    private val DEFAULT_CERT_ROOTS: List<Path> =
        listOf(
            "/etc/ssl/certs",
            "/etc/ca-certificates",
            "/usr/share/ca-certificates",
            "/etc/pki/tls/certs",
            "/etc/pki/ca-trust",
        ).map(Path::of)

    internal fun discoverTrustPaths(roots: List<Path> = DEFAULT_CERT_ROOTS): Set<Path> {
        val discovered = LinkedHashSet<Path>()
        for (root in roots) {
            if (!Files.exists(root)) continue
            val realRoot = root.toRealPath()
            discovered.add(realRoot)
            collectSymlinkTargetRoots(root, discovered)
        }
        check(discovered.isNotEmpty()) {
            "No system TLS CA trust roots were found under: ${roots.joinToString()}"
        }
        return discovered
    }

    private fun collectSymlinkTargetRoots(
        root: Path,
        discovered: MutableSet<Path>,
    ) {
        if (!Files.isDirectory(root)) return
        Files.walk(root, MAX_CERT_WALK_DEPTH).use { entries ->
            val iterator = entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (!Files.isSymbolicLink(entry)) continue
                resolveSymlinkTargetRoot(entry)?.let(discovered::add)
            }
        }
    }

    private fun resolveSymlinkTargetRoot(link: Path): Path? =
        try {
            val resolved = link.toRealPath()
            if (Files.isDirectory(resolved)) resolved else resolved.parent?.toRealPath()
        } catch (_: IOException) {
            null
        }
}

/**
 * Builds per-subprocess Landlock rulesets with single-binary `PT_INTERP` pinning,
 * `ProcAccess`, ABI-negotiated L4 TCP port scoping, and ABI v6 signal/abstract-UNIX scoping.
 */
@io.mazewall.platform.lifecycle.MazewallInternal
public object SubprocessLandlockComposer {
    private const val ABI_MIN_LANDLOCK = LandlockAbiProfile.ABI_MIN
    private const val ABI_TRUNCATE = LandlockAbiProfile.ABI_TRUNCATE
    private const val ABI_NET = LandlockAbiProfile.ABI_NET
    private const val ABI_IPC_SCOPING = LandlockAbiProfile.ABI_IPC_SCOPING

    @io.mazewall.platform.lifecycle.MazewallInternal
    public val SYSTEM_LIB_DIRS: List<Path> = listOf("/lib", "/lib64", "/usr/lib", "/usr/lib64").map(Path::of)

    @io.mazewall.platform.lifecycle.MazewallInternal
    public val LD_SO_CACHE: Path = Path.of("/etc/ld.so.cache")
    internal val READ_WRITE_CHAR_DEVICES: List<Path> = listOf("/dev/null", "/dev/zero").map(Path::of)
    internal val READ_ONLY_CHAR_DEVICES: List<Path> = listOf("/dev/urandom", "/dev/random").map(Path::of)

    @io.mazewall.platform.lifecycle.MazewallInternal
    public val SAFE_CHAR_DEVICES: List<Path> = READ_WRITE_CHAR_DEVICES + READ_ONLY_CHAR_DEVICES
    internal val PROC_SYSINFO_FILES: List<Path> = listOf("/proc/cpuinfo", "/proc/meminfo").map(Path::of)

    private val logger = Logger.getLogger(SubprocessLandlockComposer::class.java.name)

    internal fun prepare(
        spec: ProcessSandboxSpec,
        executableLinkages: Map<Path, ElfLinkage>,
        abi: Int,
        native: NativeEngine,
        pinnedPaths: Map<Path, PathPin> = emptyMap(),
        readExecutePaths: Set<Path> = emptySet(),
    ): SubprocessLandlockRuleset {
        if (abi < ABI_MIN_LANDLOCK) {
            return handleMissingLandlock(spec.degradedPolicy)
        }
        val netPorts = resolveAllowedTcpPorts(spec.networkPolicy, abi, spec.degradedPolicy)
        val accessFs = Landlock.getFullAccessMask(abi)
        val accessNet = netAccessMask(netPorts)
        val ipcScope = if (abi >= ABI_IPC_SCOPING) LandlockIpcScope.SIGNALS_AND_ABSTRACT_UNIX else LandlockIpcScope.NONE
        val pathGrants = collectPathGrants(spec, executableLinkages, abi, pinnedPaths, readExecutePaths)

        return NativeArena.ofConfined().use { arena ->
            with(arena) {
                val ruleset = createBuildingRuleset(accessFs, accessNet, abi, ipcScope, native)
                ResourceRetirement.runWithRollback(
                    action = {
                        addPathGrants(ruleset, pathGrants)
                        addNetPortGrants(ruleset, netPorts)
                        SubprocessLandlockRuleset.Prepared(
                            ruleset = ruleset,
                            abi = abi,
                            netRestricted = netPorts != null,
                            ipcScoped = ipcScope != LandlockIpcScope.NONE,
                        )
                    },
                    rollback = { ruleset.fd.close(native.fileSystem) },
                )
            }
        }
    }

    /** Prepares the irreversible Layer 1 Landlock ceiling for a pure-JVM `SealedProcessSpawner` helper. */
    internal fun prepareSealedHelperCeiling(
        config: SealedHelperLandlockConfig,
        abi: Int,
        native: NativeEngine,
    ): SubprocessLandlockRuleset.Prepared {
        if (abi < ABI_MIN_LANDLOCK) {
            throw UnsupportedKernelFeatureException(
                "Landlock LSM ABI v$ABI_MIN_LANDLOCK+ is required for SealedProcessSpawner helper (current ABI v$abi)",
            )
        }
        val netPorts = resolveUnionHelperTcpPorts(config.catalogSpecs, abi)
        val accessFs = Landlock.getFullAccessMask(abi)
        val accessNet = if (abi >= ABI_NET) LANDLOCK_ALL_NET_ACCESS else 0L
        val ipcScope = if (abi >= ABI_IPC_SCOPING) LandlockIpcScope.SIGNALS_AND_ABSTRACT_UNIX else LandlockIpcScope.NONE
        val pathGrants = collectHelperCeilingPathGrants(config, abi)

        return NativeArena.ofConfined().use { arena ->
            with(arena) {
                val ruleset = createBuildingRuleset(accessFs, accessNet, abi, ipcScope, native)
                ResourceRetirement.runWithRollback(
                    action = {
                        addPathGrants(ruleset, pathGrants)
                        addNetPortGrants(ruleset, netPorts)
                        SubprocessLandlockRuleset.Prepared(
                            ruleset = ruleset,
                            abi = abi,
                            netRestricted = abi >= ABI_NET,
                            ipcScoped = ipcScope != LandlockIpcScope.NONE,
                        )
                    },
                    rollback = { ruleset.fd.close(native.fileSystem) },
                )
            }
        }
    }

    private fun resolveUnionHelperTcpPorts(
        catalogSpecs: List<ProcessSandboxSpec>,
        abi: Int,
    ): Set<Int>? {
        val unionPorts = LinkedHashSet<Int>()
        for (spec in catalogSpecs) {
            val net = spec.networkPolicy
            if (net is ProcessNetworkPolicy.AllowTcpConnect) {
                unionPorts.addAll(net.ports)
            }
        }
        if (unionPorts.isNotEmpty() && abi < ABI_NET) {
            throw UnsupportedKernelFeatureException(
                "AllowTcpConnect requires Landlock ABI v$ABI_NET+ (Linux 6.7+); current ABI is v$abi",
            )
        }
        return if (abi >= ABI_NET) unionPorts else null
    }

    private fun collectHelperCeilingPathGrants(
        config: SealedHelperLandlockConfig,
        abi: Int,
    ): Map<Path, PathGrantMasks> {
        val grants = LinkedHashMap<Path, PathGrantMasks>()
        addExecutableUnionGrants(config, grants)
        addSystemLibraryGrants(grants)
        addCharDeviceGrants(abi, grants)
        addReadOnlyGrants(setOf(config.javaHome) + config.helperClasspath, grants)
        for (spec in config.catalogSpecs) {
            addProcGrants(spec.procAccess, grants)
            addReadOnlyGrants(spec.readOnlyPaths, grants)
            val _ = addReadWriteGrants(spec.readWritePaths, abi, grants)
        }
        return grants
    }

    private fun addExecutableUnionGrants(
        config: SealedHelperLandlockConfig,
        grants: MutableMap<Path, PathGrantMasks>,
    ) {
        val execAccess = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_EXECUTE
        config.executableLinkages.forEach { (resolvedExec, linkage) ->
            mergeGrant(grants, resolvedExec, execAccess, PathPin.UnpinnedDirectory)
            if (linkage is ElfLinkage.Dynamic) {
                mergeGrant(grants, linkage.resolvedInterpreter, execAccess, PathPin.UnpinnedDirectory)
            }
        }
    }

    private val LANDLOCK_ALL_NET_ACCESS: Long
        get() = Landlock.LANDLOCK_ACCESS_NET_BIND_TCP or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP

    private fun handleMissingLandlock(degradedPolicy: ProcessDegradedPolicy): SubprocessLandlockRuleset {
        val message = "Landlock LSM is unavailable on this kernel (ABI < $ABI_MIN_LANDLOCK)"
        return when (degradedPolicy) {
            ProcessDegradedPolicy.STRICT -> throw UnsupportedKernelFeatureException(message)
            ProcessDegradedPolicy.BEST_EFFORT_LINUX -> {
                logger.warning("$message; continuing with Seccomp-BPF only under BEST_EFFORT_LINUX")
                SubprocessLandlockRuleset.Skipped
            }
        }
    }

    internal fun resolveAllowedTcpPorts(
        networkPolicy: ProcessNetworkPolicy,
        abi: Int,
        degradedPolicy: ProcessDegradedPolicy,
    ): Set<Int>? =
        when (networkPolicy) {
            is ProcessNetworkPolicy.AllowTcpConnect -> {
                if (abi >= ABI_NET) {
                    networkPolicy.ports
                } else {
                    val message = "AllowTcpConnect requires Landlock ABI v$ABI_NET+ (Linux 6.7+); current ABI is v$abi"
                    when (degradedPolicy) {
                        ProcessDegradedPolicy.STRICT -> throw UnsupportedKernelFeatureException(message)
                        ProcessDegradedPolicy.BEST_EFFORT_LINUX ->
                            logger.warning("$message; omitting TCP port filtering under BEST_EFFORT_LINUX")
                    }
                    null
                }
            }
            ProcessNetworkPolicy.DenyAll,
            is ProcessNetworkPolicy.PreConnectedProxy,
            -> if (abi >= ABI_NET) emptySet() else null
            ProcessNetworkPolicy.Unrestricted -> null
        }

    internal fun netAccessMask(netPorts: Set<Int>?): Long =
        if (netPorts == null) {
            0L
        } else {
            Landlock.LANDLOCK_ACCESS_NET_BIND_TCP or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP
        }

    context(arena: NativeArena)
    private fun createBuildingRuleset(
        accessFs: Long,
        accessNet: Long,
        abi: Int,
        ipcScope: LandlockIpcScope,
        native: NativeEngine,
    ): LandlockRuleset<RulesetState.Building> =
        LandlockApplier.createBuildingRuleset(
            plan =
                LandlockPlan(
                    profile = LandlockAbiProfile(abi),
                    handledFs = accessFs,
                    handledNet = accessNet,
                    ipcScope = ipcScope,
                    description = "subprocess",
                ),
            native = native,
        )

    internal fun collectPathGrants(
        spec: ProcessSandboxSpec,
        executableLinkages: Map<Path, ElfLinkage>,
        abi: Int,
        pinnedPaths: Map<Path, PathPin> = emptyMap(),
        readExecutePaths: Set<Path> = emptySet(),
    ): Map<Path, PathGrantMasks> {
        val grants = LinkedHashMap<Path, PathGrantMasks>()
        addExecutableGrants(spec, executableLinkages, grants)
        if (spec.includeSystemLibraries) {
            addSystemLibraryGrants(grants)
        }
        addCharDeviceGrants(abi, grants)
        addProcGrants(spec.procAccess, grants)
        addReadOnlyGrants(spec.readOnlyPaths, grants, pinnedPaths)
        val resolvedRw = addReadWriteGrants(spec.readWritePaths, abi, grants)
        addReadExecuteGrants(readExecutePaths, resolvedRw, grants, pinnedPaths)
        pinnedPaths.forEach { (path, pin) ->
            if (pin is PathPin.Pinned) {
                require(grants.containsKey(path)) {
                    "Pinned Landlock path was not included in rule grants: $path"
                }
            }
        }
        return grants
    }

    private fun addExecutableGrants(
        spec: ProcessSandboxSpec,
        executableLinkages: Map<Path, ElfLinkage>,
        grants: MutableMap<Path, PathGrantMasks>,
    ) {
        val execAccess = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_EXECUTE
        executableLinkages.forEach { (resolvedExec, linkage) ->
            mergeGrant(grants, resolvedExec, execAccess, PathPin.UnpinnedDirectory)
            if (spec.includeSystemLibraries && linkage is ElfLinkage.Dynamic) {
                mergeGrant(grants, linkage.resolvedInterpreter, execAccess, PathPin.UnpinnedDirectory)
            }
        }
    }

    private fun addSystemLibraryGrants(grants: MutableMap<Path, PathGrantMasks>) {
        val libDirAccess = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR
        SYSTEM_LIB_DIRS.forEach { dir ->
            if (Files.exists(dir)) {
                mergeGrant(grants, dir.toRealPath(), libDirAccess, PathPin.UnpinnedDirectory)
            }
        }
        if (Files.exists(LD_SO_CACHE)) {
            mergeGrant(grants, LD_SO_CACHE.toRealPath(), Landlock.LANDLOCK_ACCESS_FS_READ_FILE, PathPin.UnpinnedDirectory)
        }
    }

    private fun addCharDeviceGrants(
        abi: Int,
        grants: MutableMap<Path, PathGrantMasks>,
    ) {
        val rwAccess =
            Landlock.LANDLOCK_ACCESS_FS_READ_FILE or
                Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or
                if (abi >= ABI_TRUNCATE) Landlock.LANDLOCK_ACCESS_FS_TRUNCATE else 0L
        READ_WRITE_CHAR_DEVICES.forEach { dev ->
            if (Files.exists(dev)) {
                mergeGrant(grants, dev.toRealPath(), rwAccess, PathPin.UnpinnedDirectory)
            }
        }
        READ_ONLY_CHAR_DEVICES.forEach { dev ->
            if (Files.exists(dev)) {
                mergeGrant(grants, dev.toRealPath(), Landlock.LANDLOCK_ACCESS_FS_READ_FILE, PathPin.UnpinnedDirectory)
            }
        }
    }

    private fun addProcGrants(
        procAccess: ProcAccess,
        grants: MutableMap<Path, PathGrantMasks>,
    ) {
        when (procAccess) {
            ProcAccess.NONE -> Unit
            ProcAccess.BASIC_SYSINFO ->
                PROC_SYSINFO_FILES.forEach { file ->
                    if (Files.exists(file)) {
                        mergeGrant(grants, file, Landlock.LANDLOCK_ACCESS_FS_READ_FILE, PathPin.UnpinnedDirectory)
                    }
                }
        }
    }

    internal data class PathGrantMasks(
        val fileAccess: Long,
        val dirAccess: Long,
        val pin: PathPin,
    ) {
        fun resolve(isDir: Boolean): Long = if (isDir) dirAccess else fileAccess
    }

    private fun addReadOnlyGrants(
        paths: Set<Path>,
        grants: MutableMap<Path, PathGrantMasks>,
        pinnedPaths: Map<Path, PathPin> = emptyMap(),
    ) {
        val fileAccess = Landlock.LANDLOCK_ACCESS_FS_READ_FILE
        val dirAccess = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR
        paths.forEach { raw ->
            val resolved = raw.toRealPath()
            val pin = pinnedPaths[resolved] ?: PathPin.UnpinnedDirectory
            mergeGrant(grants, resolved, fileAccess = fileAccess, dirAccess = dirAccess, pin = pin)
        }
    }

    private fun addReadWriteGrants(
        paths: Set<Path>,
        abi: Int,
        grants: MutableMap<Path, PathGrantMasks>,
    ): Set<Path> {
        val profile = LandlockAbiProfile(abi)
        val fileRw = profile.subprocessFileRwMask()
        val dirRw = profile.subprocessDirRwMask()
        val resolvedRw = LinkedHashSet<Path>()

        paths.forEach { raw ->
            require(!Files.isSymbolicLink(raw)) {
                "Refusing symlink for Landlock read-write grant: $raw"
            }
            require(Files.exists(raw, LinkOption.NOFOLLOW_LINKS)) {
                "Read-write path does not exist (refusing parent-directory escalation): $raw"
            }
            val resolved = raw.toRealPath(LinkOption.NOFOLLOW_LINKS)
            resolvedRw.add(resolved)
            mergeGrant(grants, resolved, fileAccess = fileRw, dirAccess = dirRw, pin = PathPin.UnpinnedDirectory)
        }
        return resolvedRw
    }

    /**
     * Grants read + execute (never write) to immutable broker-pinned native library directories/files.
     * Enforces W^X separation: rejects any path that overlaps or sits inside a writable grant.
     */
    private fun addReadExecuteGrants(
        paths: Set<Path>,
        resolvedReadWritePaths: Set<Path>,
        grants: MutableMap<Path, PathGrantMasks>,
        pinnedPaths: Map<Path, PathPin> = emptyMap(),
    ) {
        val fileAccess = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_EXECUTE
        val dirAccess =
            Landlock.LANDLOCK_ACCESS_FS_READ_FILE or
                Landlock.LANDLOCK_ACCESS_FS_READ_DIR or
                Landlock.LANDLOCK_ACCESS_FS_EXECUTE
        paths.forEach { raw ->
            require(!Files.isSymbolicLink(raw)) {
                "Refusing symlink for Landlock read-execute grant: $raw"
            }
            require(Files.exists(raw, LinkOption.NOFOLLOW_LINKS)) {
                "Read-execute path does not exist: $raw"
            }
            val resolved = raw.toRealPath(LinkOption.NOFOLLOW_LINKS)
            require(resolvedReadWritePaths.none { rw -> resolved.startsWith(rw) || rw.startsWith(resolved) }) {
                "W^X violation: Landlock read-execute path $resolved overlaps writable path"
            }
            val pin = pinnedPaths[resolved] ?: PathPin.UnpinnedDirectory
            mergeGrant(grants, resolved, fileAccess = fileAccess, dirAccess = dirAccess, pin = pin)
        }
    }

    private fun mergeGrant(
        grants: MutableMap<Path, PathGrantMasks>,
        path: Path,
        access: Long,
        pin: PathPin,
    ) = mergeGrant(grants, path, fileAccess = access, dirAccess = access, pin = pin)

    private fun mergeGrant(
        grants: MutableMap<Path, PathGrantMasks>,
        path: Path,
        fileAccess: Long,
        dirAccess: Long,
        pin: PathPin,
    ) {
        val existing = grants[path]
        grants[path] =
            if (existing == null) {
                PathGrantMasks(fileAccess, dirAccess, pin)
            } else {
                PathGrantMasks(
                    existing.fileAccess or fileAccess,
                    existing.dirAccess or dirAccess,
                    mergeLandlockPathPin(path, existing.pin, pin),
                )
            }
    }

    context(arena: NativeArena)
    private fun addPathGrants(
        ruleset: LandlockRuleset<RulesetState.Building>,
        grants: Map<Path, PathGrantMasks>,
    ) {
        val openFlags = OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW)
        grants.forEach { (path, grantMasks) ->
            val opened = openPath(path.toString(), openFlags, ruleset.native)
            val pathFd = opened.getFdOrThrow("open Landlock path $path", FileDescriptorRole.OPath)
            pathFd.use(ruleset.native.fileSystem) { fd ->
                val stat = Landlock.statOpenedPathOrThrow(fd, path.toString(), ruleset.native)
                verifyPathPin(path, stat, grantMasks.pin)
                val access = grantMasks.resolve(stat.isDirectory)
                when (val added = Landlock.addRuleToRuleset(ruleset, fd, access)) {
                    is Landlock.AddRuleResult.Success -> Unit
                    is Landlock.AddRuleResult.Error ->
                        error("landlock_add_rule failed for $path (access=$access) with errno=${added.errno}")
                }
            }
        }
    }

    private fun verifyPathPin(
        path: Path,
        stat: Landlock.OpenedPathStat,
        pin: PathPin,
    ) {
        when (pin) {
            PathPin.UnpinnedDirectory -> Unit
            is PathPin.Pinned -> {
                require(!stat.isDirectory) {
                    "Pinned Landlock path must be a regular file, not a directory: $path"
                }
                val device = checkNotNull(stat.device) {
                    "fstat(2) device identity unavailable while verifying pinned Landlock path: $path"
                }
                val inode = checkNotNull(stat.inode) {
                    "fstat(2) inode identity unavailable while verifying pinned Landlock path: $path"
                }
                require(device == pin.device && inode == pin.inode) {
                    "Pinned Landlock path identity mismatch for $path: expected (${pin.device}, ${pin.inode}), got ($device, $inode)"
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun addNetPortGrants(
        ruleset: LandlockRuleset<RulesetState.Building>,
        netPorts: Set<Int>?,
    ) {
        if (netPorts == null) return
        netPorts.sorted().forEach { port ->
            when (val res = LandlockRules.addNetPortRule(ruleset, port, Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP)) {
                is Landlock.AddRuleResult.Success -> Unit
                is Landlock.AddRuleResult.Error ->
                    error("landlock_add_rule(NET_PORT=$port) failed with errno=${res.errno}")
            }
        }
    }
}

internal fun mergeLandlockPathPin(
    path: Path,
    first: PathPin,
    second: PathPin,
): PathPin =
    when (first) {
        PathPin.UnpinnedDirectory -> second
        is PathPin.Pinned ->
            when (second) {
                PathPin.UnpinnedDirectory -> first
                is PathPin.Pinned -> {
                    require(first == second) { "Conflicting Landlock PathPin for $path: $first vs $second" }
                    first
                }
            }
    }
