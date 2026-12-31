@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.landlock.SubprocessLandlockComposer
import dev.mazewall.platform.subprocess.ElfInterpreterParser
import dev.mazewall.platform.subprocess.ElfLinkage
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.ProcessSandboxCompilation
import dev.mazewall.profiler.api.ProfileEvidence
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.invalidateForBehaviorMismatch
import dev.mazewall.profiler.api.matchesBehavior
import dev.mazewall.profiler.internal.engine.PathNormalizerHelper
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

internal enum class AccessIntent {
    READ,
    WRITE,
    EXEC,
}

internal sealed interface ProcClassification {
    data object NotProc : ProcClassification

    data object IgnoredStdio : ProcClassification

    data object BasicSysinfo : ProcClassification

    data object WarnAndOmitRead : ProcClassification

    data object RefuseUnsafeProc : ProcClassification
}

private data class BaselineStripSet(
    val includeSystemLibraries: Boolean,
    val safeCharDevices: Set<Path>,
    val systemLibDirs: List<Path>,
    val ldSoCache: Path?,
    val mainExecutable: Path,
    val interpreters: Set<Path>,
) {
    fun shouldStripRead(realPath: Path): Boolean {
        if (realPath == mainExecutable || realPath in safeCharDevices) return true
        if (!includeSystemLibraries) return false
        return realPath == ldSoCache ||
            realPath in interpreters ||
            systemLibDirs.any { dir -> realPath.startsWith(dir) }
    }

    fun shouldStripWrite(realPath: Path): Boolean = realPath in safeCharDevices
}

internal sealed interface CompiledNetworkDecision {
    data class Selected(
        val policy: ProcessNetworkPolicy,
        val warnings: List<String>,
    ) : CompiledNetworkDecision
}

private sealed interface ResolvedWriteTarget {
    data class Direct(
        val path: Path,
    ) : ResolvedWriteTarget

    data class PromotedToAncestor(
        val path: Path,
        val reason: String,
    ) : ResolvedWriteTarget
}

/**
 * Pure compiler transforming a certified [BillOfBehavior] + [ProfilingCoverage] into a
 * narrowed [ProcessSandboxSpec] with non-fatal diagnostic warnings and Kotlin DSL rendering.
 */
@MazewallExperimental
internal object SubprocessSpecCompiler {
    private val STDIO_DEVICE_PATHS = setOf("/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/fd")
    private val FORBIDDEN_DEPTH2_PATHS =
        setOf(
            "/var/tmp",
            "/dev/shm",
            "/var/lock",
            "/run/lock",
            "/usr/local",
            "/var/lib",
            "/var/log",
            "/var/spool",
        ).map(Path::of).toSet()
    private val FORBIDDEN_PREFIX_PATHS =
        listOf("/run/user", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64").map(Path::of)

    fun compile(
        behavior: BillOfBehavior,
        coverage: ProfilingCoverage,
        base: ProcessSandboxSpec,
        allowUnrestrictedNetworkFallback: Boolean = false,
        userHomeOverride: Path? = null,
    ): ProcessSandboxCompilation {
        when (coverage.evidence()) {
            is ProfileEvidence.Complete -> {
                if (!coverage.matchesBehavior(behavior)) {
                    throw IncompleteProfileException(coverage.invalidateForBehaviorMismatch())
                }
            }
            is ProfileEvidence.Incomplete -> throw IncompleteProfileException(coverage)
        }

        val warnings = LinkedHashSet<String>()
        if (coverage.ioUring == IoUringVisibility.BLOCKED) {
            warnings.addAll(coverage.warnings.filter { "io_uring" in it })
        }

        val mainExecutableReal = resolveExistingRealOrNormalized(Path.of(base.command.first()))
        val baseRwReal = base.readWritePaths.map(::resolveExistingRealOrNormalized).toSet()
        val userHomeReal = resolveUserHome(userHomeOverride)

        val extraExecutables = LinkedHashSet<Path>(base.extraExecutables)
        val compiledInterps = LinkedHashSet<Path>()
        collectInterpreterIfDynamic(mainExecutableReal, compiledInterps)
        processExecObservations(behavior.execs, mainExecutableReal, extraExecutables, compiledInterps, warnings)

        val baseline =
            BaselineStripSet(
                includeSystemLibraries = base.includeSystemLibraries,
                safeCharDevices = SubprocessLandlockComposer.SAFE_CHAR_DEVICES.mapNotNull(::toRealPathOrNull).toSet(),
                systemLibDirs = SubprocessLandlockComposer.SYSTEM_LIB_DIRS.mapNotNull(::toRealPathOrNull),
                ldSoCache = toRealPathOrNull(SubprocessLandlockComposer.LD_SO_CACHE),
                mainExecutable = mainExecutableReal,
                interpreters = compiledInterps,
            )

        val readWritePaths = LinkedHashSet<Path>(base.readWritePaths)
        processWriteObservations(behavior.fsWritePaths, baseline, baseRwReal, userHomeReal, readWritePaths, warnings)

        var procAccess = base.procAccess
        val readOnlyPaths = LinkedHashSet<Path>(base.readOnlyPaths)
        procAccess = processReadObservations(behavior.opens, baseline, procAccess, readOnlyPaths, warnings)

        // Read-write grants supersede read-only grants on the exact same canonical path.
        val canonicalWriteSet = readWritePaths.map(::resolveExistingRealOrNormalized).toSet()
        readOnlyPaths.removeIf { resolveExistingRealOrNormalized(it) in canonicalWriteSet }

        val (policy, netWarnings) =
            when (val decision = compileNetworkPolicy(behavior, base.networkPolicy, allowUnrestrictedNetworkFallback)) {
                is CompiledNetworkDecision.Selected -> decision.policy to decision.warnings
            }
        warnings.addAll(netWarnings)

        val compiledSpec =
            base.withCompiledRules(
                readOnlyPaths = readOnlyPaths,
                readWritePaths = readWritePaths,
                extraExecutables = extraExecutables,
                procAccess = procAccess,
                networkPolicy = policy,
            )
        return ProcessSandboxCompilation(compiledSpec, warnings.toList())
    }

    private fun processExecObservations(
        execs: Set<String>,
        mainExecutableReal: Path,
        extraExecutables: MutableSet<Path>,
        interpreters: MutableSet<Path>,
        warnings: MutableSet<String>,
    ) {
        for (raw in execs.sorted()) {
            when (classifySpecialPath(raw, AccessIntent.EXEC)) {
                ProcClassification.IgnoredStdio -> Unit
                ProcClassification.RefuseUnsafeProc ->
                    error("Refusing to compile executable /proc path: $raw")
                ProcClassification.NotProc,
                ProcClassification.BasicSysinfo,
                ProcClassification.WarnAndOmitRead,
                -> addCompiledExecutable(Path.of(raw), mainExecutableReal, extraExecutables, interpreters, warnings)
            }
        }
    }

    private fun addCompiledExecutable(
        candidate: Path,
        mainExecutableReal: Path,
        extraExecutables: MutableSet<Path>,
        interpreters: MutableSet<Path>,
        warnings: MutableSet<String>,
    ) {
        if (!Files.exists(candidate)) {
            warnings.add("dropping nonexistent exec probe: $candidate")
            return
        }
        val real = resolveExecutableRealPath(candidate, mainExecutableReal, warnings) ?: return
        val linkage = parseElfLinkage(real, warnings) ?: return
        if (linkage is ElfLinkage.Dynamic) {
            interpreters.add(linkage.resolvedInterpreter)
        }
        extraExecutables.add(real)
    }

    private fun resolveExecutableRealPath(
        candidate: Path,
        mainExecutableReal: Path,
        warnings: MutableSet<String>,
    ): Path? {
        val real = toRealPathOrNull(candidate)
        if (real == null) {
            warnings.add("dropping unresolvable exec probe (ENOENT): $candidate")
            return null
        }
        return when (classifySpecialPath(real.toString(), AccessIntent.EXEC)) {
            ProcClassification.RefuseUnsafeProc ->
                error("Refusing to compile executable /proc path: $candidate (resolved to $real)")
            ProcClassification.IgnoredStdio -> null
            ProcClassification.NotProc,
            ProcClassification.BasicSysinfo,
            ProcClassification.WarnAndOmitRead,
            -> real.takeUnless { it == mainExecutableReal }
        }
    }

    private fun parseElfLinkage(
        real: Path,
        warnings: MutableSet<String>,
    ): ElfLinkage? =
        try {
            ElfInterpreterParser.parse(real)
        } catch (_: IllegalArgumentException) {
            warnings.add("omitting non-ELF or #! script from extraExecutables (MazewallProcess requires ELF64): $real")
            null
        } catch (_: IOException) {
            warnings.add("omitting unreadable executable from extraExecutables: $real")
            null
        }

    private fun processWriteObservations(
        writes: Set<String>,
        baseline: BaselineStripSet,
        baseRwReal: Set<Path>,
        userHomeReal: Path?,
        readWritePaths: MutableSet<Path>,
        warnings: MutableSet<String>,
    ) {
        for (raw in writes.sorted()) {
            when (classifySpecialPath(raw, AccessIntent.WRITE)) {
                ProcClassification.IgnoredStdio ->
                    warnings.add("ignoring stdio descriptor write path: $raw")
                ProcClassification.RefuseUnsafeProc ->
                    error("Refusing to compile writable /proc path: $raw")
                ProcClassification.NotProc,
                ProcClassification.BasicSysinfo,
                ProcClassification.WarnAndOmitRead,
                -> {
                    val compiled = resolveWriteGrant(Path.of(raw), baseline, baseRwReal, userHomeReal, warnings)
                    compiled?.let(readWritePaths::add)
                }
            }
        }
    }

    private fun resolveWriteGrant(
        candidate: Path,
        baseline: BaselineStripSet,
        baseRwReal: Set<Path>,
        userHomeReal: Path?,
        warnings: MutableSet<String>,
    ): Path? {
        val normalizedCandidate = candidate.toAbsolutePath().normalize()
        val resolved = resolveWriteTarget(normalizedCandidate)
        val target =
            when (resolved) {
                is ResolvedWriteTarget.Direct -> resolved.path
                is ResolvedWriteTarget.PromotedToAncestor -> resolved.path
            }
        when (classifySpecialPath(target.toString(), AccessIntent.WRITE)) {
            ProcClassification.RefuseUnsafeProc ->
                error("Refusing to compile writable /proc path: $candidate (resolved to $target)")
            ProcClassification.IgnoredStdio -> return null
            ProcClassification.NotProc,
            ProcClassification.BasicSysinfo,
            ProcClassification.WarnAndOmitRead,
            -> Unit
        }
        if (baseline.shouldStripWrite(target)) return null
        val candidateParent =
            normalizedCandidate.parent?.takeIf { isAnyHomeOrHomeDotPath(it, userHomeReal) && it !in baseRwReal }
        val forbiddenPromoted =
            resolved is ResolvedWriteTarget.PromotedToAncestor && target !in baseRwReal && candidateParent != null
        if (forbiddenPromoted ||
            (Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS) && isForbiddenPromotionTarget(target, baseRwReal, userHomeReal))
        ) {
            error(
                "Refusing to compile overly broad write promotion '$target' for observed write '$candidate'; " +
                    "explicitly allow a dedicated subdirectory or add it to base.readWritePaths",
            )
        }
        if (resolved is ResolvedWriteTarget.PromotedToAncestor) {
            warnings.add(
                "promoted write for '$candidate' (${resolved.reason}) to ancestor directory '$target'; " +
                    "review or add a dedicated path to base.readWritePaths",
            )
        }
        return target
    }

    private fun resolveWriteTarget(normalized: Path): ResolvedWriteTarget =
        when {
            Files.isSymbolicLink(normalized) -> resolveSymlinkWriteTarget(normalized)
            !Files.exists(normalized, LinkOption.NOFOLLOW_LINKS) ->
                ResolvedWriteTarget.PromotedToAncestor(nearestExistingAncestor(normalized.parent ?: normalized), "nonexistent path")
            else ->
                toRealPathOrNull(normalized)?.let(ResolvedWriteTarget::Direct)
                    ?: ResolvedWriteTarget.PromotedToAncestor(nearestExistingAncestor(normalized.parent ?: normalized), "unresolvable path")
        }

    private fun resolveSymlinkWriteTarget(normalized: Path): ResolvedWriteTarget {
        val real = toRealPathOrNull(normalized)
        if (real != null) return ResolvedWriteTarget.Direct(real)
        val rawLink =
            try {
                Files.readSymbolicLink(normalized)
            } catch (_: IOException) {
                null
            }
        if (rawLink != null) {
            val linkParent = normalized.parent?.let { toRealPathOrNull(it) ?: it } ?: normalized
            val rawTarget = linkParent.resolve(rawLink).normalize()
            if (classifySpecialPath(rawTarget.toString(), AccessIntent.WRITE) == ProcClassification.RefuseUnsafeProc) {
                error("Refusing to compile writable dangling symlink targeting /proc: $normalized -> $rawTarget")
            }
        }
        return ResolvedWriteTarget.PromotedToAncestor(nearestExistingAncestor(normalized.parent ?: normalized), "dangling symlink")
    }

    private fun processReadObservations(
        opens: Set<String>,
        baseline: BaselineStripSet,
        initialProcAccess: ProcAccess,
        readOnlyPaths: MutableSet<Path>,
        warnings: MutableSet<String>,
    ): ProcAccess {
        var procAccess = initialProcAccess
        for (raw in opens.sorted()) {
            when (classifySpecialPath(raw, AccessIntent.READ)) {
                ProcClassification.IgnoredStdio, ProcClassification.RefuseUnsafeProc -> Unit
                ProcClassification.BasicSysinfo -> procAccess = ProcAccess.BASIC_SYSINFO
                ProcClassification.WarnAndOmitRead -> warnings.add("omitting non-sysinfo /proc read path: $raw")
                ProcClassification.NotProc ->
                    procAccess = recordResolvedReadPath(raw, baseline, procAccess, readOnlyPaths, warnings)
            }
        }
        return procAccess
    }

    private fun recordResolvedReadPath(
        raw: String,
        baseline: BaselineStripSet,
        currentProcAccess: ProcAccess,
        readOnlyPaths: MutableSet<Path>,
        warnings: MutableSet<String>,
    ): ProcAccess {
        val path = Path.of(raw)
        if (!Files.exists(path)) {
            val detail = if (Files.isSymbolicLink(path)) "dangling symlink, ENOENT" else "ENOENT"
            warnings.add("dropping nonexistent read probe ($detail): $raw")
            return currentProcAccess
        }
        val real = toRealPathOrNull(path)
        if (real == null) {
            warnings.add("dropping nonexistent read probe (ENOENT): $raw")
            return currentProcAccess
        }
        return when (classifySpecialPath(real.toString(), AccessIntent.READ)) {
            ProcClassification.IgnoredStdio, ProcClassification.RefuseUnsafeProc -> currentProcAccess
            ProcClassification.BasicSysinfo -> ProcAccess.BASIC_SYSINFO
            ProcClassification.WarnAndOmitRead -> {
                warnings.add("omitting non-sysinfo /proc read path: $raw (resolved to $real)")
                currentProcAccess
            }
            ProcClassification.NotProc -> {
                if (!baseline.shouldStripRead(real)) readOnlyPaths.add(real)
                currentProcAccess
            }
        }
    }

    internal fun classifySpecialPath(
        raw: String,
        intent: AccessIntent,
    ): ProcClassification {
        val normalized =
            if (raw.startsWith('/')) {
                PathNormalizerHelper.normalizePath(raw).trimEnd('/')
            } else {
                raw.trimEnd('/')
            }
        if (normalized in STDIO_DEVICE_PATHS || normalized.startsWith("/dev/fd/")) {
            return ProcClassification.IgnoredStdio
        }
        val isProc = normalized == "/proc" || normalized.startsWith("/proc/")
        if (!isProc) return ProcClassification.NotProc
        return when (intent) {
            AccessIntent.READ ->
                if (normalized == "/proc/cpuinfo" || normalized == "/proc/meminfo") {
                    ProcClassification.BasicSysinfo
                } else {
                    ProcClassification.WarnAndOmitRead
                }
            AccessIntent.WRITE, AccessIntent.EXEC -> ProcClassification.RefuseUnsafeProc
        }
    }

    internal fun isForbiddenPromotionTarget(
        dir: Path,
        baseRwReal: Set<Path>,
        userHomeReal: Path?,
    ): Boolean {
        val normalized = dir.toAbsolutePath().normalize()
        if (normalized in baseRwReal) return false
        return normalized.nameCount <= 1 ||
            normalized in FORBIDDEN_DEPTH2_PATHS ||
            FORBIDDEN_PREFIX_PATHS.any { normalized.startsWith(it) } ||
            isAnyHomeOrHomeDotPath(normalized, userHomeReal)
    }

    private fun isAnyHomeOrHomeDotPath(
        normalized: Path,
        userHomeReal: Path?,
    ): Boolean = isHomeOrHomeDotPath(normalized, userHomeReal) || isHomeOrHomeDotPath(normalized, Path.of("/root"))

    private fun isHomeOrHomeDotPath(
        normalized: Path,
        home: Path?,
    ): Boolean {
        if (home == null || !normalized.startsWith(home)) return false
        if (normalized == home) return true
        return home
            .relativize(normalized)
            .getName(0)
            .toString()
            .startsWith('.')
    }

    internal fun compileNetworkPolicy(
        behavior: BillOfBehavior,
        basePolicy: ProcessNetworkPolicy,
        allowUnrestrictedNetworkFallback: Boolean,
    ): CompiledNetworkDecision = SubprocessSpecNetworkAndDsl.compileNetworkPolicy(behavior, basePolicy, allowUnrestrictedNetworkFallback)

    fun renderDsl(spec: ProcessSandboxSpec): String = SubprocessSpecNetworkAndDsl.renderDsl(spec)

    internal fun quoteKotlinString(raw: String): String = SubprocessSpecNetworkAndDsl.quoteKotlinString(raw)

    private fun collectInterpreterIfDynamic(
        exec: Path,
        interpreters: MutableSet<Path>,
    ) {
        if (!Files.isRegularFile(exec)) return
        val linkage =
            try {
                ElfInterpreterParser.parse(exec)
            } catch (_: IOException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            }
        if (linkage is ElfLinkage.Dynamic) {
            interpreters.add(linkage.resolvedInterpreter)
        }
    }

    private fun nearestExistingAncestor(start: Path): Path {
        var current: Path? = start.toAbsolutePath().normalize()
        while (current != null) {
            if (Files.isDirectory(current)) {
                toRealPathOrNull(current)?.let { return it }
            }
            current = current.parent
        }
        return Path.of("/")
    }

    private fun resolveExistingRealOrNormalized(path: Path): Path =
        if (Files.exists(path)) {
            toRealPathOrNull(path) ?: path.toAbsolutePath().normalize()
        } else {
            path.toAbsolutePath().normalize()
        }

    private fun toRealPathOrNull(path: Path): Path? =
        try {
            path.toRealPath()
        } catch (_: IOException) {
            null
        }

    private fun resolveUserHome(override: Path?): Path? =
        (override ?: System.getProperty("user.home")?.takeIf { it.isNotBlank() }?.let(Path::of))
            ?.let(::resolveExistingRealOrNormalized)
}
