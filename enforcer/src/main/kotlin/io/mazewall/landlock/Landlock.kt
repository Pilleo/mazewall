package io.mazewall.landlock

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyPresets
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ConfinedSegment
import io.mazewall.ffi.memory.LandlockPathBeneathAttrSegment
import io.mazewall.ffi.memory.LandlockRulesetAttrSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.openPath
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.onFailure
import io.mazewall.platform.engine.onSuccess
import io.mazewall.platform.engine.recover
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.SandboxedPath
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.platform.syscall.Syscall
import java.io.File
import java.util.logging.Logger

// SUPPRESSION JUSTIFICATION: This object serves as the single cohesive boundary wrapping the Landlock LSM.
// Splitting the path wrapping, layout allocation, ABI query, and rule-building functions into
// multiple files would severely fragment the safety-critical FFM logic and reduce readability.

// @ref: docs/architecture/enforcer-landlock-workers.md — Landlock ruleset construction, ABI checks, and Landlock-before-Seccomp ordering

/**
 * Unprivileged, path-aware filesystem sandbox using the Linux Landlock LSM.
 *
 * Landlock restricts filesystem access at the **thread** level (via `landlock_restrict_self`).
 * Unlike seccomp-bpf, which operates on syscall numbers, Landlock reasons about **paths and
 * inodes**, making it the correct tool for constraining *where* a thread can read/write
 * rather than *what syscalls* it can invoke.
 *
 * ### How Landlock works
 * 1. A **ruleset** is created declaring which access categories the caller intends to restrict
 *    (the `handled_access_fs` bitmask). Any access category **not** listed here is left
 *    globally unrestricted—this is a "default-deny for listed categories" model.
 * 2. **Rules** are added to the ruleset granting specific access rights to specific paths
 *    (identified by file descriptors opened with `O_PATH`).
 * 3. `landlock_restrict_self` applies the ruleset to the calling thread. Future children
 *    inherit the restrictions, and nested rulesets **intersect** (access must be allowed by
 *    *all* stacked rulesets).
 *
 * ### Stacking & thread-pool interaction
 * Landlock rulesets are permanent and additive-intersective for the lifetime of the OS thread.
 * In a recycled thread pool, every task execution that calls [applyRuleset] pushes a new
 * layer. After ~16 layers the kernel returns `E2BIG`. Callers (i.e. [io.mazewall.enforcer.api.ContainedExecutors])
 * must track whether a thread has already been restricted and skip re-application.
 *
 * ### ABI versioning
 * The kernel exposes the supported ABI version via `landlock_create_ruleset` with the
 * `LANDLOCK_CREATE_RULESET_VERSION` flag. Newer ABIs add access categories:
 * - **ABI v1** (Linux 5.13): base filesystem rights
 * - **ABI v2** (Linux 5.19): `FS_REFER` (cross-directory rename/link)
 * - **ABI v3** (Linux 6.2): `FS_TRUNCATE`
 * - **ABI v4** (Linux 6.7): network restrictions (`handled_access_net`)
 * - **ABI v5** (Linux 6.10): `FS_IOCTL_DEV`
 * - **ABI v6** (Linux 6.12): domain scopes (`scoped`)
 *
 * This implementation includes ABI-conditional flags so that newer capabilities are used
 * automatically when available, while remaining safe on older kernels.
 *
 * ### Process-wide Landlock & TSYNC
 * Historically (ABI v1 to v7), `landlock_restrict_self` only affected the calling thread and its
 * future children, and could **not** retroactively restrict existing sibling threads. To achieve
 * true process-wide Landlock on these older kernels, a launcher wrapper (e.g. native C/Rust binary)
 * must apply the ruleset *before* `execve`-ing the JVM, so that all JVM threads inherit it.
 *
 * Stacking with **ABI v8 (Linux 7.0)**, the kernel introduces `LANDLOCK_RESTRICT_SELF_TSYNC` which
 * permits retroactive process-wide synchronization from within an existing thread. However, because
 * retroactive process-wide restriction breaks sibling thread transparency in multi-threaded JVMs
 * (GC, JIT, and test runners), `mazewall` disables it by default in standard enforcement.
 *
 * @see io.mazewall.enforcer.api.PolicyBuilder.allowFsRead
 * @see io.mazewall.enforcer.api.PolicyBuilder.allowFsWrite
 * @see io.mazewall.enforcer.api.PolicyBuilder.allowJvmClasspath
 * @see io.mazewall.enforcer.api.execution.ManagedRuntime.prepare
 */
internal object Landlock {
    /** The kernel requires the request size to stop at fields supported by its ABI. */
    internal fun rulesetAttrSize(abi: Int): Long =
        when {
            abi >= 6 -> Layouts.LANDLOCK_RULESET_ATTR_SIZE
            abi >= 4 -> Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE
            else -> Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE
        }

    /**
     * ARCHITECTURAL INVARIANT: FFM Isolation boundary. Landlock must never import or leak
     * raw FFM [java.lang.foreign] types. It must rely entirely on [ManagedSegment], [NativeArena],
     * and safe wrappers provided by the [io.mazewall.ffi] package.
     *
     *
     * ARCHITECTURAL INVARIANT: Landlock ruleset mutability is enforced via the Type-State
     * pattern (using RulesetState.Building and RulesetState.Sealed). This ensures that
     * rules can only be added before the ruleset is restricted, preventing runtime errors
     * or silent ignore-failures when attempting post-enforcement mutations.
     */
    private val logger = Logger.getLogger(Landlock::class.java.name)

    internal sealed interface AddRuleResult {
        object Success : AddRuleResult

        data class Error(
            val errno: Int,
        ) : AddRuleResult
    }

    private sealed interface OpenResult {
        data class Success(
            val fd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
            val isFallback: Boolean,
        ) : OpenResult

        data class Error(
            val errno: Int,
        ) : OpenResult
    }

    /** Apply ruleset to all threads of the process. ABI v8+ (Linux 7.0). */
    private const val LANDLOCK_RESTRICT_SELF_TSYNC = (1L shl 3)

    private const val ABI_V3 = 3
    private const val ABI_V5 = 5
    private const val ABI_IPC_SCOPING = 6

    // ── Filesystem access flags ─────────────────────────────────────────
    // Each flag corresponds to a bit in the kernel's `handled_access_fs` / `allowed_access`
    // bitmask. See `linux/landlock.h` for authoritative definitions.

    /** Allow executing a file (applies to regular files only). ABI v1+. */
    const val LANDLOCK_ACCESS_FS_EXECUTE = (1L shl 0)

    /** Allow opening a file with write access. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_WRITE_FILE = (1L shl 1)

    /** Allow opening a file with read access. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_READ_FILE = (1L shl 2)

    /** Allow listing directory contents (readdir). ABI v1+. */
    const val LANDLOCK_ACCESS_FS_READ_DIR = (1L shl 3)

    /** Allow removing an empty directory. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_REMOVE_DIR = (1L shl 4)

    /** Allow unlinking / removing a file. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_REMOVE_FILE = (1L shl 5)

    /** Allow creating a character device. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_MAKE_CHAR = (1L shl 6)

    /** Allow creating a directory. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_MAKE_DIR = (1L shl 7)

    /** Allow creating a regular file. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_MAKE_REG = (1L shl 8)

    /** Allow creating a Unix domain socket. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_MAKE_SOCK = (1L shl 9)

    /** Allow creating a named pipe (FIFO). ABI v1+. */
    const val LANDLOCK_ACCESS_FS_MAKE_FIFO = (1L shl 10)

    /** Allow creating a block device. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_MAKE_BLOCK = (1L shl 11)

    /** Allow creating a symbolic link. ABI v1+. */
    const val LANDLOCK_ACCESS_FS_MAKE_SYM = (1L shl 12)

    /** Allow linking or renaming a file across directories. ABI v2+ (Linux 5.19). */
    const val LANDLOCK_ACCESS_FS_REFER = (1L shl 13)

    /** Allow truncating a file. ABI v3+ (Linux 6.2). */
    const val LANDLOCK_ACCESS_FS_TRUNCATE = (1L shl 14)

    /** Allow `ioctl` on device files. ABI v5+ (Linux 6.10). */
    const val LANDLOCK_ACCESS_FS_IOCTL_DEV = (1L shl 15)

    /** Linux `ACCESS_FILE`. Other bits make `landlock_add_rule` return EINVAL on a non-directory. */
    private const val FILE_RULE_ACCESS =
        LANDLOCK_ACCESS_FS_EXECUTE or
            LANDLOCK_ACCESS_FS_WRITE_FILE or
            LANDLOCK_ACCESS_FS_READ_FILE or
            LANDLOCK_ACCESS_FS_TRUNCATE or
            LANDLOCK_ACCESS_FS_IOCTL_DEV

    // ── Network access flags ───────────────────────────────────────────
    // These flags correspond to a bit in the kernel's `handled_access_net` /
    // `allowed_access` bitmask. Added in ABI v4 (Linux 6.7).

    /** Allow binding a TCP socket to a local port. ABI v4+ (Linux 6.7). */
    const val LANDLOCK_ACCESS_NET_BIND_TCP = (1L shl 0)

    /** Allow connecting an active TCP socket to a remote port. ABI v4+ (Linux 6.7). */
    const val LANDLOCK_ACCESS_NET_CONNECT_TCP = (1L shl 1)

    /**
     * Applies a restrictive Landlock ruleset that handles all categories but only
     * allows JVM classpath reads. This forces synchronous denials on the calling thread,
     * which can be caught and resolved by the IterativeProfiler without needing audit logs.
     */
    fun applyRestrictiveBarrier() {
        val session = LandlockSession(policy = null)
        session.tryApplyRuleset().orThrow()
    }

    /**
     * Returns `true` if the running kernel supports Landlock (ABI v1+) and the OS is Linux.
     */
    fun isSupported(osName: String = System.getProperty("os.name") ?: ""): Boolean {
        if (!osName.equals("Linux", ignoreCase = true)) return false
        return getAbiVersion() >= 1
    }

    /**
     * Queries the kernel for the highest Landlock ABI version it supports.
     */
    fun getAbiVersion(): Int {
        val result = LinuxNative.raw
            .syscall(
            NativeConstants.LANDLOCK_CREATE_RULESET_NR,
            io.mazewall.platform.syscall.NativeArg
                .LongArg(0L),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(0L),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(NativeConstants.LANDLOCK_CREATE_RULESET_VERSION),
        )
        return when (val outcome = LandlockCapabilityProbe.classify(result)) {
            is LandlockCapabilityProbe.Outcome.Supported -> outcome.abi
            LandlockCapabilityProbe.Outcome.Unsupported -> 0
            is LandlockCapabilityProbe.Outcome.Rejected ->
                error("query Landlock ABI version failed with errno=${outcome.errno}")
        }
    }

    /**
     * Builds and applies a Landlock ruleset to the calling thread based on the given [policy].
     *
     * @param processWide If true, attempts to synchronize the ruleset across all threads (Linux 7.0+).
     */
    fun applyRuleset(
        policy: PolicyDefinition<*>,
        processWide: Boolean = false,
    ) {
        tryApplyRuleset(policy, processWide).orThrow()
    }

    /**
     * Same as [applyRuleset] but returns a sealed outcome so the caller must handle
     * kernel rejection, operator bypass, or success.
     */
    internal fun tryApplyRuleset(
        policy: PolicyDefinition<*>,
        processWide: Boolean = false,
        fallback: Platform.FallbackBehavior = Platform.configuredFallback(),
        native: NativeEngine = LinuxNative.snapshot(),
        capabilities: KernelFeatureSnapshot = Platform.featureSnapshot,
        ipcScope: LandlockIpcScope = LandlockIpcScope.NONE,
        onRestrictionApplied: () -> Unit = {},
    ): LandlockApplyResult {
        val session = LandlockSession(policy, processWide, onRestrictionApplied, fallback, native, capabilities, ipcScope)
        return session.tryApplyRuleset()
    }

    internal fun getFullAccessMask(abi: Int): Long {
        var mask = LANDLOCK_ACCESS_FS_READ_FILE or LANDLOCK_ACCESS_FS_READ_DIR or
            LANDLOCK_ACCESS_FS_EXECUTE or LANDLOCK_ACCESS_FS_WRITE_FILE or
            LANDLOCK_ACCESS_FS_REMOVE_DIR or LANDLOCK_ACCESS_FS_REMOVE_FILE or
            LANDLOCK_ACCESS_FS_MAKE_CHAR or LANDLOCK_ACCESS_FS_MAKE_DIR or
            LANDLOCK_ACCESS_FS_MAKE_REG or LANDLOCK_ACCESS_FS_MAKE_SOCK or
            LANDLOCK_ACCESS_FS_MAKE_FIFO or LANDLOCK_ACCESS_FS_MAKE_BLOCK or
            LANDLOCK_ACCESS_FS_MAKE_SYM
        if (abi >= 2) mask = mask or LANDLOCK_ACCESS_FS_REFER
        if (abi >= ABI_V3) mask = mask or LANDLOCK_ACCESS_FS_TRUNCATE
        if (abi >= ABI_V5) mask = mask or LANDLOCK_ACCESS_FS_IOCTL_DEV
        return mask
    }

    internal fun getFullNetAccessMask(abi: Int): Long {
        var mask = 0L
        if (abi >= 4) {
            mask = mask or LANDLOCK_ACCESS_NET_BIND_TCP or LANDLOCK_ACCESS_NET_CONNECT_TCP
        }
        return mask
    }

    internal fun handleUnsupportedLandlock() {
        val outcome = handleUnsupportedLandlockOutcome()
        if (outcome is LandlockApplyResult.Rejected) {
            throw UnsupportedKernelFeatureException(outcome.reason)
        }
    }

    internal fun classifyLandlockErrno(
        op: String,
        errno: Int,
        fallback: Platform.FallbackBehavior = Platform.configuredFallback(),
    ): LandlockApplyResult {
        val errnoName = when (errno) {
            NativeConstants.ENOSYS -> "ENOSYS"
            NativeConstants.EOPNOTSUPP -> "EOPNOTSUPP"
            NativeConstants.ENOPKG -> "ENOPKG"
            NativeConstants.EPERM -> "EPERM"
            else -> errno.toString()
        }
        val unsupported = errno == NativeConstants.ENOSYS ||
            errno == NativeConstants.EOPNOTSUPP ||
            errno == NativeConstants.ENOPKG
        val reason = if (unsupported) {
            "$op failed with $errnoName. " +
                "Landlock is not supported or enabled on this system. " +
                "Landlock requires Linux kernel 5.13+ and must be enabled via the 'landlock' LSM " +
                "(check /sys/kernel/security/lsm or the kernel boot parameters, e.g., 'lsm=landlock,capability,yama,apparmor')."
        } else {
            "$op failed with errno=$errnoName"
        }
        return if (unsupported && fallback != Platform.FallbackBehavior.FAIL) {
            if (fallback == Platform.FallbackBehavior.WARN_AND_BYPASS) {
                logger.warning(reason)
            }
            LandlockApplyResult.Bypassed(reason)
        } else {
            LandlockApplyResult.Rejected(reason, errno)
        }
    }

    internal fun handleUnsupportedLandlockOutcome(fallback: Platform.FallbackBehavior = Platform.configuredFallback()): LandlockApplyResult {
        val msg = "Landlock is not supported on this kernel (requires Linux kernel 5.13+ with Landlock LSM enabled) but FS rules were requested."
        return when (fallback) {
            Platform.FallbackBehavior.FAIL -> LandlockApplyResult.Rejected(msg)
            Platform.FallbackBehavior.WARN_AND_BYPASS -> {
                logger.warning(msg)
                LandlockApplyResult.Bypassed(msg)
            }
            Platform.FallbackBehavior.SILENT_BYPASS -> LandlockApplyResult.Bypassed(msg)
        }
    }

    private fun createRulesetOrThrow(
        arena: NativeArena,
        mask: Long,
        abi: Int,
    ): FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned> {
        return with(arena) { createRuleset(mask, abi) }
    }

    context(arena: NativeArena)
    internal fun addJvmClasspathRules(
        ruleset: LandlockRuleset<RulesetState.Building>,
        accessFlags: Long,
    ) {
        System.getProperty("java.home")?.let { addRuleFollowSymlinks(ruleset, it, accessFlags) }

        val classPath = System.getProperty("java.class.path") ?: return
        val seen = mutableSetOf<String>()
        classPath.split(File.pathSeparator).forEach {
            val file = File(it)
            if (file.exists()) {
                val path = file.absolutePath
                if (seen.add(path)) {
                    val rights = if (file.isDirectory) accessFlags else accessFlags and LANDLOCK_ACCESS_FS_READ_DIR.inv()
                    addRuleFollowSymlinks(ruleset, path, rights)
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun addRuleFollowSymlinks(
        ruleset: LandlockRuleset<RulesetState.Building>,
        path: String,
        allowedAccess: Long,
    ) {
        val fdResult = openPath(
            path,
            io.mazewall.platform.lifecycle
            .OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC),
            ruleset.native,
        )

        fdResult
            .onSuccess { value ->
            fdResult.getFdOrThrow("open classpath", FileDescriptorRole.OPath).use(ruleset.native.fileSystem) { pathFd ->
                when (val addRes = addRuleToRuleset(ruleset, pathFd, allowedAccess)) {
                    is AddRuleResult.Success -> {}
                    is AddRuleResult.Error -> {
                        error("landlock_add_rule failed for JVM classpath $path with errno ${addRes.errno}")
                    }
                }
            }
        }.onFailure { errno, _ ->
            error("Could not open JVM classpath $path for landlock rule: errno $errno")
        }
    }

    /**
     * Adds a filesystem path rule to the ruleset.
     *
     * ### Fallback behavior and capability leak mitigation
     * If a path does not exist (resulting in `ENOENT`), Landlock cannot add a rule directly
     * for its inode. If the path is intended to be created (i.e., has write/creation rights),
     * we fall back to opening its parent directory so that future files can be created.
     * However, to prevent a critical read capability leak—where allowing read-only access to a
     * non-existent file would inadvertently grant read access to the entire parent directory—this
     * fallback is strictly restricted to cases where the allowed access includes creation/write
     * rights (such as `LANDLOCK_ACCESS_FS_MAKE_REG` or `LANDLOCK_ACCESS_FS_MAKE_DIR`). Read-only
     * non-existent paths skip this fallback completely.
     */
    context(arena: NativeArena)
    private fun addRule(
        ruleset: LandlockRuleset<RulesetState.Building>,
        path: SandboxedPath,
        allowedAccess: Long,
    ) {
        val resolvedPath = path.value
        val openFlags = io.mazewall.platform.lifecycle
            .OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW)
        val initialResult = openPath(resolvedPath, openFlags, ruleset.native)

        val openRes = handleInitialOpenFailure(initialResult, resolvedPath, openFlags, allowedAccess, ruleset.native)
        val (pathFd, isFallback) = when (openRes) {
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
            val finalAccess = calculateFinalAccess(allowedAccess, isFallback, resolvedPath)
            addRuleToRulesetAndVerify(ruleset, pathFd, finalAccess, resolvedPath)
        }
    }

    context(arena: NativeArena)
    private fun handleInitialOpenFailure(
        res: LinuxNative.SyscallResult<Long, *>,
        resolvedPath: String,
        flags: io.mazewall.platform.lifecycle.OpenFlags,
        allowedAccess: Long,
        native: NativeEngine,
    ): OpenResult {
        if (res is LinuxNative.SyscallResult.Error && res.errno == 2) { // ENOENT
            if (resolvedPath.endsWith(" (deleted)")) {
                return OpenResult.Error(res.errno)
            }
            val hasCreationRights = (
                allowedAccess and (
                LANDLOCK_ACCESS_FS_MAKE_REG or
                LANDLOCK_ACCESS_FS_MAKE_DIR or
                LANDLOCK_ACCESS_FS_MAKE_CHAR or
                LANDLOCK_ACCESS_FS_MAKE_SOCK or
                LANDLOCK_ACCESS_FS_MAKE_FIFO or
                LANDLOCK_ACCESS_FS_MAKE_BLOCK or
                LANDLOCK_ACCESS_FS_MAKE_SYM
            )
            ) != 0L
            if (!hasCreationRights) {
                return OpenResult.Error(res.errno)
            }
            val parentPath = File(resolvedPath).parent ?: "/"
            logger.info("Path $resolvedPath does not exist, falling back to parent directory: $parentPath")
            val fallbackFlags = io.mazewall.platform.lifecycle
                .OpenFlags((flags.value or NativeConstants.O_PATH or NativeConstants.O_CLOEXEC) and NativeConstants.O_NOFOLLOW.inv())
            val openResult = openPath(parentPath, fallbackFlags, native)
            return when (openResult) {
                is LinuxNative.SyscallResult.Success -> OpenResult.Success(openResult.getFdOrThrow("open path", FileDescriptorRole.OPath), true)
                is LinuxNative.SyscallResult.Error -> OpenResult.Error(openResult.errno)
            }
        }
        return when (res) {
            is LinuxNative.SyscallResult.Success -> OpenResult.Success(res.getFdOrThrow("open path", FileDescriptorRole.OPath), false)
            is LinuxNative.SyscallResult.Error -> OpenResult.Error(res.errno)
        }
    }

    internal fun calculateFinalAccess(
        allowedAccess: Long,
        isFallback: Boolean,
        resolvedPath: String,
    ): Long {
        if (isFallback) {
            val parentNarrowing = LANDLOCK_ACCESS_FS_READ_DIR or LANDLOCK_ACCESS_FS_MAKE_DIR or LANDLOCK_ACCESS_FS_REMOVE_DIR
            return allowedAccess and parentNarrowing.inv()
        }
        // Linux rejects any bit outside ACCESS_FILE on a non-directory (regular files, char devices, FIFOs, sockets),
        // while symlinks must retain the full mask so landlock_add_rule rejects them with EINVAL before EBADF.
        val path =
            java.nio.file.Path
                .of(resolvedPath)
        val isDir =
            java.nio.file.Files.isDirectory(
                path,
                java.nio.file.LinkOption.NOFOLLOW_LINKS,
            )
        if (!isDir && !java.nio.file.Files
            .isSymbolicLink(path)
        ) {
            return allowedAccess and FILE_RULE_ACCESS
        }
        return allowedAccess
    }

    context(arena: NativeArena)
    private fun addRuleToRulesetAndVerify(
        ruleset: LandlockRuleset<RulesetState.Building>,
        pathFd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
        access: Long,
        path: String,
    ) {
        when (val res = addRuleToRuleset(ruleset, pathFd, access)) {
            is AddRuleResult.Success -> {}
            is AddRuleResult.Error -> error("landlock_add_rule failed for $path with errno ${res.errno}")
        }
    }

    internal fun enforceRuleset(
        ruleset: LandlockRuleset<RulesetState.Building>,
        processWide: Boolean = false,
    ): LandlockRuleset<RulesetState.Sealed> {
        return when (val result = tryEnforceRuleset(ruleset, processWide)) {
            is LandlockRestrictOutcome.Ok -> result.ruleset
            is LandlockRestrictOutcome.Err -> throwRestrictSelf(result.errno)
        }
    }

    internal fun tryEnforceRuleset(
        ruleset: LandlockRuleset<RulesetState.Building>,
        processWide: Boolean = false,
        onRestrictionApplied: () -> Unit = {},
    ): LandlockRestrictOutcome {
        val prctlResult = ruleset.native.process.prctl(PrctlCommand.SetNoNewPrivs(true))
        if (prctlResult is LinuxNative.SyscallResult.Error) {
            return LandlockRestrictOutcome.Err(prctlResult.errno)
        }
        val flags = if (processWide) LANDLOCK_RESTRICT_SELF_TSYNC else 0L
        val restrictResult = ruleset.native.raw.syscall(
            NativeConstants.LANDLOCK_RESTRICT_SELF_NR,
            io.mazewall.platform.syscall.NativeArg
                .FdArg(ruleset.fd),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(flags),
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(ManagedSegment.NULL),
            io.mazewall.platform.syscall.NativeArg
                .IntArg(0),
        )
        return when (restrictResult) {
            is LinuxNative.SyscallResult.Success -> {
                // Publish before outcome allocation or any ruleset/arena cleanup can fail.
                onRestrictionApplied()
                LandlockRestrictOutcome.Ok(LandlockRuleset(ruleset.fd, ruleset.native))
            }
            is LinuxNative.SyscallResult.Error -> LandlockRestrictOutcome.Err(restrictResult.errno)
        }
    }

    private fun throwRestrictSelf(errno: Int): Nothing {
        if (errno == NativeConstants.ENOSYS ||
            errno == NativeConstants.EOPNOTSUPP ||
            errno == NativeConstants.ENOPKG
        ) {
            val errnoName = when (errno) {
                NativeConstants.ENOSYS -> "ENOSYS"
                NativeConstants.EOPNOTSUPP -> "EOPNOTSUPP"
                NativeConstants.ENOPKG -> "ENOPKG"
                else -> "UNKNOWN"
            }
            throw UnsupportedKernelFeatureException(
                "landlock_restrict_self failed with $errnoName. " +
                    "Landlock is not supported or enabled on this system. " +
                    "Landlock requires Linux kernel 5.13+ and must be enabled via the 'landlock' LSM " +
                    "(check /sys/kernel/security/lsm or the kernel boot parameters, e.g., 'lsm=landlock,capability,yama,apparmor').",
            )
        }
        LinuxNative.SyscallResult
            .Error<LinuxNative.SyscallHandledState.Unhandled>(errno, -1L)
            .throwErrno("landlock_restrict_self")
    }

    context(arena: NativeArena)
    internal fun applyUserRules(
        ruleset: LandlockRuleset<RulesetState.Building>,
        policy: PolicyDefinition<*>,
        abi: Int,
        allFsRead: Long,
    ) {
        policy.allowedFsReadPaths.forEach { addRule(ruleset, it, allFsRead) }
        val writeFlags = LANDLOCK_ACCESS_FS_WRITE_FILE or LANDLOCK_ACCESS_FS_MAKE_REG or
            LANDLOCK_ACCESS_FS_MAKE_DIR or LANDLOCK_ACCESS_FS_REMOVE_FILE or
            LANDLOCK_ACCESS_FS_REMOVE_DIR or (if (abi >= ABI_V3) LANDLOCK_ACCESS_FS_TRUNCATE else 0)
        policy.allowedFsWritePaths.forEach { addRule(ruleset, it, writeFlags) }
    }

    internal fun getAccessMask(
        abi: Int,
        policy: PolicyDefinition<*>,
        fallback: Platform.FallbackBehavior = Platform.configuredFallback(),
    ): Long {
        var accessMaskFs = getFullAccessMask(1) // Base mask
        if (abi >= 2) accessMaskFs = accessMaskFs or LANDLOCK_ACCESS_FS_REFER
        if (abi >= ABI_V3) accessMaskFs = accessMaskFs or LANDLOCK_ACCESS_FS_TRUNCATE
        if (abi >= ABI_V5) accessMaskFs = accessMaskFs or LANDLOCK_ACCESS_FS_IOCTL_DEV

        validateAbiSupport(abi, policy, fallback)
        return accessMaskFs
    }

    internal fun getNetAccessMask(
        abi: Int,
        policy: PolicyDefinition<*>,
    ): Long {
        if (abi < 4) return 0L
        var mask = 0L
        if (!policy.isSyscallAllowed(Syscall.BIND)) {
            mask = mask or LANDLOCK_ACCESS_NET_BIND_TCP
        }
        if (!policy.isSyscallAllowed(Syscall.CONNECT)) {
            mask = mask or LANDLOCK_ACCESS_NET_CONNECT_TCP
        }
        return mask
    }

    private fun validateAbiSupport(
        abi: Int,
        policy: PolicyDefinition<*>,
        fallback: Platform.FallbackBehavior,
    ) {
        val unsupportedErrors = mutableListOf<String>()
        if (abi < 2 && (policy.isSyscallAllowed(Syscall.RENAME) || policy.isSyscallAllowed(Syscall.LINK))) {
            unsupportedErrors.add("Policy allows rename/link syscalls, but this kernel is too old (ABI v$abi)")
        }
        if (abi < ABI_V3 && (policy.isSyscallAllowed(Syscall.TRUNCATE) || policy.isSyscallAllowed(Syscall.FTRUNCATE))) {
            unsupportedErrors.add("Policy allows truncate syscalls, but this kernel is too old (ABI v$abi)")
        }
        if (abi < ABI_V5 && policy.isSyscallAllowed(Syscall.IOCTL)) {
            unsupportedErrors.add("Policy allows ioctl, but this kernel is too old (ABI v$abi)")
        }
        if (unsupportedErrors.isNotEmpty()) {
            val msg = "Fatal Security Error: ${unsupportedErrors.joinToString("; ")}"
            if (fallback == Platform.FallbackBehavior.FAIL) {
                throw UnsupportedOperationException(msg)
            } else if (fallback == Platform.FallbackBehavior.WARN_AND_BYPASS) {
                logger.warning(msg)
            }
        }
    }

    context(arena: NativeArena)
    internal fun createRuleset(
        accessMaskFs: Long,
        abi: Int,
    ): FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned> = createRuleset(accessMaskFs, 0L, abi)

    context(arena: NativeArena)
    internal fun createRuleset(
        accessMaskFs: Long,
        accessMaskNet: Long,
        abi: Int,
    ): FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned> {
        val rulesetAttr = LandlockRulesetAttrSegment.allocate()
        rulesetAttr.setHandledAccessFs(accessMaskFs)
        rulesetAttr.setHandledAccessNet(accessMaskNet)
        rulesetAttr.setScoped(0L)
        val size = rulesetAttrSize(abi)
        val rulesetAttrManaged = rulesetAttr.managed
        val res = LinuxNative.raw.syscall(
            NativeConstants.LANDLOCK_CREATE_RULESET_NR,
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(rulesetAttrManaged),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(size),
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(ManagedSegment.NULL),
        )
        return when (val created = mapCreateRuleset(res)) {
            is LandlockFdOutcome.Ok -> created.fd
            is LandlockFdOutcome.Err -> throwCreateRuleset(created.errno)
        }
    }

    context(arena: NativeArena)
    internal fun tryCreateRuleset(
        accessMaskFs: Long,
        abi: Int,
    ): LandlockFdOutcome = tryCreateRuleset(accessMaskFs, 0L, abi)

    context(arena: NativeArena)
    internal fun tryCreateRuleset(
        accessMaskFs: Long,
        accessMaskNet: Long,
        abi: Int,
        native: NativeEngine = LinuxNative.snapshot(),
        ipcScope: LandlockIpcScope = LandlockIpcScope.NONE,
    ): LandlockFdOutcome {
        require(ipcScope == LandlockIpcScope.NONE || abi >= ABI_IPC_SCOPING) { "Landlock IPC scoping requires ABI 6+" }
        val rulesetAttr = LandlockRulesetAttrSegment.allocate()
        rulesetAttr.setHandledAccessFs(accessMaskFs)
        rulesetAttr.setHandledAccessNet(accessMaskNet)
        rulesetAttr.setScoped(ipcScope.kernelMask)
        val size = rulesetAttrSize(abi)
        val res = native.raw.syscall(
            NativeConstants.LANDLOCK_CREATE_RULESET_NR,
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(rulesetAttr.managed),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(size),
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(ManagedSegment.NULL),
        )
        return mapCreateRuleset(res)
    }

    private val noAfterTypedStore: () -> Unit = {}

    context(arena: NativeArena)
    internal fun tryCreateRulesetRetained(
        accessMaskFs: Long,
        accessMaskNet: Long,
        abi: Int,
        retained: PreparedLandlock,
    ): LandlockFdOutcome = tryCreateRulesetRetainedWithPostStore(accessMaskFs, accessMaskNet, abi, retained, noAfterTypedStore)

    context(arena: NativeArena)
    internal fun tryCreateRulesetRetainedWithPostStore(
        accessMaskFs: Long,
        accessMaskNet: Long,
        abi: Int,
        retained: PreparedLandlock,
        afterTypedStore: () -> Unit,
    ): LandlockFdOutcome {
        val native = retained.requireAcquisitionReady()
        val rulesetAttr = LandlockRulesetAttrSegment.allocate()
        rulesetAttr.setHandledAccessFs(accessMaskFs)
        rulesetAttr.setHandledAccessNet(accessMaskNet)
        rulesetAttr.setScoped(0L)
        val size = rulesetAttrSize(abi)
        val res = native.raw.syscall(
            NativeConstants.LANDLOCK_CREATE_RULESET_NR,
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(rulesetAttr.managed),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(size),
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(ManagedSegment.NULL),
        )
        return retained.mapRetainedAcquisition(res, afterTypedStore)
    }

    context(arena: NativeArena)
    internal fun addRuleToRuleset(
        ruleset: LandlockRuleset<RulesetState.Building>,
        pathFd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
        accessMask: Long,
    ): AddRuleResult {
        val pathAttr = LandlockPathBeneathAttrSegment.allocate()
        pathAttr.setAllowedAccess(accessMask)
        pathAttr.setParentFd(pathFd.value)
        val pathAttrManaged = pathAttr.managed
        val res = ruleset.native.raw.syscall(
            NativeConstants.LANDLOCK_ADD_RULE_NR,
            io.mazewall.platform.syscall.NativeArg
                .FdArg(ruleset.fd),
            io.mazewall.platform.syscall.NativeArg
                .LongArg(NativeConstants.LANDLOCK_RULE_PATH_BENEATH.toLong()),
            io.mazewall.platform.syscall.NativeArg
                .MemoryArg(pathAttrManaged),
            io.mazewall.platform.syscall.NativeArg
                .IntArg(0),
        )
        return when (res) {
            is LinuxNative.SyscallResult.Success -> AddRuleResult.Success
            is LinuxNative.SyscallResult.Error -> {
                if (res.errno == NativeConstants.ENOSYS ||
                    res.errno == NativeConstants.EOPNOTSUPP ||
                    res.errno == NativeConstants.ENOPKG
                ) {
                    val errnoName = when (res.errno) {
                        NativeConstants.ENOSYS -> "ENOSYS"
                        NativeConstants.EOPNOTSUPP -> "EOPNOTSUPP"
                        NativeConstants.ENOPKG -> "ENOPKG"
                        else -> "UNKNOWN"
                    }
                    throw UnsupportedKernelFeatureException(
                        "landlock_add_rule failed with $errnoName. " +
                        "Landlock is not supported or enabled on this system. " +
                        "Landlock requires Linux kernel 5.13+ and must be enabled via the 'landlock' LSM " +
                        "(check /sys/kernel/security/lsm or the kernel boot parameters, e.g., 'lsm=landlock,capability,yama,apparmor').",
                    )
                }
                AddRuleResult.Error(res.errno)
            }
        }
    }
}

private fun mapCreateRuleset(res: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>): LandlockFdOutcome {
    return when (res) {
        is LinuxNative.SyscallResult.Success ->
            LandlockFdOutcome.Ok(res.getFdOrThrow("create ruleset", FileDescriptorRole.Ruleset))
        is LinuxNative.SyscallResult.Error -> LandlockFdOutcome.Err(res.errno, res.rawValue)
    }
}

private fun throwCreateRuleset(errno: Int): Nothing {
    if (errno == NativeConstants.ENOSYS ||
        errno == NativeConstants.EOPNOTSUPP ||
        errno == NativeConstants.ENOPKG
    ) {
        val errnoName = when (errno) {
            NativeConstants.ENOSYS -> "ENOSYS"
            NativeConstants.EOPNOTSUPP -> "EOPNOTSUPP"
            NativeConstants.ENOPKG -> "ENOPKG"
            else -> "UNKNOWN"
        }
        throw UnsupportedKernelFeatureException(
            "landlock_create_ruleset failed with $errnoName. " +
                "Landlock is not supported or enabled on this system. " +
                "Landlock requires Linux kernel 5.13+ and must be enabled via the 'landlock' LSM " +
                "(check /sys/kernel/security/lsm or the kernel boot parameters, e.g., 'lsm=landlock,capability,yama,apparmor').",
        )
    }
    LinuxNative.SyscallResult
        .Error<LinuxNative.SyscallHandledState.Unhandled>(errno, -1L)
        .throwErrno("landlock_create_ruleset")
}
