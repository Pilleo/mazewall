@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.DecodedOpenFlags
import dev.mazewall.ffi.OpenFlagBit
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.NoSuchFileException
import java.nio.file.NotLinkException
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

internal sealed interface SymlinkFlagPolicy {
    data object Follow : SymlinkFlagPolicy

    data object NoFollow : SymlinkFlagPolicy

    data object UnknownFailClosed : SymlinkFlagPolicy
}

internal sealed interface SymlinkProbe {
    data class Link(
        val target: Path,
    ) : SymlinkProbe

    data object NotALink : SymlinkProbe

    data object Error : SymlinkProbe
}

/**
 * Resolves existing parent directory symlinks and, when the syscall dereferences the leaf,
 * leaf/chained/dangling symlinks for path operands matching allowed path prefixes.
 *
 * Never dereferences leaf symlinks on non-following syscalls (`unlink*`, `rename*`, `lchown`,
 * `mkdir*`, `rmdir`, `link`, `symlink*` linkpath, `open*` with `O_NOFOLLOW`,
 * `fchmodat2`/`fchownat`/`newfstatat`/`statx` with `AT_SYMLINK_NOFOLLOW`, `linkat` without
 * `AT_SYMLINK_FOLLOW`) unless a trailing slash forces kernel directory resolution. Fails closed
 * on symlink loops, unreadable symlink errors, and non-ENOENT/non-NotLink failures.
 */
internal object AllowedWritePathGuard {
    private const val MAX_SYMLINK_HOPS = 16
    private const val STATX_FLAGS_ARG_INDEX = 2
    private const val FACCESSAT2_FLAGS_ARG_INDEX = 3
    private const val FCHMODAT2_FLAGS_ARG_INDEX = 3
    private const val FSTATAT_FLAGS_ARG_INDEX = 3
    private const val FCHOWNAT_FLAGS_ARG_INDEX = 4
    private const val LINKAT_FLAGS_ARG_INDEX = 4
    private const val AT_EACCESS: Int = 0x200
    private const val AT_NO_AUTOMOUNT: Int = 0x800
    private const val AT_STATX_SYNC_TYPE: Int = 0x6000
    internal const val AT_SYMLINK_FOLLOW: Int = 0x400
    private val REPEATED_SLASHES: Regex = Regex("/+")

    fun symlinkFlagPolicyFor(
        syscall: Syscall,
        args: LongArray,
    ): SymlinkFlagPolicy {
        val noFollow = dev.mazewall.ffi.NativeConstants.AT_SYMLINK_NOFOLLOW
        val emptyPath = dev.mazewall.ffi.NativeConstants.AT_EMPTY_PATH
        val (flagIdx, allowedMask) =
            when (syscall) {
                Syscall.FACCESSAT2 -> FACCESSAT2_FLAGS_ARG_INDEX to (noFollow or AT_EACCESS or emptyPath)
                Syscall.FCHMODAT2 -> FCHMODAT2_FLAGS_ARG_INDEX to noFollow
                Syscall.FCHOWNAT -> FCHOWNAT_FLAGS_ARG_INDEX to (noFollow or emptyPath)
                Syscall.FSTATAT -> FSTATAT_FLAGS_ARG_INDEX to (noFollow or emptyPath or AT_NO_AUTOMOUNT)
                Syscall.STATX -> STATX_FLAGS_ARG_INDEX to (noFollow or emptyPath or AT_NO_AUTOMOUNT or AT_STATX_SYNC_TYPE)
                else -> return SymlinkFlagPolicy.Follow
            }
        val flags = args.getOrElse(flagIdx) { 0L }.toInt()
        return when {
            (flags and allowedMask.inv()) != 0 -> SymlinkFlagPolicy.UnknownFailClosed
            (flags and noFollow) != 0 -> SymlinkFlagPolicy.NoFollow
            else -> SymlinkFlagPolicy.Follow
        }
    }

    fun hasAtSymlinkNoFollowFlag(
        syscall: Syscall,
        args: LongArray,
    ): Boolean =
        when (symlinkFlagPolicyFor(syscall, args)) {
            SymlinkFlagPolicy.NoFollow -> true
            SymlinkFlagPolicy.Follow,
            SymlinkFlagPolicy.UnknownFailClosed,
            -> false
        }

    fun hasAtSymlinkFollowFlag(
        syscall: Syscall,
        args: LongArray,
    ): Boolean {
        if (syscall != Syscall.LINKAT) return false
        val allowedMask = AT_SYMLINK_FOLLOW or dev.mazewall.ffi.NativeConstants.AT_EMPTY_PATH
        val flags = args.getOrElse(LINKAT_FLAGS_ARG_INDEX) { 0L }.toInt()
        return (flags and AT_SYMLINK_FOLLOW) != 0 || (flags and allowedMask.inv()) != 0
    }

    fun followsLeafSymlink(
        obs: IoSyscallObservation,
        isSecondaryPath: Boolean,
        arch: Arch = Arch.current(),
    ): Boolean =
        if (isSecondaryPath) {
            obs.syscall == Syscall.SYMLINK || obs.syscall == Syscall.SYMLINKAT
        } else {
            followsPrimaryLeafSymlink(obs, arch)
        }

    private fun followsPrimaryLeafSymlink(
        obs: IoSyscallObservation,
        arch: Arch,
    ): Boolean =
        when (primaryLeafSymlinkPolicy(obs, arch)) {
            SymlinkFlagPolicy.Follow -> true
            SymlinkFlagPolicy.NoFollow -> false
            SymlinkFlagPolicy.UnknownFailClosed -> true
        }

    private fun primaryLeafSymlinkPolicy(
        obs: IoSyscallObservation,
        arch: Arch,
    ): SymlinkFlagPolicy =
        when (obs.syscall) {
            Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2 -> {
                val flags = obs.eventMeta.openFlags
                val hasNoFollow =
                    !obs.eventMeta.openFlagsUnreadable &&
                        flags != null &&
                        OpenFlagBit.NOFOLLOW in DecodedOpenFlags.decode(flags, arch).flags
                if (hasNoFollow) SymlinkFlagPolicy.NoFollow else SymlinkFlagPolicy.Follow
            }
            Syscall.CREAT,
            Syscall.ACCESS,
            Syscall.FACCESSAT,
            Syscall.TRUNCATE,
            Syscall.CHMOD,
            Syscall.FCHMODAT,
            Syscall.CHOWN,
            -> SymlinkFlagPolicy.Follow
            Syscall.FACCESSAT2,
            Syscall.FCHMODAT2,
            Syscall.FCHOWNAT,
            Syscall.FSTATAT,
            Syscall.STATX,
            -> if (obs.eventMeta.effectMeta.hasAtSymlinkNoFollowFlag) SymlinkFlagPolicy.NoFollow else SymlinkFlagPolicy.Follow
            Syscall.LINKAT -> if (obs.eventMeta.effectMeta.hasAtSymlinkFollowFlag) SymlinkFlagPolicy.Follow else SymlinkFlagPolicy.NoFollow
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.LCHOWN,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.LINK,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
            -> SymlinkFlagPolicy.NoFollow
            else -> SymlinkFlagPolicy.UnknownFailClosed
        }

    fun escapesAllowedPrefixes(
        rawPath: String,
        allowedPrefixes: List<String>,
        followLeaf: Boolean,
        probe: (Path) -> SymlinkProbe = ::probeSymlinkGuarded,
    ): Boolean {
        val normalizedRoots = normalizePrefixes(allowedPrefixes)
        val valid = normalizedRoots.isNotEmpty() && rawPath.startsWith('/') && '\u0000' !in rawPath
        val pathSegments = if (valid) splitCleanSegments(rawPath) else return true
        val matchedRoot = findLongestMatchingPrefix(pathSegments, normalizedRoots)
        val rootPath = matchedRoot?.let(::parsePathOrNull)
        val state = WalkState(normalizedRoots, followLeaf || forcesDirectoryFollow(rawPath), probe)
        val rootSegCount = matchedRoot?.let { splitCleanSegments(it).size } ?: 0
        val tailSegments = pathSegments.subList(rootSegCount, pathSegments.size)
        pushFrontInOrder(state.pending, tailSegments)
        val needsRootCheck = tailSegments.isNotEmpty() || state.followLeaf
        val initialCurrent =
            rootPath?.let { if (needsRootCheck) resolveValidatedRoot(it, state) else it } ?: return true
        state.current = initialCurrent
        return walkPendingSegments(state)
    }

    internal fun forcesDirectoryFollow(rawPath: String): Boolean = rawPath.endsWith('/') || rawPath.split('/').lastOrNull { it.isNotEmpty() } == "."

    private class WalkState(
        val allowedRoots: List<String>,
        var followLeaf: Boolean,
        val probe: (Path) -> SymlinkProbe,
        val pending: ArrayDeque<String> = ArrayDeque(),
        var current: Path = Path.of("/"),
        var hops: Int = 0,
    )

    private fun walkPendingSegments(state: WalkState): Boolean {
        while (state.pending.isNotEmpty()) {
            val seg = state.pending.removeFirst()
            val ok =
                if (seg == "..") {
                    stepParent(state)
                } else {
                    stepChild(state, seg)
                }
            if (!ok) return true
        }
        return false
    }

    private fun stepParent(state: WalkState): Boolean {
        val parent = state.current.parent ?: return false
        if (!FdDescriptorTable.isUnderDirectoryRoot(parent.toString(), state.allowedRoots)) {
            return false
        }
        state.current = parent
        return true
    }

    private fun stepChild(
        state: WalkState,
        seg: String,
    ): Boolean {
        val isLeaf = state.pending.isEmpty()
        val candidate =
            resolveChildOrNull(state.current, seg)
                ?.takeIf { FdDescriptorTable.isUnderDirectoryRoot(it.toString(), state.allowedRoots) }
                ?: return false
        return if (isLeaf && !state.followLeaf) {
            state.current = candidate
            true
        } else {
            probeAndAdvance(state, candidate, isLeaf)
        }
    }

    private fun probeAndAdvance(
        state: WalkState,
        candidate: Path,
        isLeaf: Boolean,
    ): Boolean =
        when (val res = state.probe(candidate)) {
            SymlinkProbe.NotALink -> {
                state.current = candidate
                true
            }
            SymlinkProbe.Error -> false
            is SymlinkProbe.Link -> expandSymlink(state, candidate, res.target.toString(), isLeaf)
        }

    private fun expandSymlink(
        state: WalkState,
        linkPath: Path,
        targetStr: String,
        wasLeaf: Boolean,
    ): Boolean {
        state.hops++
        if (state.hops > MAX_SYMLINK_HOPS || targetStr.isEmpty() || '\u0000' in targetStr) {
            return false
        }
        if (wasLeaf && forcesDirectoryFollow(targetStr)) {
            state.followLeaf = true
        }
        val targetSegments = splitCleanSegments(targetStr)
        return if (targetStr.startsWith('/')) {
            expandAbsoluteTarget(state, targetSegments)
        } else {
            val parent = linkPath.parent ?: return false
            state.current = parent
            pushFrontInOrder(state.pending, targetSegments)
            true
        }
    }

    private fun expandAbsoluteTarget(
        state: WalkState,
        targetSegments: List<String>,
    ): Boolean {
        val matchedPrefix = findLongestMatchingPrefix(targetSegments, state.allowedRoots)
        val prefixPath = matchedPrefix?.let(::parsePathOrNull) ?: return false
        val prefixLen = splitCleanSegments(matchedPrefix).size
        val remaining = targetSegments.subList(prefixLen, targetSegments.size)
        val needsRootCheck = remaining.isNotEmpty() || state.pending.isNotEmpty() || state.followLeaf
        pushFrontInOrder(state.pending, remaining)
        val validatedRoot = if (needsRootCheck) resolveValidatedRoot(prefixPath, state) else prefixPath
        val result = validatedRoot != null
        if (validatedRoot != null) {
            state.current = validatedRoot
        }
        return result
    }

    private fun resolveValidatedRoot(
        initialRoot: Path,
        state: WalkState,
    ): Path? {
        var current: Path? = initialRoot
        var resolved: Path? = null
        while (current != null && resolved == null) {
            if (!FdDescriptorTable.isUnderDirectoryRoot(current.toString(), state.allowedRoots)) {
                current = null
            } else {
                when (val res = state.probe(current)) {
                    SymlinkProbe.NotALink -> resolved = current
                    SymlinkProbe.Error -> current = null
                    is SymlinkProbe.Link -> {
                        val step = stepRootSymlink(current, res.target.toString(), state)
                        current = step.nextRoot
                        if (step.finalRoot != null) resolved = step.finalRoot
                    }
                }
            }
        }
        return resolved
    }

    private data class RootStep(
        val nextRoot: Path? = null,
        val finalRoot: Path? = null,
    )

    private fun stepRootSymlink(
        current: Path,
        targetStr: String,
        state: WalkState,
    ): RootStep {
        state.hops++
        val validTarget = state.hops <= MAX_SYMLINK_HOPS && targetStr.isNotEmpty() && '\u0000' !in targetStr
        val rawSegments = if (validTarget) splitCleanSegments(targetStr) else return RootStep()
        if (forcesDirectoryFollow(targetStr)) {
            state.followLeaf = true
        }
        val combined =
            if (targetStr.startsWith('/')) rawSegments else resolveRelativeRootSegments(current.parent, rawSegments)
        val prefix = combined?.let { findLongestMatchingPrefix(it, state.allowedRoots) }
        val prefixPath = prefix?.let(::parsePathOrNull) ?: return RootStep()
        val prefixLen = splitCleanSegments(prefix).size
        return if (prefixLen < combined.size) {
            pushFrontInOrder(state.pending, combined.subList(prefixLen, combined.size))
            RootStep(finalRoot = resolveValidatedRoot(prefixPath, state))
        } else {
            RootStep(nextRoot = prefixPath)
        }
    }

    /**
     * Resolves only leading `..` segments relative to a root symlink's parent directory so
     * relative root aliases (e.g. `/tmp/a -> ../b/escape/..`) still match `/tmp/b` without
     * collapsing internal `escape/..` segments prior to probing `escape`.
     */
    private fun resolveRelativeRootSegments(
        linkParent: Path?,
        rawTargetSegments: List<String>,
    ): List<String>? {
        var base = linkParent ?: return null
        var idx = 0
        while (idx < rawTargetSegments.size && rawTargetSegments[idx] == "..") {
            base = base.parent ?: return null
            idx++
        }
        val baseSegments = splitCleanSegments(base.toString())
        return baseSegments + rawTargetSegments.subList(idx, rawTargetSegments.size)
    }

    private fun pushFrontInOrder(
        pending: ArrayDeque<String>,
        segments: List<String>,
    ) {
        for (idx in segments.lastIndex downTo 0) {
            pending.addFirst(segments[idx])
        }
    }

    private fun normalizePrefixes(rawPrefixes: List<String>): List<String> =
        rawPrefixes
            .mapNotNull { raw ->
                val collapsed = if ("//" in raw) REPEATED_SLASHES.replace(raw, "/") else raw
                val trimmed = collapsed.trimEnd('/')
                trimmed.takeIf { it.isNotEmpty() && it.startsWith('/') && '\u0000' !in it }
            }.distinct()

    private fun splitCleanSegments(path: String): List<String> = path.split('/').filter { it.isNotEmpty() && it != "." }

    private fun findLongestMatchingPrefix(
        pathSegments: List<String>,
        normalizedRoots: List<String>,
    ): String? {
        var bestRoot: String? = null
        var bestLen = -1
        for (root in normalizedRoots) {
            val rootSegments = splitCleanSegments(root)
            if (rootSegments.isEmpty() || rootSegments.size > pathSegments.size || rootSegments.size <= bestLen) {
                continue
            }
            var matches = true
            for (idx in rootSegments.indices) {
                val seg = pathSegments[idx]
                if (seg == ".." || seg != rootSegments[idx]) {
                    matches = false
                    break
                }
            }
            if (matches) {
                bestRoot = root
                bestLen = rootSegments.size
            }
        }
        return bestRoot
    }

    private fun parsePathOrNull(raw: String): Path? =
        try {
            Path.of(raw)
        } catch (_: InvalidPathException) {
            null
        }

    private fun resolveChildOrNull(
        base: Path,
        child: String,
    ): Path? =
        try {
            base.resolve(child)
        } catch (_: InvalidPathException) {
            null
        }

    private fun probeSymlinkGuarded(path: Path): SymlinkProbe =
        InternalSnapshotGuard.guarded {
            try {
                SymlinkProbe.Link(Files.readSymbolicLink(path))
            } catch (_: NoSuchFileException) {
                SymlinkProbe.NotALink
            } catch (_: NotLinkException) {
                SymlinkProbe.NotALink
            } catch (_: IOException) {
                SymlinkProbe.Error
            } catch (_: SecurityException) {
                SymlinkProbe.Error
            }
        }
}
