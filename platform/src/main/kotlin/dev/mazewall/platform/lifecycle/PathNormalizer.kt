package dev.mazewall.platform.lifecycle

import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.Paths

/** Closed resolution outcome for a single candidate path prior to Landlock rule pruning. */
internal sealed interface ResolvedPath {
    val path: Path

    data class Physical(
        override val path: Path,
    ) : ResolvedPath

    data class MissingTail(
        override val path: Path,
    ) : ResolvedPath

    data class Unresolvable(
        override val path: Path,
        val cause: Throwable,
    ) : ResolvedPath
}

internal data class ResolvedEntry(
    val path: Path,
    val hasSymlink: Boolean,
    val isRealDirectory: Boolean,
)

/**
 * Handles normalization, physical resolution (symlink following), and pruning of filesystem paths.
 *
 * This component ensures that paths provided in SBoB files are resolved to their physical locations
 * on disk before being applied as security rules. This prevents Time-of-Check to Time-of-Use (TOCTOU)
 * vulnerabilities and "dot-dot-through-symlink" attacks where a syntactically harmless path
 * (e.g., `/app/link/../etc/passwd`) points to a sensitive location.
 *
 * NOTE ON MULTI-THREADED I/O & TOCTOU: PathNormalizer performs static path-based pruning which
 * inherently assumes a stable filesystem layout during the execution of [normalizeAndPrune].
 * If another thread or process alters directories/symlinks concurrently, the static pruning results
 * could be inconsistent. Once the sandboxing rules are registered under Landlock, however,
 * the policy is secured at the kernel level using inode-based tracking, making runtime accesses
 * immune to directory renaming and symlink swap attacks.
 */
public object PathNormalizer {
    /**
     * Resolves all paths against [baseCwd] if they are relative, resolves them to their physical
     * real path (following symlinks), and prunes redundant subpaths.
     *
     * Pruning is performed to reduce the number of rules added to Landlock. A path is pruned if
     * it is a subpath of a previously included directory.
     *
     * @param paths The set of raw path strings to normalize and prune.
     * @param baseCwd The base directory to resolve relative paths against.
     * @return A set of resolved, absolute, and pruned path strings.
     */
    public fun normalizeAndPrune(
        paths: Set<String>,
        baseCwd: Path?,
    ): Set<String> {
        if (paths.isEmpty()) return paths

        val entries =
            paths
                .map { pathStr ->
                    var p = Paths.get(pathStr)
                    if (!p.isAbsolute) {
                        val cwd = requireNotNull(baseCwd) { "SBoB contains relative path '$pathStr' but no baseCwd was provided." }
                        p = cwd.resolve(p)
                    }
                    // Inspect symlinks on the UNNORMALIZED absolute path BEFORE syntactic '..' collapse
                    // so paths like /app/link/../etc/passwd still detect `link`.
                    val rawAbs = p.toAbsolutePath()
                    val hasSymlink = hasSymbolicLinkComponent(rawAbs)
                    val resolved =
                        when (val outcome = resolvePath(rawAbs)) {
                            is ResolvedPath.Physical -> outcome.path
                            is ResolvedPath.MissingTail -> outcome.path
                            is ResolvedPath.Unresolvable -> throw outcome.cause
                        }
                    Triple(resolved, hasSymlink, Files.isDirectory(resolved, LinkOption.NOFOLLOW_LINKS))
                }.groupBy({ it.first }, { it.second to it.third })
                .map { (resolved, flags) ->
                    ResolvedEntry(
                        path = resolved,
                        hasSymlink = flags.any { it.first },
                        isRealDirectory = flags.any { it.second },
                    )
                }.sortedBy { it.path }

        return pruneResolved(entries)
    }

    /** Pure pruning pass over already-resolved path entries. */
    internal fun pruneResolved(entries: List<ResolvedEntry>): Set<String> {
        val result = mutableListOf<Path>()
        var currentParent: Path? = null

        for (entry in entries) {
            // Pruning logic:
            // 1. If we don't have a currentParent, or the current path is NOT a subpath of currentParent,
            //    or if the current path has a symlink component, we must include this path in the result.
            // 2. We only update currentParent if the new path is a real directory (not a symlink) and has no symlink component.
            if (currentParent == null || entry.hasSymlink || !entry.path.startsWith(currentParent)) {
                result.add(entry.path)
                currentParent =
                    if (entry.isRealDirectory && !entry.hasSymlink) {
                        entry.path
                    } else {
                        null
                    }
            }
        }
        return result.map { it.toString() }.toSet()
    }

    private fun hasSymbolicLinkComponent(rawAbs: Path): Boolean {
        var current: Path? = rawAbs
        while (current != null) {
            if (Files.isSymbolicLink(current)) {
                return true
            }
            current = current.parent
        }
        return false
    }

    internal fun resolvePhysicalOrSyntactic(p: Path): Path =
        when (val outcome = resolvePath(p.toAbsolutePath())) {
            is ResolvedPath.Physical -> outcome.path
            is ResolvedPath.MissingTail -> outcome.path
            is ResolvedPath.Unresolvable -> throw outcome.cause
        }

    internal fun resolvePath(rawAbs: Path): ResolvedPath {
        var current: Path? = rawAbs
        var suffix = Paths.get("")
        var missingTail = false
        var terminal: ResolvedPath? = null
        while (current != null && terminal == null) {
            val step = tryRealPath(rawAbs, current, suffix, missingTail)
            if (step != null) {
                terminal = step
            } else {
                missingTail = true
                suffix = prependFileName(current, suffix)
                current = current.parent
            }
        }
        return terminal ?: ResolvedPath.MissingTail(rawAbs.normalize())
    }

    private fun tryRealPath(
        rawAbs: Path,
        current: Path,
        suffix: Path,
        missingTail: Boolean,
    ): ResolvedPath? =
        try {
            val real = current.toRealPath()
            if (missingTail) {
                ResolvedPath.MissingTail(real.resolve(suffix).normalize())
            } else {
                ResolvedPath.Physical(real)
            }
        } catch (_: NoSuchFileException) {
            null
        } catch (e: IOException) {
            // Fail closed on ELOOP, EACCES, or any other non-ENOENT filesystem error.
            ResolvedPath.Unresolvable(rawAbs, e)
        } catch (e: SecurityException) {
            ResolvedPath.Unresolvable(rawAbs, e)
        }

    private fun prependFileName(
        current: Path,
        suffix: Path,
    ): Path = current.fileName?.let { Paths.get(it.toString()).resolve(suffix) } ?: suffix
}
