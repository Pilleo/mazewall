package dev.mazewall.kernelhound.internal.testing

import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Validates `..` traversal paths (such as OpenJDK `${java.home}/bin/../lib/libnio.so` RPATH entries)
 * strictly under configured `java.home` roots while failing closed on symlink escapes, dangling
 * symlinks, missing intermediate directories, trailing `..`, and non-ENOENT filesystem errors.
 */
internal object JavaHomePathGuard {
    fun isSafeJavaHomeTraversal(
        path: String,
        javaHomeRoots: List<String>,
        realPathResolver: (Path) -> Path? = ::resolveRealPathGuarded,
        existsNoFollow: (Path) -> Boolean = ::existsNoFollowGuarded,
    ): Boolean {
        val validInput = javaHomeRoots.isNotEmpty() && path.startsWith('/') && '\u0000' !in path
        val resolved =
            if (validInput) {
                val segments = path.split('/').filter { it.isNotEmpty() && it != "." }
                resolveTraversalSegments(segments, javaHomeRoots, realPathResolver)
            } else {
                null
            }
        return resolved != null && isResolvedLeafSafe(resolved, javaHomeRoots, realPathResolver, existsNoFollow)
    }

    private fun isResolvedLeafSafe(
        resolved: Path,
        javaHomeRoots: List<String>,
        realPathResolver: (Path) -> Path?,
        existsNoFollow: (Path) -> Boolean,
    ): Boolean {
        val parentPath = resolved.parent
        val fileName = resolved.fileName
        val parentReal = if (parentPath != null && fileName != null) realPathResolver(parentPath) else null
        val parentSafe = parentReal != null && FdDescriptorTable.isUnderDirectoryRoot(parentReal.toString(), javaHomeRoots)
        val leafSafe =
            if (parentSafe) {
                val canonicalLeaf = parentReal.resolve(fileName)
                if (!existsNoFollow(canonicalLeaf)) {
                    true
                } else {
                    val leafReal = realPathResolver(canonicalLeaf)
                    leafReal != null && FdDescriptorTable.isUnderDirectoryRoot(leafReal.toString(), javaHomeRoots)
                }
            } else {
                false
            }
        return leafSafe
    }

    private fun resolveTraversalSegments(
        segments: List<String>,
        javaHomeRoots: List<String>,
        realPathResolver: (Path) -> Path?,
    ): Path? {
        var current: Path? = if (segments.isEmpty()) null else parsePathOrNull("/")
        var idx = 0
        while (current != null && idx < segments.size) {
            val seg = segments[idx]
            current =
                when {
                    seg == ".." && idx == segments.lastIndex -> null
                    seg == ".." -> resolveParentUnderRoots(current, javaHomeRoots, realPathResolver)
                    else -> resolveChildOrNull(current, seg)
                }
            idx++
        }
        return current
    }

    private fun resolveParentUnderRoots(
        current: Path,
        javaHomeRoots: List<String>,
        realPathResolver: (Path) -> Path?,
    ): Path? {
        val preReal = realPathResolver(current)
        val preSafe = preReal != null && FdDescriptorTable.isUnderDirectoryRoot(preReal.toString(), javaHomeRoots)
        val parentStep = if (preSafe) resolveChildOrNull(preReal, "..") else null
        val postReal = if (parentStep != null) realPathResolver(parentStep) else null
        return postReal?.takeIf { FdDescriptorTable.isUnderDirectoryRoot(it.toString(), javaHomeRoots) }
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

    private fun resolveRealPathGuarded(path: Path): Path? =
        InternalSnapshotGuard.guarded {
            try {
                path.toRealPath()
            } catch (_: IOException) {
                null
            } catch (_: SecurityException) {
                null
            } catch (_: InvalidPathException) {
                null
            }
        }

    private fun existsNoFollowGuarded(path: Path): Boolean =
        InternalSnapshotGuard.guarded {
            try {
                val _ = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                true
            } catch (_: NoSuchFileException) {
                false
            } catch (_: IOException) {
                // Treat non-ENOENT errors as existing so realPathResolver fails closed.
                true
            } catch (_: SecurityException) {
                true
            }
        }
}
