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
 * Narrow opt-in read-only allowlist for cold-JVM runtime metadata reads when
 * `IoBoundarySpec.ignoreJdkRuntimeMetadataReads` is explicitly enabled (default `false`).
 *
 * Re-validates resolved symlink targets under `InternalSnapshotGuard` so symlinks planted inside
 * `${java.home}/conf/`, `${java.home}/lib/`, or `/etc/java-*` cannot escape to sensitive files
 * (while permitting Debian/Ubuntu OpenJDK's standard links to `/etc/java-*` and
 * `/etc/ssl/certs/java/cacerts`). Never exempts writes, `/etc/hosts`, `/etc/resolv.conf`,
 * `/etc/nsswitch.conf`, `/etc/passwd`, `/proc/self/environ`, or any path containing `..` segments.
 */
internal interface MetadataPathResolver {
    fun existsNoFollow(path: Path): Boolean

    fun isSymlink(path: Path): Boolean

    fun realPathOrNull(path: Path): Path?
}

private object DefaultMetadataPathResolver : MetadataPathResolver {
    override fun existsNoFollow(path: Path): Boolean =
        try {
            val _ = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            true
        } catch (_: NoSuchFileException) {
            false
        } catch (_: IOException) {
            true
        } catch (_: SecurityException) {
            true
        }

    override fun isSymlink(path: Path): Boolean =
        try {
            Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS).isSymbolicLink
        } catch (_: NoSuchFileException) {
            false
        } catch (_: IOException) {
            true
        } catch (_: SecurityException) {
            true
        }

    override fun realPathOrNull(path: Path): Path? =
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

internal object JdkRuntimeMetadataPaths {
    private val ETC_JAVA_REGEX: Regex = Regex("^/etc/java-[0-9]+-[a-zA-Z0-9._-]+/.+$")
    private const val SYS_FS_CGROUP_PREFIX = "/sys/fs/cgroup/"
    private const val DEBIAN_CACERTS_TARGET = "/etc/ssl/certs/java/cacerts"
    private val SELF_PID: String = ProcessHandle.current().pid().toString()
    private val JAVA_HOME_ROOTS: List<String> = JavaHomeRoots.roots()

    private val PROC_ALLOWED_EXACT: Set<String> =
        setOf(
            "/proc/cgroups",
            "/proc/self/cgroup",
            "/proc/self/mountinfo",
            "/proc/$SELF_PID/cgroup",
            "/proc/$SELF_PID/mountinfo",
        )

    private val CGROUP_METRIC_FILES: Set<String> =
        setOf(
            "cpu.max",
            "cpu.cfs_quota_us",
            "cpu.cfs_period_us",
            "cpu.shares",
            "cpu.weight",
            "memory.max",
            "memory.current",
            "memory.high",
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            "cpuset.cpus",
            "cpuset.cpus.effective",
        )

    private val JDK_LIB_EXACT_FILES: Set<String> =
        setOf(
            "tzdb.dat",
            "currency.data",
            "jvm.cfg",
            "modules",
            "jrt-fs.jar",
            "flavormap.properties",
            "content-types.properties",
            "psfont.properties.ja",
        )

    private val PSFONT_REGEX: Regex = Regex("^psfontj2d\\.properties(\\.[a-zA-Z0-9_-]+)?$")
    private val JFR_CONFIG_REGEX: Regex = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]*\\.jfc\\z")

    fun isExemptRead(
        path: String?,
        javaHomeRoots: List<String> = JAVA_HOME_ROOTS,
        followLeaf: Boolean = true,
        resolver: MetadataPathResolver = DefaultMetadataPathResolver,
    ): Boolean =
        path != null &&
            isSyntacticallyAllowed(path, javaHomeRoots) &&
            isResolvedTargetAllowed(path, javaHomeRoots, followLeaf || path.endsWith('/'), resolver)

    private fun isSyntacticallyAllowed(
        path: String,
        javaHomeRoots: List<String>,
    ): Boolean {
        if (!path.startsWith('/') || '\u0000' in path || "//" in path) return false
        val segments = path.split('/')
        if ("." in segments || ".." in segments) return false
        return path in PROC_ALLOWED_EXACT ||
            isAllowedCgroupMetric(path) ||
            ETC_JAVA_REGEX.matches(path) ||
            isAllowedJavaHomeMetadata(path, javaHomeRoots)
    }

    private fun isSyntacticallyAllowedTarget(
        path: String,
        javaHomeRoots: List<String>,
    ): Boolean = path == DEBIAN_CACERTS_TARGET || isSyntacticallyAllowed(path, javaHomeRoots)

    private fun isResolvedTargetAllowed(
        path: String,
        javaHomeRoots: List<String>,
        followLeaf: Boolean,
        resolver: MetadataPathResolver,
    ): Boolean =
        InternalSnapshotGuard.guarded {
            try {
                val p = Path.of(path)
                val resolved =
                    if (followLeaf) {
                        resolveFollowingLeaf(p, resolver)
                    } else {
                        resolvePreservingLeaf(p, resolver)
                    }
                resolved != null && isSyntacticallyAllowedTarget(resolved, javaHomeRoots)
            } catch (_: IOException) {
                false
            } catch (_: SecurityException) {
                false
            } catch (_: InvalidPathException) {
                false
            }
        }

    private fun resolveFollowingLeaf(
        p: Path,
        resolver: MetadataPathResolver,
    ): String? =
        when {
            resolver.existsNoFollow(p) -> resolver.realPathOrNull(p)?.toString()
            else -> resolveViaNearestExistingAncestor(p, resolver)
        }

    private fun resolvePreservingLeaf(
        p: Path,
        resolver: MetadataPathResolver,
    ): String? {
        val parent = p.parent
        val fileName = p.fileName
        val resolvedParent = if (parent != null && fileName != null) resolveViaNearestExistingAncestor(parent, resolver) else null
        return resolvedParent?.let { Path.of(it).resolve(fileName).toString() }
    }

    private fun resolveViaNearestExistingAncestor(
        p: Path,
        resolver: MetadataPathResolver,
    ): String? {
        val suffix = ArrayDeque<Path>()
        var cursor: Path? = p
        while (cursor != null && !resolver.existsNoFollow(cursor)) {
            cursor.fileName?.let(suffix::addFirst)
            cursor = cursor.parent
        }
        val base = cursor ?: return null
        var resolved = resolver.realPathOrNull(base) ?: return null
        for (part in suffix) {
            resolved = resolved.resolve(part)
        }
        return resolved.toString()
    }

    private fun isAllowedCgroupMetric(path: String): Boolean {
        if (!path.startsWith(SYS_FS_CGROUP_PREFIX)) return false
        val base = path.substringAfterLast('/')
        return base in CGROUP_METRIC_FILES
    }

    private fun isAllowedJavaHomeMetadata(
        path: String,
        javaHomeRoots: List<String>,
    ): Boolean {
        for (root in javaHomeRoots) {
            val prefix = root.trimEnd('/')
            if (prefix.isEmpty() || !path.startsWith("$prefix/")) continue
            val rel = path.removePrefix("$prefix/")
            val matched =
                when {
                    rel.startsWith("conf/") -> true
                    rel.startsWith("lib/security/") -> true
                    isAllowedJfrMetadata(rel) -> true
                    rel.startsWith("lib/") -> {
                        val libRel = rel.removePrefix("lib/")
                        '/' !in libRel && (libRel in JDK_LIB_EXACT_FILES || PSFONT_REGEX.matches(libRel))
                    }
                    else -> false
                }
            if (matched) return true
        }
        return false
    }

    private fun isAllowedJfrMetadata(rel: String): Boolean =
        when {
            rel == "lib/jfr" || rel == "lib/jfr/" -> true
            rel.startsWith("lib/jfr/") -> {
                val jfrRel = rel.removePrefix("lib/jfr/")
                '/' !in jfrRel && JFR_CONFIG_REGEX.matches(jfrRel)
            }
            else -> false
        }
}
