package dev.mazewall.kernelhound.internal.testing

import java.io.IOException
import java.nio.file.InvalidPathException
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Narrow opt-in read-only allowlist for cold-JVM runtime metadata reads when
 * `IoBoundarySpec.ignoreJdkRuntimeMetadataReads` is explicitly enabled (default `false`).
 *
 * Never exempts writes, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/passwd`,
 * `/proc/self/environ`, or any path containing `..` segments.
 */
internal object JdkRuntimeMetadataPaths {
    private val ETC_JAVA_REGEX: Regex = Regex("^/etc/java-[0-9]+-[a-zA-Z0-9._-]+/.+$")
    private const val SYS_FS_CGROUP_PREFIX = "/sys/fs/cgroup/"
    private val SELF_PID: String = ProcessHandle.current().pid().toString()
    private val JAVA_HOME_ROOTS: List<String> = computeJavaHomeRoots()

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

    fun isExemptRead(
        path: String?,
        javaHomeRoots: List<String> = JAVA_HOME_ROOTS,
    ): Boolean {
        if (path == null || !path.startsWith('/') || '\u0000' in path || "//" in path) return false
        val segments = path.split('/')
        if ("." in segments || ".." in segments) return false
        return path in PROC_ALLOWED_EXACT ||
            isAllowedCgroupMetric(path) ||
            ETC_JAVA_REGEX.matches(path) ||
            isAllowedJavaHomeMetadata(path, javaHomeRoots)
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

    private fun computeJavaHomeRoots(): List<String> {
        val raw = System.getProperty("java.home")?.takeIf { it.isNotBlank() } ?: return emptyList()
        val roots = LinkedHashSet<String>()
        try {
            val p = Path.of(raw)
            roots.add(p.toAbsolutePath().normalize().toString())
            try {
                roots.add(p.toRealPath().toString())
            } catch (_: IOException) {
                // Keep normalized java.home if realpath lookup fails.
            }
        } catch (_: InvalidPathException) {
            return emptyList()
        }
        return roots.toList()
    }
}
