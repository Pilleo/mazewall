package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Classifies well-known JDK internal OS reads (DNS config, TLS truststores, randomness,
 * `/proc/self`, and `$JAVA_HOME/lib`) that occur beneath public JDK calls without mapping
 * directly to a caller-level `SinkSite`.
 */
internal object JdkImplicitPlumbingCatalog {
    private val exactReadPaths =
        setOf(
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/host.conf",
            "/etc/localtime",
            "/etc/passwd",
            "/etc/group",
            "/etc/ld.so.cache",
            "/dev/urandom",
            "/dev/random",
        )

    private val procPidMetaRegex = Regex("^/proc/(<num>|\\d+)/(stat|status|maps|mountinfo|cgroup)$")

    private val readPathPrefixes =
        listOf(
            "/etc/ssl/certs/",
            "/etc/pki/",
            "/proc/self/",
            "/sys/fs/cgroup/",
            "/usr/lib/jvm/",
            "/opt/java/",
            "/usr/share/zoneinfo/",
        )

    private val netPropertiesAllowedPaths =
        setOf("/etc", "/usr", "/usr/lib", "/usr/lib/jvm")

    private val plumbingFramePrefixes =
        listOf(
            "sun/net/dns/",
            "sun/security/",
            "java/security/",
            "javax/crypto/",
            "java/lang/ClassLoader",
            "jdk/internal/loader/",
            "jdk/internal/misc/",
        )

    fun matchRuleId(
        effects: Set<JvmEffect>,
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
    ): String? {
        if (effects != setOf(JvmEffect.JVM_EFFECT_FS_READ) || resources.isEmpty()) {
            return null
        }
        val pathRule = resources.map(::matchReadPath).firstOrNull { it != null }
        val allPathsAllowed = resources.all { matchReadPath(it) != null }
        return when {
            allPathsAllowed && pathRule != null -> pathRule
            isNetPropertiesRead(resources, stackTrace) -> "jdk-net-properties"
            isSecurityOrLoaderRead(resources, stackTrace) -> "jdk-internal-security-or-loader"
            else -> null
        }
    }

    private fun isNetPropertiesRead(
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
    ): Boolean =
        stackTrace.any { frame -> frame.className.replace('.', '/') == "sun/net/NetProperties" } &&
            resources.all(::isNetPropertiesPath)

    private fun isSecurityOrLoaderRead(
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
    ): Boolean =
        stackTrace.any { frame ->
            val norm = frame.className.replace('.', '/')
            plumbingFramePrefixes.any { norm.startsWith(it) }
        } &&
            resources.any { it.contains("/lib/security/") || it.endsWith(".jar") }

    private fun isNetPropertiesPath(path: String): Boolean =
        path in netPropertiesAllowedPaths ||
            path.startsWith("/etc/java-") ||
            path.endsWith("/net.properties")

    private fun matchReadPath(path: String): String? =
        when {
            path in exactReadPaths -> "jdk-implicit:$path"
            procPidMetaRegex.matches(path) -> "jdk-implicit-proc-pid"
            readPathPrefixes.any { path.startsWith(it) } -> "jdk-implicit-prefix:${readPathPrefixes.first { path.startsWith(it) }}"
            path.contains("/lib/security/") || path.endsWith("/lib/tzdb.dat") -> "jdk-home-resource"
            else -> null
        }
}
