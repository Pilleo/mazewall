package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Classifies well-known JDK internal OS reads (DNS config, TLS truststores, randomness,
 * safe `/proc/<pid>` metadata, and `$JAVA_HOME/lib`) that occur beneath public JDK calls
 * without mapping directly to a caller-level `SinkSite`.
 */
internal object JdkImplicitPlumbingCatalog {
    private val jdkPrefixes = listOf("java/", "javax/", "jdk/", "sun/", "com/sun/")

    private val exactReadPaths =
        setOf(
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/host.conf",
            "/etc/localtime",
            "/etc/ld.so.cache",
            "/dev/urandom",
            "/dev/random",
        )

    private val jdkOnlyReadPaths = setOf("/etc/passwd", "/etc/group")

    private val procPidMetaRegex = Regex("^/proc/(self|<num>|\\d+)/(stat|status|maps|mountinfo|cgroup|auxv)$")

    private val readPathPrefixes =
        listOf(
            "/etc/ssl/certs/",
            "/etc/pki/",
            "/sys/fs/cgroup/",
            "/usr/lib/jvm/",
            "/opt/java/",
            "/usr/share/zoneinfo/",
        )

    private val netPropertiesAllowedPaths =
        setOf("/etc", "/usr", "/usr/lib", "/usr/lib/jvm", "/opt", "/opt/java")

    private val javaHomeParentPaths =
        setOf("/opt", "/opt/java", "/usr", "/usr/lib", "/usr/lib/jvm")

    private val readlinkSyscalls = setOf("readlink", "readlinkat")
    private val execSyscalls = setOf("execve", "execveat")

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

    fun isJdkFrame(frame: RuntimeStackFrame): Boolean {
        val norm = frame.className.replace('.', '/')
        return jdkPrefixes.any { norm.startsWith(it) }
    }

    fun matchRuleId(
        effects: Set<JvmEffect>,
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
        syscall: String = "",
    ): String? {
        if (isJspawnHelperExec(syscall, effects, resources)) {
            return "jdk-jspawnhelper"
        }
        if (effects != setOf(JvmEffect.JVM_EFFECT_FS_READ) || resources.isEmpty()) {
            return null
        }
        val allowJdkOnlyPaths = stackTrace.isEmpty() || stackTrace.all(::isJdkFrame)
        val pathRule = resources.map { matchReadPath(it, allowJdkOnlyPaths) }.firstOrNull { it != null }
        val allPathsAllowed = resources.all { matchReadPath(it, allowJdkOnlyPaths) != null }
        return when {
            allPathsAllowed && pathRule != null -> pathRule
            isNetPropertiesRead(syscall, resources, stackTrace) -> "jdk-net-properties"
            isSecurityOrLoaderRead(syscall, resources, stackTrace) -> "jdk-internal-security-or-loader"
            else -> null
        }
    }

    private fun isJspawnHelperExec(
        syscall: String,
        effects: Set<JvmEffect>,
        resources: List<String>,
    ): Boolean =
        syscall.lowercase(java.util.Locale.ROOT) in execSyscalls &&
            effects == setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC) &&
            resources.isNotEmpty() &&
            resources.all { it.endsWith("/lib/jspawnhelper") || it.endsWith("/jspawnhelper") }

    private fun isNetPropertiesRead(
        syscall: String,
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
    ): Boolean {
        val leadingJdk = stackTrace.takeWhile(::isJdkFrame)
        val hasNetProperties = leadingJdk.any { frame -> frame.className.replace('.', '/') == "sun/net/NetProperties" }
        val isLoadDefaultCanonicalize =
            syscall.lowercase(java.util.Locale.ROOT) in readlinkSyscalls &&
                leadingJdk.any { frame ->
                    frame.className.replace('.', '/') == "sun/net/NetProperties" &&
                        frame.methodName == "loadDefaultProperties"
                }
        return hasNetProperties && (isLoadDefaultCanonicalize || resources.all(::isNetPropertiesPath))
    }

    private fun isSecurityOrLoaderRead(
        syscall: String,
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
    ): Boolean {
        val hasPlumbingFrame = stackTrace.takeWhile(::isJdkFrame).any(::isPlumbingFrame)
        val isLoaderReadlink =
            syscall.lowercase(java.util.Locale.ROOT) in readlinkSyscalls &&
                resources.all { it in javaHomeParentPaths }
        return hasPlumbingFrame && (isLoaderReadlink || resources.all { it.contains("/lib/security/") || it.endsWith(".jar") })
    }

    private fun isPlumbingFrame(frame: RuntimeStackFrame): Boolean {
        val norm = frame.className.replace('.', '/')
        return plumbingFramePrefixes.any { norm.startsWith(it) }
    }

    private fun isNetPropertiesPath(path: String): Boolean =
        path in netPropertiesAllowedPaths ||
            path.startsWith("/etc/java-") ||
            path.endsWith("/net.properties")

    private fun matchReadPath(
        path: String,
        allowJdkOnlyPaths: Boolean,
    ): String? =
        when {
            path in exactReadPaths -> "jdk-implicit:$path"
            allowJdkOnlyPaths && path in jdkOnlyReadPaths -> "jdk-implicit:$path"
            procPidMetaRegex.matches(path) -> "jdk-implicit-proc-pid"
            readPathPrefixes.any { path.startsWith(it) } -> "jdk-implicit-prefix:${readPathPrefixes.first { path.startsWith(it) }}"
            path.contains("/lib/security/") || path.endsWith("/lib/tzdb.dat") -> "jdk-home-resource"
            else -> null
        }
}
