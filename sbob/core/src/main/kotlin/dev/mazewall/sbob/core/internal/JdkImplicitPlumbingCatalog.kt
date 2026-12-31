package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.schema.JvmEffect
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Classifies well-known JDK internal OS reads (DNS config, TLS truststores, randomness,
 * safe `/proc/self` metadata, and `$JAVA_HOME/lib`) that occur beneath public JDK calls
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

    private val procSelfMetaRegex = Regex("^/proc/self/(stat|status|maps|mountinfo|cgroup|auxv)$")

    private val standardJdkRootPrefixes =
        listOf(
            "/usr/lib/jvm/",
            "/opt/java/",
            "/usr/java/",
            "/lib/jvm/",
            "/opt/jdk/",
            "/usr/lib/openjdk/",
        )

    private val jspawnHelperPathRegex =
        Regex(
            "^/(?:usr/lib/jvm|opt/java|usr/java|lib/jvm|opt/jdk|usr/lib/openjdk)/" +
                "[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)*/lib/jspawnhelper$",
        )

    private val fsReadWriteOwners =
        setOf(
            "java/nio/file/Files",
            "java/nio/channels/FileChannel",
            "java/nio/channels/AsynchronousFileChannel",
            "sun/nio/fs/UnixNativeDispatcher",
        )
    private val netConnectOwners =
        setOf(
            "java/net/Socket",
            "java/nio/channels/SocketChannel",
            "java/nio/channels/AsynchronousSocketChannel",
            "java/nio/channels/DatagramChannel",
            "java/net/DatagramSocket",
            "java/net/http/HttpClient",
            "java/net/URL",
        )
    private val netBindOwners =
        setOf(
            "java/net/ServerSocket",
            "java/nio/channels/ServerSocketChannel",
            "java/nio/channels/AsynchronousServerSocketChannel",
            "java/net/Socket",
            "java/nio/channels/SocketChannel",
            "java/net/DatagramSocket",
            "java/nio/channels/DatagramChannel",
        )
    private val netAcceptOwners =
        setOf("java/net/ServerSocket", "java/nio/channels/ServerSocketChannel", "java/nio/channels/AsynchronousServerSocketChannel")
    private val unixSocketOwners =
        setOf("java/nio/channels/SocketChannel", "java/nio/channels/ServerSocketChannel", "java/net/UnixDomainSocketAddress")
    private val nativeLoadOwners =
        setOf("java/lang/System", "java/lang/Runtime", "java/lang/foreign/SymbolLookup")
    private val fileOutOwners =
        setOf("java/io/FileOutputStream", "java/io/FileWriter", "java/io/PrintWriter", "java/io/PrintStream")
    private val internalJdkSinkOwners: Map<String, Set<String>> =
        mapOf(
            "java/io/FileInputStream#open0" to setOf("java/io/FileInputStream", "java/io/FileReader"),
            "java/io/FileOutputStream#open0" to fileOutOwners,
            "java/io/RandomAccessFile#open0" to setOf("java/io/RandomAccessFile"),
            "java/io/UnixFileSystem#list0" to setOf("java/io/File"),
            "java/io/UnixFileSystem#delete0" to setOf("java/io/File"),
            "java/io/UnixFileSystem#rename0" to setOf("java/io/File"),
            "java/io/UnixFileSystem#createDirectory0" to setOf("java/io/File"),
            "java/io/UnixFileSystem#createFileExclusively0" to setOf("java/io/File"),
            "java/io/UnixFileSystem#getBooleanAttributes0" to setOf("java/io/File"),
            "sun/nio/fs/UnixNativeDispatcher#open0" to fsReadWriteOwners,
            "sun/nio/fs/UnixNativeDispatcher#openat0" to fsReadWriteOwners,
            "sun/nio/fs/UnixNativeDispatcher#unlink0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#rename0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#mkdir0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#stat0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#lstat0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#access0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#readlink0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#opendir0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#symlink0" to setOf("java/nio/file/Files"),
            "sun/nio/fs/UnixNativeDispatcher#link0" to setOf("java/nio/file/Files"),
            "java/lang/ProcessImpl#forkAndExec" to setOf("java/lang/ProcessBuilder", "java/lang/Runtime", "java/lang/ProcessImpl"),
            "java/lang/ProcessImpl#start" to setOf("java/lang/ProcessBuilder", "java/lang/Runtime", "java/lang/ProcessImpl"),
            "sun/nio/ch/Net#connect0" to netConnectOwners,
            "sun/nio/ch/Net#bind0" to netBindOwners,
            "sun/nio/ch/Net#listen" to netBindOwners,
            "sun/nio/ch/Net#accept" to netAcceptOwners,
            "sun/nio/ch/UnixDomainSockets#connect0" to unixSocketOwners,
            "sun/nio/ch/UnixDomainSockets#bind0" to unixSocketOwners,
            "sun/nio/ch/DatagramChannelImpl#send0" to setOf("java/nio/channels/DatagramChannel", "java/net/DatagramSocket"),
            "sun/nio/ch/DatagramChannelImpl#receive0" to setOf("java/nio/channels/DatagramChannel", "java/net/DatagramSocket"),
            "java/net/Inet4AddressImpl#lookupAllHostAddr" to setOf("java/net/InetAddress"),
            "java/net/Inet6AddressImpl#lookupAllHostAddr" to setOf("java/net/InetAddress"),
            "jdk/internal/loader/NativeLibraries#load" to nativeLoadOwners,
            "java/lang/ClassLoader#loadLibrary0" to nativeLoadOwners,
        )

    private val lambdaTrampolineRegex =
        Regex("""[${'$'}][${'$'}]Lambda(?:/(?:0[xX][0-9a-fA-F]+|<hex>|\d+)|[${'$'}]\d+/\d+)""")

    fun mappedPublicSinkOwners(internalSinkKey: String): Set<String>? = internalJdkSinkOwners[internalSinkKey]

    fun isLambdaTrampoline(rawClassName: String): Boolean = lambdaTrampolineRegex.containsMatchIn(rawClassName.replace('.', '/'))

    private val readPathPrefixes =
        listOf(
            "/etc/ssl/certs/",
            "/etc/pki/ca-trust/extracted/",
            "/etc/pki/tls/certs/",
            "/etc/pki/java/",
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
        hasModeledProcessExec: Boolean = false,
    ): String? {
        if (isJspawnHelperExec(syscall, effects, resources, stackTrace, hasModeledProcessExec)) {
            return "jdk-jspawnhelper"
        }
        val canMatchReadPlumbing =
            effects == setOf(JvmEffect.JVM_EFFECT_FS_READ) &&
                resources.isNotEmpty() &&
                stackTrace.isNotEmpty() &&
                isJdkFrame(stackTrace[0]) &&
                resources.all(::isSafePlumbingPath)
        if (!canMatchReadPlumbing) {
            return null
        }
        val allowJdkOnlyPaths = stackTrace.all(::isJdkFrame)
        val hasPlumbingFrame = stackTrace.takeWhile(::isJdkFrame).any(::isPlumbingFrame)
        val allowProcSelf = allowJdkOnlyPaths || hasPlumbingFrame
        val matchedRules = resources.map { matchReadPath(it, allowJdkOnlyPaths, allowProcSelf) }
        val firstRule = matchedRules.firstOrNull { it != null }
        val allPathsAllowed = matchedRules.all { it != null }
        return when {
            allPathsAllowed && firstRule != null -> firstRule
            isNetPropertiesRead(syscall, resources, stackTrace) -> "jdk-net-properties"
            isSecurityOrLoaderRead(syscall, resources, stackTrace) -> "jdk-internal-security-or-loader"
            else -> null
        }
    }

    private fun isSafePlumbingPath(path: String): Boolean {
        if (!path.startsWith('/') || '\\' in path) {
            return false
        }
        if (path.any { ch -> ch == '\u0000' || ch == '\r' || ch == '\n' }) {
            return false
        }
        return path.split('/').none { seg -> seg == ".." || seg == "." }
    }

    private fun isJspawnHelperExec(
        syscall: String,
        effects: Set<JvmEffect>,
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
        hasModeledProcessExec: Boolean,
    ): Boolean {
        if (!hasModeledProcessExec) {
            return false
        }
        val isExec = syscall.lowercase(Locale.ROOT) in execSyscalls && effects == setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC)
        val hasProcessImpl =
            stackTrace.takeWhile(::isJdkFrame).any { frame ->
                frame.className.replace('.', '/') == "java/lang/ProcessImpl"
            }
        return isExec &&
            hasProcessImpl &&
            resources.isNotEmpty() &&
            resources.all(::isCanonicalJspawnHelperPath)
    }

    private fun isCanonicalJspawnHelperPath(path: String): Boolean {
        if (!isSafePlumbingPath(path)) {
            return false
        }
        val javaHomeHelper = canonicalJavaHomePath("lib/jspawnhelper")
        return path == javaHomeHelper || jspawnHelperPathRegex.matches(path)
    }

    private fun isNetPropertiesRead(
        syscall: String,
        resources: List<String>,
        stackTrace: List<RuntimeStackFrame>,
    ): Boolean {
        val leadingJdk = stackTrace.takeWhile(::isJdkFrame)
        val hasNetProperties = leadingJdk.any { frame -> frame.className.replace('.', '/') == "sun/net/NetProperties" }
        val isLoadDefaultCanonicalize =
            syscall.lowercase(Locale.ROOT) in readlinkSyscalls &&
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
            syscall.lowercase(Locale.ROOT) in readlinkSyscalls &&
                resources.all { it in javaHomeParentPaths }
        return hasPlumbingFrame && (isLoaderReadlink || resources.all(::isJdkSecurityOrLibJarPath))
    }

    private fun isJdkSecurityOrLibJarPath(path: String): Boolean =
        "/private/" !in path &&
            isUnderTrustedJdkRoot(path) &&
            (path.contains("/lib/security/") || path.endsWith(".jar"))

    private fun isUnderTrustedJdkRoot(path: String): Boolean = isUnderJavaHome(path) || standardJdkRootPrefixes.any(path::startsWith)

    private fun isUnderJavaHome(path: String): Boolean {
        val javaHomeRoot = canonicalJavaHomePath(null)?.let { if (it.endsWith('/')) it else "$it/" }
        return javaHomeRoot != null && path.startsWith(javaHomeRoot)
    }

    private fun isTrustedJdkHomeResource(path: String): Boolean =
        "/private/" !in path &&
            isUnderTrustedJdkRoot(path) &&
            (isUnderJavaHome(path) || path.contains("/lib/security/") || path.endsWith("/lib/tzdb.dat"))

    private fun canonicalJavaHomePath(child: String?): String? {
        val home = System.getProperty("java.home")?.takeIf(String::isNotBlank) ?: return null
        return try {
            val base = Path.of(home).toAbsolutePath().normalize()
            if (child != null) base.resolve(child).normalize().toString() else base.toString()
        } catch (_: InvalidPathException) {
            null
        }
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
        allowProcSelf: Boolean,
    ): String? {
        val matchedPrefix = readPathPrefixes.firstOrNull { path.startsWith(it) && "/private/" !in path }
        return when {
            path in exactReadPaths -> "jdk-implicit:$path"
            allowJdkOnlyPaths && path in jdkOnlyReadPaths -> "jdk-implicit:$path"
            allowProcSelf && procSelfMetaRegex.matches(path) -> "jdk-implicit-proc-self"
            matchedPrefix != null -> "jdk-implicit-prefix:$matchedPrefix"
            isTrustedJdkHomeResource(path) -> "jdk-home-resource"
            else -> null
        }
    }
}
