package io.mazewall.enforcer.internal.supervisor

import java.io.FileNotFoundException
import java.io.IOException
import java.lang.management.ManagementFactory
import java.net.URI
import java.net.URISyntaxException
import java.nio.file.AccessDeniedException
import java.nio.file.FileSystemException
import java.nio.file.FileSystemLoopException
import java.nio.file.FileSystemNotFoundException
import java.nio.file.InvalidPathException
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.Paths
import java.util.jar.JarFile
import java.util.logging.Logger

/**
 * Shared utility for resolving and caching safe bypass paths for Seccomp daemons.
 * This ensures both the Supervisor and Profiler use the same robust logic to avoid
 * circular JVM safepoint/ClassLoader deadlocks during tracee classloading or JIT execution.
 */
internal object BypassPaths {
    private val logger = Logger.getLogger(BypassPaths::class.java.name)

    /**
     * Exhaustive outcome of resolving a path for policy / bypass decisions.
     * Unsafe results must not be treated as bypass matches.
     */
    public sealed interface PathResolution {
        public data class Resolved(
            val path: Path,
        ) : PathResolution

        public data class Missing(
            val normalized: Path,
        ) : PathResolution

        public data class Unsafe(
            val reason: String,
        ) : PathResolution
    }

     // Expected filesystem states are deliberately mapped to a deny-safe PathResolution.
    public fun resolveForPolicy(path: Path): PathResolution {
        return try {
            // Do not normalize before the filesystem resolves symlinks. `link/../target`
            // has kernel semantics that are not equivalent to removing `link/..` lexically.
            PathResolution.Resolved(path.toRealPath())
        } catch (_: FileSystemLoopException) {
            PathResolution.Unsafe("symlink-loop")
        } catch (_: AccessDeniedException) {
            PathResolution.Unsafe("access-denied")
        } catch (_: NoSuchFileException) {
            PathResolution.Unsafe("missing")
        } catch (_: FileNotFoundException) {
            PathResolution.Unsafe("missing")
        } catch (_: FileSystemException) {
            PathResolution.Unsafe("filesystem")
        } catch (_: SecurityException) {
            PathResolution.Unsafe("security")
        } catch (_: InvalidPathException) {
            PathResolution.Unsafe("invalid")
        }
    }

     // A missing suffix is reconstructed only below an already-canonical parent.
    internal fun toRealPathWithFallback(path: Path): Path {
        val abs = path.toAbsolutePath().normalize()
        var current = abs
        val nonExistentParts = mutableListOf<String>()
        while (current.parent != null) {
            try {
                val real = current.toRealPath()
                var resolved = real
                for (i in nonExistentParts.indices.reversed()) {
                    resolved = resolved.resolve(nonExistentParts[i])
                }
                return resolved.normalize()
            } catch (_: NoSuchFileException) {
                nonExistentParts.add(current.fileName.toString())
                current = current.parent ?: break
            } catch (_: FileNotFoundException) {
                nonExistentParts.add(current.fileName.toString())
                current = current.parent ?: break
            }
        }
        var resolved = abs.root ?: abs
        for (i in nonExistentParts.indices.reversed()) {
            resolved = resolved.resolve(nonExistentParts[i])
        }
        return resolved.normalize()
    }

    public val safeBypassPaths: List<Path> = discoverSafeBypassPaths(
        javaHome = System.getProperty("java.home"),
        classPath = System.getProperty("java.class.path"),
        jvmArgs = ManagementFactory.getRuntimeMXBean().inputArguments,
    )

    // SUPPRESSION-RATIONALE: [host-boundary] Startup bypass-path discovery must degrade safely without taking down daemon initialization.
    @Suppress("TooGenericExceptionCaught")
    internal fun discoverSafeBypassPaths(
        javaHome: String?,
        classPath: String?,
        jvmArgs: List<String>,
    ): List<Path> =
        mutableListOf<Path>().apply {
            try {
                javaHome?.takeIf(String::isNotEmpty)?.let { addPathAndReal(Paths.get(it)) }
                classPath?.let { addClassPathEntries(it) }
                addJavaAgentEntries(jvmArgs)
            } catch (expectedInitializationFailure: Exception) {
                logger.severe { "Fatal exception during safeBypassPaths initialization: ${expectedInitializationFailure.message ?: expectedInitializationFailure.javaClass.simpleName}" }
            }
        }

    private fun MutableList<Path>.addPathAndReal(path: Path) {
        val abs = path.toAbsolutePath().normalize()
        add(abs)
        when (val status = resolveForPolicy(abs)) {
            is PathResolution.Resolved -> add(status.path)
            is PathResolution.Missing -> { }
            is PathResolution.Unsafe ->
                logger.warning { "Skipping unsafe real path for $abs: ${status.reason}" }
        }
    }

    private fun MutableList<Path>.addClassPathEntries(classPath: String) {
        for (entry in classPath.split(java.io.File.pathSeparator)) {
            if (entry.isEmpty()) continue
            addSingleSafePath("classpath entry $entry", entry) { path ->
                if (entry.endsWith(".jar")) manifestClassPathEntries(path).forEach { addPathAndReal(it) }
            }
        }
    }

    private fun MutableList<Path>.addJavaAgentEntries(jvmArgs: List<String>) {
        for (arg in jvmArgs) {
            if (!arg.startsWith("-javaagent:")) continue
            val agentPath = arg.substringAfter("-javaagent:").substringBefore("=")
            if (agentPath.isEmpty()) continue
            addSingleSafePath("javaagent argument $arg", agentPath)
        }
    }

    private fun MutableList<Path>.addSingleSafePath(
        label: String,
        rawPath: String,
        onAdded: (Path) -> Unit = {},
    ) {
        try {
            val path = Paths.get(rawPath)
            addPathAndReal(path)
            onAdded(path)
        } catch (_: InvalidPathException) {
            // Ignore malformed host path entries without taking down daemon initialization.
        } catch (expectedPathFailure: IOException) {
            logger.warning { "Failed to process $label: ${expectedPathFailure.message ?: expectedPathFailure.javaClass.simpleName}" }
        } catch (expectedPathFailure: SecurityException) {
            logger.warning { "Failed to process $label: ${expectedPathFailure.message ?: expectedPathFailure.javaClass.simpleName}" }
        }
    }

    private fun manifestClassPathEntries(jarPath: Path): List<Path> =
        try {
            JarFile(jarPath.toFile()).use { jar ->
                val classPath = jar.manifest?.mainAttributes?.getValue("Class-Path") ?: return emptyList()
                val parentDir = jarPath.parent ?: return emptyList()
                classPath.split(" ").mapNotNull { entry -> resolveManifestEntry(entry, parentDir, jarPath) }
            }
        } catch (_: FileNotFoundException) {
            emptyList()
        } catch (expectedManifestFailure: IOException) {
            logger.warning { "Failed to process manifest Class-Path for $jarPath: ${expectedManifestFailure.message ?: expectedManifestFailure.javaClass.simpleName}" }
            emptyList()
        } catch (expectedManifestFailure: SecurityException) {
            logger.warning { "Failed to process manifest Class-Path for $jarPath: ${expectedManifestFailure.message ?: expectedManifestFailure.javaClass.simpleName}" }
            emptyList()
        }

    private fun resolveManifestEntry(
        entry: String,
        parentDir: Path,
        jarPath: Path,
    ): Path? {
        if (entry.isEmpty()) return null
        return try {
            val uri = URI(entry)
            if (uri.isAbsolute) Paths.get(uri) else parentDir.resolve(uri.path).normalize()
        } catch (_: URISyntaxException) {
            null
        } catch (expectedManifestEntryFailure: FileSystemNotFoundException) {
            logger.warning { "Failed to parse manifest entry $entry in $jarPath: ${expectedManifestEntryFailure.message ?: expectedManifestEntryFailure.javaClass.simpleName}" }
            null
        } catch (expectedManifestEntryFailure: IllegalArgumentException) {
            logger.warning { "Failed to parse manifest entry $entry in $jarPath: ${expectedManifestEntryFailure.message ?: expectedManifestEntryFailure.javaClass.simpleName}" }
            null
        } catch (expectedManifestEntryFailure: SecurityException) {
            logger.warning { "Failed to parse manifest entry $entry in $jarPath: ${expectedManifestEntryFailure.message ?: expectedManifestEntryFailure.javaClass.simpleName}" }
            null
        }
    }

    public fun isBypassPath(path: Path): Boolean {
        val realPath = when (val status = resolveForPolicy(path)) {
            is PathResolution.Resolved -> status.path
            is PathResolution.Missing -> return false
            is PathResolution.Unsafe -> return false
        }
        // Only the object reached by filesystem resolution can authorize a bypass. Matching the
        // raw spelling would let lexical `..` handling disagree with kernel symlink traversal.
        return safeBypassPaths.any { bypassPath ->
            io.mazewall.platform.lifecycle
                .isUnder(realPath, bypassPath)
        }
    }
}
