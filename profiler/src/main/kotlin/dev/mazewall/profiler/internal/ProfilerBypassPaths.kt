package dev.mazewall.profiler.internal

import java.io.File
import java.nio.file.Path
import java.nio.file.Paths

/** Profiler-local, fail-closed bypass roots used only to classify JVM loader noise. */
internal object ProfilerBypassPaths {
    val safePaths: List<Path> by lazy {
        resolveBypassRoots(
            javaHome = System.getProperty("java.home"),
            classPath = System.getProperty("java.class.path"),
        )
    }

    internal fun resolveBypassRoots(
        javaHome: String?,
        classPath: String?,
    ): List<Path> =
        buildList {
        val candidates = buildList {
            javaHome?.takeIf(String::isNotBlank)?.let(::add)
            classPath
                ?.split(File.pathSeparator)
                ?.filter(String::isNotBlank)
                ?.let(::addAll)
        }
        candidates.forEach { candidate ->
            try {
                add(Paths.get(candidate).toRealPath())
            } catch (_: java.nio.file.InvalidPathException) {
                // Skip malformed host path entries during loader-noise root discovery.
            } catch (_: java.io.IOException) {
                // Skip unreadable or missing host path entries during loader-noise root discovery.
            } catch (_: SecurityException) {
                // Skip inaccessible host path entries during loader-noise root discovery.
            }
        }
    }
}
