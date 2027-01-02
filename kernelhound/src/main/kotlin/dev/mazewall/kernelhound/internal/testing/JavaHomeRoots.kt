package dev.mazewall.kernelhound.internal.testing

import java.io.IOException
import java.nio.file.InvalidPathException
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Shared pure resolver for canonical `${java.home}` root directories and path variants.
 *
 * Used by [IoBoundaryEffectRules], [JdkRuntimeMetadataPaths], and [BlindSpotRules] so every
 * security oracle agrees on the exact set of trusted JDK installation roots.
 */
internal object JavaHomeRoots {
    private val cachedRoots: List<String> = computeRoots()

    fun roots(): List<String> = cachedRoots

    fun computeRoots(rawJavaHome: String? = System.getProperty("java.home")): List<String> {
        val raw = rawJavaHome?.takeIf { it.isNotBlank() } ?: return emptyList()
        return resolvePathVariants(raw).distinct()
    }

    fun resolvePathVariants(raw: String): List<String> =
        try {
            val path = Path.of(raw)
            val real =
                try {
                    path.toRealPath().toString()
                } catch (_: IOException) {
                    null
                } catch (_: SecurityException) {
                    null
                }
            listOfNotNull(path.toAbsolutePath().normalize().toString(), real)
        } catch (_: InvalidPathException) {
            emptyList()
        }
}
