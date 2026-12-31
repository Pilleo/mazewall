package dev.mazewall.sbob.core.internal

import java.util.Properties

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Build-time version metadata for `:sbob:core` loaded from the generated classpath resource. */
internal object SbobAnalyzerVersion {
    internal const val RESOURCE_PATH: String = "/dev/mazewall/sbob/core/sbob-core-version.properties"
    internal const val UNKNOWN_VERSION: String = "unknown"

    val version: String by lazy(LazyThreadSafetyMode.PUBLICATION) { loadVersion() }

    private fun loadVersion(): String {
        val fromResource =
            SbobAnalyzerVersion::class.java.getResourceAsStream(RESOURCE_PATH)?.use { input ->
                val props = Properties()
                input.bufferedReader(Charsets.UTF_8).use(props::load)
                props.getProperty("version")?.trim()?.takeIf { it.isNotEmpty() && it != "unspecified" }
            }
        val pkgVersion =
            SbobAnalyzerVersion::class.java.`package`
                ?.implementationVersion
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
        return fromResource ?: pkgVersion ?: UNKNOWN_VERSION
    }
}
