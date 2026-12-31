package dev.mazewall.sbob.cli.internal

import java.util.Properties

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Build-time version metadata for `:sbob:cli` loaded from the generated classpath resource. */
internal object SbobCliVersion {
    internal const val RESOURCE_PATH: String = "/dev/mazewall/sbob/cli/sbob-cli-version.properties"
    internal const val UNKNOWN_VERSION: String = "unknown"

    val version: String by lazy(LazyThreadSafetyMode.PUBLICATION) { loadVersion() }

    private fun loadVersion(): String {
        val fromResource =
            SbobCliVersion::class.java.getResourceAsStream(RESOURCE_PATH)?.use { input ->
                val props = Properties()
                input.bufferedReader(Charsets.UTF_8).use(props::load)
                normalizeVersion(props.getProperty("version"))
            }
        val pkgVersion = normalizeVersion(SbobCliVersion::class.java.`package`?.implementationVersion)
        return fromResource ?: pkgVersion ?: UNKNOWN_VERSION
    }

    private fun normalizeVersion(raw: String?): String? = raw?.trim()?.takeIf { it.isNotEmpty() && !it.equals("unspecified", ignoreCase = true) }
}
