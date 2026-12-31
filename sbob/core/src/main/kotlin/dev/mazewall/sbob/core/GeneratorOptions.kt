package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LandlockTsyncPolicy
import dev.mazewall.sbob.schema.LibraryCapabilityPolicy
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.ProfilePolicy
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.SbobWaivers
import java.nio.file.Path
import java.time.LocalDate

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Configuration parameters controlling offline SBoB static analysis and artifact generation.
 */
public data class GeneratorOptions(
    public val packagingLayout: PackagingLayout = PackagingLayout.FAT_JAR,
    public val containerJarPath: String? = null,
    public val nativeBinaryPath: String? = null,
    public val profileName: String? = null,
    public val architectures: List<String> = listOf(defaultArch()),
    public val assertVendor: Boolean = false,
    public val profilePolicy: ProfilePolicy = ProfilePolicy.CONFIG_ONLY,
    public val compiledActiveProfiles: List<String> = emptyList(),
    public val maxClassfileMajor: Int = DEFAULT_MAX_CLASSFILE_MAJOR,
    public val landlockTsyncPolicy: LandlockTsyncPolicy = LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1,
    public val waivers: SbobWaivers = SbobWaivers(),
    public val referenceDateUtc: LocalDate? = null,
    public val targetJdkHome: Path? = null,
    public val embedFrameworkProperties: Boolean = true,
    public val strictLibraryClassLoading: Boolean = false,
    public val metadataRepos: List<Path> = emptyList(),
    public val libraryCapabilities: LibraryCapabilityPolicy = LibraryCapabilityPolicy(),
    public val entryClass: String? = null,
    public val frameworkAdapters: List<SbobFrameworkAdapter> = emptyList(),
    public val adapterJars: List<Path> = emptyList(),
    public val discoverClasspathAdapters: Boolean = true,
    public val observeReports: List<Path> = emptyList(),
    public val appPackagePrefixes: Set<String> = emptySet(),
) {
    public companion object {
        public const val DEFAULT_MAX_CLASSFILE_MAJOR: Int = 69

        private fun defaultArch(): String =
            when (val arch = System.getProperty("os.arch")?.lowercase(java.util.Locale.ROOT) ?: "amd64") {
                "x86_64", "amd64" -> "amd64"
                "aarch64", "arm64" -> "arm64"
                else -> arch
            }
    }
}

/**
 * Complete deterministic SBoB generation output bundle prior to (or synced with) archive sealing.
 */
public data class GeneratorResult(
    public val baseProfile: RuntimeProfileDocument,
    public val jvmProfile: SbobJvmProfile,
    public val classesAllow: String,
    public val proxiesAllow: String,
    public val loaderSha256: String,
    public val sealManifest: SbobSealManifest,
    public val canonicalContentSha256: String,
    public val unsealedArchiveSha256: String,
    public val callGraph: CallGraphView,
    public val processEffects: Set<JvmEffect>,
    public val steadyStateEffects: Set<JvmEffect>,
)
