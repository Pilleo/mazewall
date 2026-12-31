package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.schema.PackagingLayout
import org.gradle.api.Action
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.Nested

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Gradle extension configuring offline SBoB generation, Fat JAR sealing, GraalVM Path A emission,
 * and minimal `jlink` image calculation (`sbob { ... }`).
 */
public interface SbobExtension {
    public val inputJar: RegularFileProperty
    public val sealedOutputJar: RegularFileProperty
    public val outputDir: DirectoryProperty
    public val packagingLayout: Property<PackagingLayout>
    public val containerJarPath: Property<String>
    public val nativeBinaryPath: Property<String>
    public val profileName: Property<String>
    public val entryClass: Property<String>
    public val appPackages: SetProperty<String>
    public val waiversFile: RegularFileProperty
    public val assertVendor: Property<Boolean>
    public val embedFrameworkProperties: Property<Boolean>
    public val strictLibraryClassLoading: Property<Boolean>
    public val referenceDateUtc: Property<String>
    public val jlinkOutputDir: Property<String>
    public val jlinkCommandFile: RegularFileProperty
    public val explainReportFile: RegularFileProperty
    public val explainTargets: SetProperty<String>
    public val sinkSitesReportFile: RegularFileProperty
    public val reconcileTraceFile: RegularFileProperty
    public val reconcileContainerName: Property<String>
    public val reconcileReportFile: RegularFileProperty
    public val admissionDraftFile: RegularFileProperty
    public val classesDirs: ConfigurableFileCollection
    public val dependencyJars: ConfigurableFileCollection
    public val adapterClasspath: ConfigurableFileCollection
    public val metadataRepos: ConfigurableFileCollection
    public val observeReports: ConfigurableFileCollection
    public val classpathDir: DirectoryProperty
    public val sealedClasspathOutputDir: DirectoryProperty
    public val libraryManifestFile: RegularFileProperty
    public val sealedLibraryOutputJar: RegularFileProperty
    public val libraryModule: Property<String>
    public val libraryVersion: Property<String>
    public val libraryBaselineFile: RegularFileProperty
    public val failOnLibraryEscalation: Property<Boolean>
    public val diffBaselineFile: RegularFileProperty
    public val diffCandidateFile: RegularFileProperty
    public val diffFormat: Property<String>
    public val diffReportFile: RegularFileProperty
    public val failOnDiffEscalation: Property<Boolean>

    @get:Nested
    public val libraryCapabilities: LibraryCapabilitiesSpec

    @get:Nested
    public val xray: XraySpec
    public val inputNativeBinary: RegularFileProperty
    public val sealedNativeBinary: RegularFileProperty
    public val detachedNativeSeal: RegularFileProperty
    public val nativeSealDetached: Property<Boolean>
    public val objcopyExecutable: Property<String>

    /** Configures built-in, custom, and overridden library capability summaries. */
    public fun libraryCapabilities(action: Action<in LibraryCapabilitiesSpec>) {
        action.execute(libraryCapabilities)
    }

    /** Configures offline Dependency X-Ray scanning and lockfile diffing. */
    public fun xray(action: Action<in XraySpec>) {
        action.execute(xray)
    }
}
