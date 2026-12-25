package io.mazewall.sbob.gradle

import io.mazewall.sbob.core.FatJarUniverse
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.core.SinkSiteManifest
import io.mazewall.sbob.core.SinkSiteReconciler
import io.mazewall.sbob.core.SinkSiteReconciliationReport
import io.mazewall.sbob.gradle.internal.TaskOptionsMapper
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Nested
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Cacheable Gradle task reconciling a runtime trace JSON/NDJSON (`ProfileDocument` v1,
 * `mw-jvm-enricher`, `mw-kubescape-merge` `EnrichmentDocument`, or `mw-ig-enricher`/`ig -o json`)
 * against a static [SinkSiteManifest], optionally emitting a non-governing SBoB v0.4.0 admission draft.
 */
@CacheableTask
public abstract class ReconcileSbobTask : DefaultTask() {
    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val inputJar: RegularFileProperty

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val sinkSitesFile: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val traceFile: RegularFileProperty

    @get:Input
    public abstract val packagingLayout: Property<PackagingLayout>

    @get:Optional
    @get:Input
    public abstract val containerJarPath: Property<String>

    @get:Optional
    @get:Input
    public abstract val profileName: Property<String>

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val waiversFile: RegularFileProperty

    @get:Optional
    @get:Input
    public abstract val entryClass: Property<String>

    @get:Optional
    @get:Input
    public abstract val appPackages: SetProperty<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val adapterClasspath: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val metadataRepos: ConfigurableFileCollection

    @get:Optional
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val observeReports: ConfigurableFileCollection

    @get:Nested
    public abstract val libraryCapabilities: LibraryCapabilitiesSpec

    @get:Input
    public abstract val assertVendor: Property<Boolean>

    @get:Input
    public abstract val strictLibraryClassLoading: Property<Boolean>

    @get:Optional
    @get:Input
    public abstract val referenceDateUtc: Property<String>

    @get:Input
    public abstract val format: Property<String>

    @get:Input
    public abstract val failOnEscape: Property<Boolean>

    @get:Optional
    @get:Input
    public abstract val minCoverage: Property<Double>

    @get:Optional
    @get:Input
    public abstract val minSteadyStateCoverage: Property<Double>

    @get:Optional
    @get:Input
    public abstract val containerName: Property<String>

    @get:OutputFile
    public abstract val reportFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val admissionDraftFile: RegularFileProperty

    @TaskAction
    public fun reconcile() {
        val manifest = resolveManifest()
        val traceJson = Files.readString(traceFile.get().asFile.toPath(), StandardCharsets.UTF_8)
        val report = SinkSiteReconciler.reconcileTraceJson(manifest, traceJson, containerName.orNull)
        val rendered = renderReport(report)
        val dest = reportFile.get().asFile.toPath()
        dest.parent?.let { Files.createDirectories(it) }
        Files.writeString(dest, rendered, StandardCharsets.UTF_8)
        admissionDraftFile.orNull?.asFile?.toPath()?.let { draftDest ->
            draftDest.parent?.let { Files.createDirectories(it) }
            val draftName = profileName.orNull ?: sanitizeDraftProfileName(manifest.jarName)
            Files.writeString(draftDest, SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, draftName), StandardCharsets.UTF_8)
        }
        logger.lifecycle("Wrote SBoB reconciliation report to {}", dest)
        enforceGates(report)
    }

    private fun resolveManifest(): SinkSiteManifest {
        val manifestFile = sinkSitesFile.orNull?.asFile
        if (manifestFile != null) {
            return SinkSiteManifest.fromJson(Files.readString(manifestFile.toPath(), StandardCharsets.UTF_8))
        }
        val jar =
            inputJar.orNull?.asFile
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "reconcileSbob requires either sinkSitesFile or inputJar",
                )
        val layout = packagingLayout.getOrElse(PackagingLayout.FAT_JAR)
        val universe = FatJarUniverse.open(jar.toPath(), layout)
        val options =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = layout,
                    containerJarPath = containerJarPath.orNull,
                    profileName = profileName.orNull,
                    waiversFile = waiversFile.orNull?.asFile,
                    assertVendor = assertVendor.getOrElse(false),
                    embedFrameworkProperties = true,
                    strictLibraryClassLoading = strictLibraryClassLoading.getOrElse(false),
                    referenceDateRaw = referenceDateUtc.orNull,
                    metadataRepos = metadataRepos.files.map(File::toPath).sorted(),
                    useBuiltinLibrarySummaries = libraryCapabilities.useBuiltinCatalog.getOrElse(true),
                    libraryCapabilitiesFile = libraryCapabilities.policyFile.orNull?.asFile,
                    libraryCapabilityOverrides = libraryCapabilities.overrideSpecs.getOrElse(emptyList()),
                    entryClass = entryClass.orNull,
                    adapterJars = adapterClasspath.files.map(File::toPath).sorted(),
                    observeReports = observeReports.files.map(File::toPath).sorted(),
                    appPackagePrefixes = appPackages.getOrElse(emptySet()),
                ),
            )
        return SbobGenerator.sinkSites(universe = universe, options = options)
    }

    private fun renderReport(report: SinkSiteReconciliationReport): String =
        when (val fmt = format.getOrElse("text").lowercase(Locale.ROOT)) {
            "text" -> report.toText()
            "json" -> report.toJson()
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported reconcileSbob format '$fmt'; expected text | json",
                )
        }

    private fun enforceGates(report: SinkSiteReconciliationReport) {
        if (failOnEscape.getOrElse(false) && report.outOfModelEscapes.isNotEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Reconciliation found ${report.outOfModelEscapes.size} out-of-model escape(s)",
            )
        }
        enforceThreshold(report.primaryObservedCoveragePercent, minCoverage.orNull, "Primary observed", "minCoverage")
        enforceThreshold(
            report.steadyStateObservedCoveragePercent,
            minSteadyStateCoverage.orNull,
            "Steady-state observed",
            "minSteadyStateCoverage",
        )
    }

    private fun enforceThreshold(
        actual: Double,
        threshold: Double?,
        label: String,
        propertyName: String,
    ) {
        if (threshold == null) return
        if (!threshold.isFinite() || threshold < 0.0 || threshold > MAX_COVERAGE_PERCENT) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid $propertyName '$threshold'; expected finite number in [0, 100]",
            )
        }
        if (actual < threshold) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "$label coverage ${"%.1f".format(Locale.ROOT, actual)}% is below $propertyName $threshold%",
            )
        }
    }

    private fun sanitizeDraftProfileName(jarName: String): String {
        val base =
            jarName
                .removeSuffix(".jar")
                .lowercase(Locale.ROOT)
                .replace(Regex("[^a-z0-9-]"), "-")
                .replace(Regex("-+"), "-")
                .trim('-')
                .ifEmpty { "sbob" }
        return "$base-admission-draft"
    }

    private companion object {
        const val MAX_COVERAGE_PERCENT = 100.0
    }
}
