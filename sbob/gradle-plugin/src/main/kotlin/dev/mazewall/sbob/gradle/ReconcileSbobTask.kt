package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.FatJarUniverse
import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
import dev.mazewall.sbob.gradle.internal.TaskOptionsMapper
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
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
        val fmt = validateFormat(format.getOrElse("text"))
        val minPrimary = validateThreshold(minCoverage.orNull, "minCoverage")
        val minSteady = validateThreshold(minSteadyStateCoverage.orNull, "minSteadyStateCoverage")
        val manifest = resolveManifest()
        val traceJson = GradleTaskIoSupport.readRegularTextFile(traceFile.get().asFile.toPath(), "trace file")
        val report = SinkSiteReconciler.reconcileTraceJson(manifest, traceJson, containerName.orNull)
        val rendered = if (fmt == "json") report.toJson() else report.toText()
        val draftDest = admissionDraftFile.orNull?.asFile?.toPath()
        val draftYaml =
            draftDest?.let {
                val rawDraftName = profileName.orNull?.takeIf { name -> name.isNotBlank() } ?: manifest.jarName
                val draftName = GradleTaskIoSupport.sanitizeDraftProfileName(rawDraftName)
                SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, draftName)
            }
        val dest = reportFile.get().asFile.toPath()
        GradleTaskIoSupport.writeTextAtomicallyNoSymlink(dest, rendered)
        if (draftDest != null && draftYaml != null) {
            GradleTaskIoSupport.writeTextAtomicallyNoSymlink(draftDest, draftYaml)
        }
        logger.lifecycle("Wrote SBoB reconciliation report to {}", dest)
        enforceGates(report, minPrimary, minSteady)
    }

    private fun resolveManifest(): SinkSiteManifest {
        val manifestFile = sinkSitesFile.orNull?.asFile
        if (manifestFile != null) {
            return SinkSiteManifest.fromJson(GradleTaskIoSupport.readRegularTextFile(manifestFile.toPath(), "sinkSitesFile"))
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

    private fun validateFormat(rawFormat: String): String {
        val fmt = rawFormat.lowercase(Locale.ROOT)
        if (fmt != "text" && fmt != "json") {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Unsupported reconcileSbob format '$fmt'; expected text | json",
            )
        }
        return fmt
    }

    private fun validateThreshold(
        threshold: Double?,
        propertyName: String,
    ): Double? {
        if (threshold == null) return null
        if (!threshold.isFinite() || threshold < 0.0 || threshold > MAX_COVERAGE_PERCENT) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid $propertyName '$threshold'; expected finite number in [0, 100]",
            )
        }
        return threshold
    }

    private fun enforceGates(
        report: SinkSiteReconciliationReport,
        minPrimary: Double?,
        minSteady: Double?,
    ) {
        if (failOnEscape.getOrElse(false) && report.outOfModelEscapes.isNotEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Reconciliation found ${report.outOfModelEscapes.size} out-of-model escape(s)",
            )
        }
        enforceThreshold(report.primaryObservedCoveragePercent, minPrimary, "Primary observed", "minCoverage")
        enforceThreshold(report.steadyStateObservedCoveragePercent, minSteady, "Steady-state observed", "minSteadyStateCoverage")
    }

    private fun enforceThreshold(
        actual: Double,
        threshold: Double?,
        label: String,
        propertyName: String,
    ) {
        if (threshold != null && actual < threshold) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "$label coverage ${"%.1f".format(Locale.ROOT, actual)}% is below $propertyName $threshold%",
            )
        }
    }

    private companion object {
        const val MAX_COVERAGE_PERCENT = 100.0
    }
}
