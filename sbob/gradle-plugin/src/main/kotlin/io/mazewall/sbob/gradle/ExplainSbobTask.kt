package io.mazewall.sbob.gradle

import io.mazewall.sbob.core.FatJarUniverse
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.core.ScopeFindingSeverity
import io.mazewall.sbob.gradle.internal.TaskOptionsMapper
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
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
import org.gradle.api.tasks.options.Option
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/architecture/proposal-sbob-scope-suitability.md
// @ref: docs/decisions/ADR-006-library-capability-summaries-over-bytecode-heuristics.md

/** Cacheable Gradle task writing an SBoB effect-witness explanation report (`text` or `json`). */
@CacheableTask
public abstract class ExplainSbobTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val inputJar: RegularFileProperty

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
    public abstract val maxWitnessesPerEffect: Property<Int>

    @get:Optional
    @get:Input
    public abstract val targets: SetProperty<String>

    @get:Optional
    @get:Input
    public abstract val propertyTargetSpec: Property<String>

    @get:Optional
    @get:Input
    public abstract val optionTargets: ListProperty<String>

    @get:OutputFile
    public abstract val reportFile: RegularFileProperty

    /** Adds repeatable `--target` selectors from the Gradle command line. */
    @Option(
        option = "target",
        description = "Target Class#method, Class, pkg.*, pkg.**, or jar:<glob> selector for @SbobScope suitability inspection.",
    )
    public fun setTargetOptions(values: List<String>) {
        optionTargets.set(values)
    }

    @TaskAction
    public fun explain() {
        val layout = packagingLayout.getOrElse(PackagingLayout.FAT_JAR)
        val universe = FatJarUniverse.open(inputJar.get().asFile.toPath(), layout)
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
        val mergedTargets =
            (
                targets.getOrElse(emptySet()) +
                    propertyTargetSpec.orNull.orEmpty().split(',') +
                    optionTargets.getOrElse(emptyList())
            ).map(String::trim)
                .filter(String::isNotEmpty)
                .distinct()
        val report =
            SbobGenerator.explain(
                universe = universe,
                options = options,
                maxWitnessesPerEffect = maxWitnessesPerEffect.getOrElse(SbobGenerator.DEFAULT_MAX_WITNESSES_PER_EFFECT),
                targets = mergedTargets,
            )
        val rendered =
            when (val fmt = format.getOrElse("text").lowercase(java.util.Locale.ROOT)) {
                "text" -> report.toText()
                "json" -> report.toJson()
                else ->
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "Unsupported explainSbob format '$fmt'; expected text | json",
                    )
            }
        val dest = reportFile.get().asFile.toPath()
        dest.parent?.let { Files.createDirectories(it) }
        Files.writeString(dest, rendered, StandardCharsets.UTF_8)
        val hasErrorOrWarning =
            report.scopeSuitability.any { assessment ->
                assessment.findings.any { f -> f.severity == ScopeFindingSeverity.ERROR || f.severity == ScopeFindingSeverity.WARNING }
            }
        if (report.scopeSuitability.isNotEmpty() && (mergedTargets.isNotEmpty() || hasErrorOrWarning)) {
            logger.lifecycle("{}", report.renderScopeSuitabilityText())
        }
        logger.lifecycle("Wrote SBoB explain report to {}", dest)
    }
}
