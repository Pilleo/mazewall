package dev.mazewall.sbob.gradle

import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property

// @ref: docs/architecture/proposal-sbob-dependency-xray.md
// @ref: docs/architecture/proposal-sbob-xray-diff.md

/**
 * Gradle DSL configuration for offline Dependency X-Ray scanning, lockfile diffing, comparison,
 * and multi-project aggregation (`sbob.xray { ... }`).
 *
 * Task input/output annotations live on [XraySbobTask], [XrayDiffSbobTask], [XrayCompareSbobTask],
 * and [XrayAggregateSbobTask] so extension output properties stay compatible with Gradle's Configuration Cache.
 */
public abstract class XraySpec {
    public abstract val classpath: ConfigurableFileCollection
    public abstract val includeAnnotationProcessors: Property<Boolean>
    public abstract val includeCompileClasspath: Property<Boolean>
    public abstract val inputJar: RegularFileProperty
    public abstract val scanDir: DirectoryProperty
    public abstract val rootfsDir: DirectoryProperty
    public abstract val imageArchive: RegularFileProperty
    public abstract val ociLayoutDir: DirectoryProperty
    public abstract val gavCoordinate: Property<String>
    public abstract val mavenRepositories: ListProperty<String>
    public abstract val m2CacheDir: DirectoryProperty
    public abstract val resolveTransitiveGav: Property<Boolean>
    public abstract val platform: Property<String>
    public abstract val imageTag: Property<String>
    public abstract val maxWitnessesPerCategory: Property<Int>
    public abstract val targetJdkHome: DirectoryProperty
    public abstract val entryClass: Property<String>
    public abstract val appPackages: ListProperty<String>
    public abstract val policyFile: RegularFileProperty
    public abstract val extraSinksFiles: ConfigurableFileCollection
    public abstract val allowPartial: Property<Boolean>
    public abstract val jsonReportFile: RegularFileProperty
    public abstract val markdownReportFile: RegularFileProperty
    public abstract val htmlReportFile: RegularFileProperty
    public abstract val sarifReportFile: RegularFileProperty
    public abstract val textReportFile: RegularFileProperty
    public abstract val baselineFile: RegularFileProperty
    public abstract val candidateFile: RegularFileProperty
    public abstract val writeCandidateFile: RegularFileProperty
    public abstract val diffJsonFile: RegularFileProperty
    public abstract val diffMarkdownFile: RegularFileProperty
    public abstract val diffHtmlFile: RegularFileProperty
    public abstract val diffSarifFile: RegularFileProperty
    public abstract val diffTextFile: RegularFileProperty
    public abstract val githubSummaryFile: RegularFileProperty
    public abstract val compareJsonFile: RegularFileProperty
    public abstract val compareMarkdownFile: RegularFileProperty
    public abstract val compareHtmlFile: RegularFileProperty
    public abstract val compareTextFile: RegularFileProperty
    public abstract val aggregateJsonFile: RegularFileProperty
    public abstract val aggregateMarkdownFile: RegularFileProperty
    public abstract val aggregateHtmlFile: RegularFileProperty
    public abstract val aggregateTextFile: RegularFileProperty
    public abstract val failOnEscalation: Property<Boolean>
    public abstract val updateBaseline: Property<Boolean>

    /** Clears all default report output conventions so only explicitly configured report files are emitted. */
    public fun clearDefaultReports() {
        jsonReportFile.unsetConvention()
        markdownReportFile.unsetConvention()
        htmlReportFile.unsetConvention()
        diffJsonFile.unsetConvention()
        diffMarkdownFile.unsetConvention()
        diffHtmlFile.unsetConvention()
        compareJsonFile.unsetConvention()
        compareMarkdownFile.unsetConvention()
        compareHtmlFile.unsetConvention()
        aggregateJsonFile.unsetConvention()
        aggregateMarkdownFile.unsetConvention()
        aggregateHtmlFile.unsetConvention()
    }
}
