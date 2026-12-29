package io.mazewall.sbob.gradle

import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property

// @ref: docs/architecture/proposal-sbob-dependency-xray.md
// @ref: docs/architecture/proposal-sbob-xray-diff.md

/**
 * Gradle DSL configuration for offline Dependency X-Ray scanning and lockfile diffing (`sbob.xray { ... }`).
 *
 * Task input/output annotations live on [XraySbobTask] and [XrayDiffSbobTask] so extension output
 * properties stay compatible with Gradle's Configuration Cache.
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
    public abstract val textReportFile: RegularFileProperty
    public abstract val baselineFile: RegularFileProperty
    public abstract val candidateFile: RegularFileProperty
    public abstract val writeCandidateFile: RegularFileProperty
    public abstract val diffJsonFile: RegularFileProperty
    public abstract val diffMarkdownFile: RegularFileProperty
    public abstract val diffSarifFile: RegularFileProperty
    public abstract val diffTextFile: RegularFileProperty
    public abstract val githubSummaryFile: RegularFileProperty
    public abstract val failOnEscalation: Property<Boolean>
    public abstract val updateBaseline: Property<Boolean>

    /** Clears default JSON and Markdown report output conventions so only explicitly configured report files are emitted. */
    public fun clearDefaultReports() {
        jsonReportFile.unsetConvention()
        markdownReportFile.unsetConvention()
        diffJsonFile.unsetConvention()
        diffMarkdownFile.unsetConvention()
    }
}
