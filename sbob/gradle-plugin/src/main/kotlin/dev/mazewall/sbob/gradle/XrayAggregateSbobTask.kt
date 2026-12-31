package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.gradle.internal.XrayAggregateSupport
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Cacheable Gradle task aggregating multiple subproject X-Ray JSON reports into a single combined report. */
@CacheableTask
public abstract class XrayAggregateSbobTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val reportFiles: ConfigurableFileCollection

    @get:Input
    public abstract val subjectName: Property<String>

    @get:Input
    public abstract val maxWitnessesPerCategory: Property<Int>

    @get:Input
    public abstract val allowPartial: Property<Boolean>

    @get:Optional
    @get:OutputFile
    public abstract val aggregateJsonFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val aggregateMarkdownFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val aggregateHtmlFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val aggregateTextFile: RegularFileProperty

    @TaskAction
    public fun aggregateXray() {
        val outputs =
            XrayAggregateSupport.AggregateOutputs(
                jsonFile = aggregateJsonFile.orNull?.asFile?.toPath(),
                markdownFile = aggregateMarkdownFile.orNull?.asFile?.toPath(),
                htmlFile = aggregateHtmlFile.orNull?.asFile?.toPath(),
                textFile = aggregateTextFile.orNull?.asFile?.toPath(),
            )
        val merged =
            XrayAggregateSupport.executeAggregate(
                reportFiles = reportFiles.files.map(File::toPath).sorted(),
                subjectName = subjectName.getOrElse("aggregate"),
                outputs = outputs,
                allowPartial = allowPartial.getOrElse(false),
                maxWitnessesPerCategory = maxWitnessesPerCategory.getOrElse(DependencyXrayOptions.DEFAULT_MAX_WITNESSES),
            )
        logger.lifecycle(
            "SBoB X-Ray Aggregate: {} | completeness={} | artifacts={} analyzed, {} unanalyzed | gaps={}",
            merged.subjectName,
            merged.completeness.name,
            merged.artifacts.size,
            merged.unanalyzedArtifactCount,
            merged.guaranteeGaps.size,
        )
    }
}
