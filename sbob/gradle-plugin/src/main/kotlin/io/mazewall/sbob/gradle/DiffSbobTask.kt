package io.mazewall.sbob.gradle

import io.mazewall.sbob.core.SbobDiffFormat
import io.mazewall.sbob.core.SbobProfileDiffer
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Cacheable Gradle task diffing a baseline and candidate SBoB profile (`text|json|markdown|sarif`). */
@CacheableTask
public abstract class DiffSbobTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val baselineFile: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val candidateFile: RegularFileProperty

    @get:Input
    public abstract val format: Property<String>

    @get:Input
    public abstract val failOnEscalation: Property<Boolean>

    @get:OutputFile
    public abstract val reportFile: RegularFileProperty

    @TaskAction
    public fun diffProfiles() {
        val rawFormat = format.getOrElse("markdown").lowercase(Locale.ROOT)
        val parsedFormat =
            when (rawFormat) {
                "text" -> SbobDiffFormat.TEXT
                "json" -> SbobDiffFormat.JSON
                "markdown", "md" -> SbobDiffFormat.MARKDOWN
                "sarif" -> SbobDiffFormat.SARIF
                else ->
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "Unsupported diff format '$rawFormat'; expected text | json | markdown | sarif",
                    )
            }
        val diff =
            SbobProfileDiffer.diffPaths(
                baselineFile.get().asFile.toPath(),
                candidateFile.get().asFile.toPath(),
            )
        val rendered = diff.render(parsedFormat)
        val dest = reportFile.get().asFile.toPath()
        dest.parent?.let { Files.createDirectories(it) }
        Files.writeString(dest, rendered, StandardCharsets.UTF_8)
        if (failOnEscalation.getOrElse(false) && diff.hasEscalation) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "SBoB capability escalation detected between '${diff.baselineProfileName}' and '${diff.candidateProfileName}'",
            )
        }
    }
}
