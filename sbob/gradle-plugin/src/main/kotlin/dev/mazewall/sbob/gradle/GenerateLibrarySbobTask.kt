package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.LibraryGeneratorOptions
import dev.mazewall.sbob.core.LibrarySbobGenerator
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobLibraryManifest
import dev.mazewall.sbob.schema.SbobWaivers
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Cacheable Gradle task analyzing a standalone library JAR into `sbob-library.yaml`. */
@CacheableTask
public abstract class GenerateLibrarySbobTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val inputJar: RegularFileProperty

    @get:Optional
    @get:Input
    public abstract val libraryModule: Property<String>

    @get:Optional
    @get:Input
    public abstract val libraryVersion: Property<String>

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val waiversFile: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val metadataRepos: ConfigurableFileCollection

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val baselineManifestFile: RegularFileProperty

    @get:Input
    public abstract val failOnEscalation: Property<Boolean>

    @get:OutputFile
    public abstract val manifestFile: RegularFileProperty

    @TaskAction
    public fun generateLibrary() {
        val waivers =
            waiversFile.orNull?.asFile?.toPath()?.let { path ->
                SbobWaivers.fromYaml(
                    dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
                        .readRegularTextFile(path, "waivers file"),
                )
            } ?: SbobWaivers()
        val baseline =
            baselineManifestFile.orNull?.asFile?.toPath()?.let { baselinePath ->
                SbobLibraryManifest.fromYaml(
                    dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
                        .readRegularTextFile(baselinePath, "baseline library manifest"),
                )
            }
        val options =
            LibraryGeneratorOptions(
                module = libraryModule.orNull,
                version = libraryVersion.orNull,
                waivers = waivers,
                metadataRepos = metadataRepos.files.map(File::toPath).sorted(),
            )
        val manifest = LibrarySbobGenerator.analyzeLibraryJar(inputJar.get().asFile.toPath(), options)
        val dest = manifestFile.get().asFile.toPath()
        dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
            .writeTextAtomicallyNoSymlink(dest, manifest.toYaml())
        if (baseline != null) {
            val diff = LibrarySbobGenerator.diff(baseline, manifest)
            if (failOnEscalation.getOrElse(false) && diff.hasEscalation) {
                throw SbobFailureException(
                    ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                    "Library capability escalation detected between ${diff.baselineModule} and ${diff.candidateModule}",
                )
            }
        }
    }
}
