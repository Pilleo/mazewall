package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.LibraryGeneratorOptions
import dev.mazewall.sbob.core.LibrarySbobGenerator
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

/** Cacheable Gradle task embedding `META-INF/sbob/sbob-library.yaml` inside a library JAR. */
@CacheableTask
public abstract class SealLibrarySbobTask : DefaultTask() {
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

    @get:OutputFile
    public abstract val sealedOutputJar: RegularFileProperty

    @TaskAction
    public fun sealLibrary() {
        val waivers =
            waiversFile.orNull?.asFile?.toPath()?.let { path ->
                SbobWaivers.fromYaml(
                    dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
                        .readRegularTextFile(path, "waivers file"),
                )
            } ?: SbobWaivers()
        val options =
            LibraryGeneratorOptions(
                module = libraryModule.orNull,
                version = libraryVersion.orNull,
                waivers = waivers,
                metadataRepos = metadataRepos.files.map(File::toPath).sorted(),
            )
        val _ =
            LibrarySbobGenerator.sealLibraryJar(
                inputJar = inputJar.get().asFile.toPath(),
                outputJar = sealedOutputJar.get().asFile.toPath(),
                options = options,
            )
    }
}
