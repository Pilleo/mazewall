package io.mazewall.sbob.gradle

import io.mazewall.sbob.core.ExplodedAotUniverse
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.graalvm.MazewallDowncallCatalog
import io.mazewall.sbob.graalvm.SbobArtifactWriter
import io.mazewall.sbob.gradle.internal.TaskOptionsMapper
import io.mazewall.sbob.schema.PackagingLayout
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Nested
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Cacheable Gradle task executing GraalVM Path A analysis over exploded AOT directories and
 * emitting both `META-INF/sbob/` artifacts and Mazewall foreign `reachability-metadata.json`.
 */
@CacheableTask
public abstract class GenerateGraalvmSbobTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val classesDirs: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val dependencyJars: ConfigurableFileCollection

    @get:Input
    public abstract val entryClass: Property<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val adapterClasspath: ConfigurableFileCollection

    @get:Optional
    @get:Input
    public abstract val nativeBinaryPath: Property<String>

    @get:Optional
    @get:Input
    public abstract val profileName: Property<String>

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val waiversFile: RegularFileProperty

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

    @get:Optional
    @get:Input
    public abstract val referenceDateUtc: Property<String>

    @get:OutputDirectory
    public abstract val outputDir: DirectoryProperty

    @TaskAction
    public fun generateNative() {
        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = classesDirs.files.map(File::toPath),
                dependencyJars = dependencyJars.files.map(File::toPath),
                entryClass = entryClass.get(),
            )
        val options =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.NATIVE_BINARY,
                    nativeBinaryPath = nativeBinaryPath.orNull,
                    profileName = profileName.orNull,
                    waiversFile = waiversFile.orNull?.asFile,
                    assertVendor = assertVendor.getOrElse(false),
                    embedFrameworkProperties = false,
                    referenceDateRaw = referenceDateUtc.orNull,
                    metadataRepos = metadataRepos.files.map(File::toPath).sorted(),
                    useBuiltinLibrarySummaries = libraryCapabilities.useBuiltinCatalog.getOrElse(true),
                    libraryCapabilitiesFile = libraryCapabilities.policyFile.orNull?.asFile,
                    libraryCapabilityOverrides = libraryCapabilities.overrideSpecs.getOrElse(emptyList()),
                    entryClass = entryClass.get(),
                    adapterJars = adapterClasspath.files.map(File::toPath).sorted(),
                    observeReports = observeReports.files.map(File::toPath).sorted(),
                ),
            )
        val result = SbobGenerator.analyze(universe, options)
        val outRoot = outputDir.get().asFile.toPath()
        val _ = SbobArtifactWriter.emitArtifacts(result, outRoot)
        val foreignMetadataPath = outRoot.resolve("META-INF/native-image/io.mazewall.platform/reachability-metadata.json")
        Files.createDirectories(foreignMetadataPath.parent)
        Files.writeString(foreignMetadataPath, MazewallDowncallCatalog.renderForeignReachabilityMetadataJson(), StandardCharsets.UTF_8)
    }
}
