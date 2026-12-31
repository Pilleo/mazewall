package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.ClasspathDirSealer
import dev.mazewall.sbob.gradle.internal.TaskOptionsMapper
import dev.mazewall.sbob.schema.PackagingLayout
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Nested
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Cacheable Gradle task sealing a multi-JAR `CLASSPATH_DIR` distribution directory. */
@CacheableTask
public abstract class SealClasspathDirTask : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val inputDir: DirectoryProperty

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

    @get:OutputDirectory
    public abstract val outputDir: DirectoryProperty

    @TaskAction
    public fun sealDir() {
        val options =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.CLASSPATH_DIR,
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
        val _ =
            ClasspathDirSealer.sealClasspathDir(
                appRoot = inputDir.get().asFile.toPath(),
                outputDir = outputDir.get().asFile.toPath(),
                options = options,
            )
    }
}
