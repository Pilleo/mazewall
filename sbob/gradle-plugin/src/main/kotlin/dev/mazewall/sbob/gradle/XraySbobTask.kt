package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.gradle.internal.XrayCompareSupport
import dev.mazewall.sbob.gradle.internal.XrayTaskSupport
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.options.Option
import java.io.File

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Cacheable Gradle task running offline Dependency X-Ray scanning and emitting requested report formats. */
@CacheableTask
public abstract class XraySbobTask : DefaultTask() {
    init {
        inputs
            .property(
                "targetJdkReleaseFingerprint",
                targetJdkHome.map { dir -> XrayTaskSupport.fingerprintTargetJdkHome(dir.asFile.toPath()) },
            ).optional(true)
        outputs.upToDateWhen { !gavCoordinate.isPresent }
        outputs.doNotCacheIf("Ad-hoc --gav resolution") { gavCoordinate.isPresent }
    }

    @get:Classpath
    public abstract val classpath: ConfigurableFileCollection

    @get:Input
    public abstract val subjectName: Property<String>

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val inputJar: RegularFileProperty

    @get:Optional
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val scanDir: DirectoryProperty

    @get:Optional
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val rootfsDir: DirectoryProperty

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val imageArchive: RegularFileProperty

    @get:Optional
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val ociLayoutDir: DirectoryProperty

    @get:Optional
    @get:Input
    public abstract val gavCoordinate: Property<String>

    @get:Input
    public abstract val mavenRepositories: ListProperty<String>

    /** Optional Maven local repository cache directory for `--gav` resolution. */
    @get:Internal
    public abstract val m2CacheDir: DirectoryProperty

    @get:Input
    public abstract val resolveTransitiveGav: Property<Boolean>

    @get:Input
    public abstract val offlineMode: Property<Boolean>

    @get:Optional
    @get:Input
    public abstract val platform: Property<String>

    @get:Optional
    @get:Input
    public abstract val imageTag: Property<String>

    @get:Input
    public abstract val maxWitnessesPerCategory: Property<Int>

    /** Optional target JDK home; fingerprinted via its `release` file and runtime layout markers instead of snapshotting the entire JDK tree. */
    @get:Internal
    public abstract val targetJdkHome: DirectoryProperty

    @get:Optional
    @get:Input
    public abstract val entryClass: Property<String>

    @get:Optional
    @get:Input
    public abstract val appPackages: ListProperty<String>

    @get:Optional
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val extraSinksFiles: ConfigurableFileCollection

    @get:Input
    public abstract val allowPartial: Property<Boolean>

    @get:Optional
    @get:OutputFile
    public abstract val jsonReportFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val markdownReportFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val htmlReportFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val sarifReportFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val textReportFile: RegularFileProperty

    /** Sets an ad-hoc Maven coordinate (`group:artifact:version[:classifier]`) to resolve and scan. */
    @Option(
        option = "gav",
        description = "Maven coordinate (group:artifact:version[:classifier]) to resolve and scan.",
    )
    public fun setGavCoordinateOption(value: String) {
        gavCoordinate.set(value)
    }

    @TaskAction
    public fun xray() {
        val options =
            XrayTaskSupport.buildOptions(
                XrayTaskSupport.XrayOptionsRequest(
                    platform = platform.orNull,
                    imageTag = imageTag.orNull,
                    maxWitnessesPerCategory = maxWitnessesPerCategory.getOrElse(DependencyXrayOptions.DEFAULT_MAX_WITNESSES),
                    targetJdkHome = targetJdkHome.orNull?.asFile?.toPath(),
                    entryClass = entryClass.orNull,
                    appPackagePrefixes = appPackages.getOrElse(emptyList()),
                    extraSinksPaths = extraSinksFiles.files.map(File::toPath).sorted(),
                ),
            )
        val inputJarPath = inputJar.orNull?.asFile?.toPath()
        val scanDirPath = scanDir.orNull?.asFile?.toPath()
        val rootfsDirPath = rootfsDir.orNull?.asFile?.toPath()
        val imageArchivePath = imageArchive.orNull?.asFile?.toPath()
        val ociLayoutDirPath = ociLayoutDir.orNull?.asFile?.toPath()
        val gav = gavCoordinate.orNull
        val hasExplicitInput =
            inputJarPath != null ||
                scanDirPath != null ||
                rootfsDirPath != null ||
                imageArchivePath != null ||
                ociLayoutDirPath != null ||
                gav != null
        val inputs =
            XrayTaskSupport.ScanInputs(
                classpathFiles = if (hasExplicitInput) emptyList() else classpath.files.map(File::toPath).sorted(),
                subjectName = subjectName.getOrElse("project"),
                inputJar = inputJarPath,
                scanDir = scanDirPath,
                rootfsDir = rootfsDirPath,
                imageArchive = imageArchivePath,
                ociLayoutDir = ociLayoutDirPath,
                gavCoordinate = gav,
                gavConfig =
                    XrayCompareSupport.GavConfig(
                        repositories = mavenRepositories.getOrElse(emptyList()),
                        m2CacheDir = m2CacheDir.orNull?.asFile?.toPath(),
                        transitive = resolveTransitiveGav.getOrElse(true),
                        offline = offlineMode.getOrElse(false),
                    ),
            )
        val outputs =
            XrayTaskSupport.ScanOutputs(
                jsonReportFile = jsonReportFile.orNull?.asFile?.toPath(),
                markdownReportFile = markdownReportFile.orNull?.asFile?.toPath(),
                htmlReportFile = htmlReportFile.orNull?.asFile?.toPath(),
                sarifReportFile = sarifReportFile.orNull?.asFile?.toPath(),
                textReportFile = textReportFile.orNull?.asFile?.toPath(),
            )
        val report = XrayTaskSupport.executeScan(inputs, options, outputs, allowPartial.getOrElse(false))
        logger.lifecycle(
            "SBoB X-Ray: {} | completeness={} | artifacts={} analyzed, {} unanalyzed | gaps={}",
            report.subjectName,
            report.completeness.name,
            report.artifacts.size,
            report.unanalyzedArtifactCount,
            report.guaranteeGaps.size,
        )
    }
}
