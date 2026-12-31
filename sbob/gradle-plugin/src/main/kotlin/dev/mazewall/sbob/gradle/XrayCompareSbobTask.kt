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

/** Cacheable Gradle task comparing two or more candidate JARs, X-Ray JSON reports, or Maven GAV coordinates side by side. */
@CacheableTask
public abstract class XrayCompareSbobTask : DefaultTask() {
    init {
        inputs
            .property(
                "targetJdkReleaseFingerprint",
                targetJdkHome.map { dir -> XrayTaskSupport.fingerprintTargetJdkHome(dir.asFile.toPath()) },
            ).optional(true)
        outputs.upToDateWhen { gavCoordinates.getOrElse(emptyList()).isEmpty() }
        outputs.doNotCacheIf("Ad-hoc --gav resolution") { gavCoordinates.getOrElse(emptyList()).isNotEmpty() }
    }

    @get:Optional
    @get:Classpath
    public abstract val candidateJars: ConfigurableFileCollection

    @get:Optional
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val reportFiles: ConfigurableFileCollection

    @get:Optional
    @get:Input
    public abstract val gavCoordinates: ListProperty<String>

    @get:Input
    public abstract val mavenRepositories: ListProperty<String>

    /** Optional Maven local repository cache directory for GAV resolution. */
    @get:Internal
    public abstract val m2CacheDir: DirectoryProperty

    @get:Input
    public abstract val resolveTransitiveGav: Property<Boolean>

    @get:Input
    public abstract val offlineMode: Property<Boolean>

    @get:Input
    public abstract val maxWitnessesPerCategory: Property<Int>

    /** Optional target JDK home; fingerprinted via its `release` file and runtime layout markers instead of snapshotting the entire JDK tree. */
    @get:Internal
    public abstract val targetJdkHome: DirectoryProperty

    @get:Optional
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val extraSinksFiles: ConfigurableFileCollection

    @get:Input
    public abstract val allowPartial: Property<Boolean>

    @get:Optional
    @get:OutputFile
    public abstract val compareJsonFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val compareMarkdownFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val compareHtmlFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val compareTextFile: RegularFileProperty

    /** Adds repeatable `--gav` Maven coordinates (`group:artifact:version[:classifier]`) to compare. */
    @Option(
        option = "gav",
        description = "Maven coordinate (group:artifact:version[:classifier]) to resolve and include in X-Ray comparison.",
    )
    public fun setGavOptions(values: List<String>) {
        gavCoordinates.set(values)
    }

    @TaskAction
    public fun compareXray() {
        val options =
            XrayTaskSupport.buildOptions(
                XrayTaskSupport.XrayOptionsRequest(
                    maxWitnessesPerCategory = maxWitnessesPerCategory.getOrElse(DependencyXrayOptions.DEFAULT_MAX_WITNESSES),
                    targetJdkHome = targetJdkHome.orNull?.asFile?.toPath(),
                    extraSinksPaths = extraSinksFiles.files.map(File::toPath).sorted(),
                ),
            )
        val gavConfig =
            XrayCompareSupport.GavConfig(
                repositories = mavenRepositories.getOrElse(emptyList()),
                m2CacheDir = m2CacheDir.orNull?.asFile?.toPath(),
                transitive = resolveTransitiveGav.getOrElse(true),
                offline = offlineMode.getOrElse(false),
            )
        val outputs =
            XrayCompareSupport.CompareOutputs(
                jsonFile = compareJsonFile.orNull?.asFile?.toPath(),
                markdownFile = compareMarkdownFile.orNull?.asFile?.toPath(),
                htmlFile = compareHtmlFile.orNull?.asFile?.toPath(),
                textFile = compareTextFile.orNull?.asFile?.toPath(),
            )
        val comparison =
            XrayCompareSupport.executeCompare(
                XrayCompareSupport.CompareRequest(
                    candidateJars = candidateJars.files.map(File::toPath).sorted(),
                    reportFiles = reportFiles.files.map(File::toPath).sorted(),
                    gavCoordinates = gavCoordinates.getOrElse(emptyList()),
                    gavConfig = gavConfig,
                    options = options,
                    outputs = outputs,
                    allowPartial = allowPartial.getOrElse(false),
                ),
            )
        logger.lifecycle(
            "SBoB X-Ray Compare: candidates={} | matrixRows={}",
            comparison.candidates.size,
            comparison.matrix.size,
        )
    }
}
