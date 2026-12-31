package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.gradle.internal.XrayTaskSupport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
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
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Cacheable Gradle task diffing an X-Ray candidate against a baseline lockfile with optional baseline bootstrapping/updates. */
@CacheableTask
public abstract class XrayDiffSbobTask : DefaultTask() {
    init {
        val unsetFile = project.objects.fileProperty()
        effectiveBaselineFile.convention(
            updateBaseline.orElse(false).flatMap { updating -> if (updating) unsetFile else baselineFile },
        )
        outputs.upToDateWhen { !updateBaseline.getOrElse(false) }
        outputs.doNotCacheIf("Updating baseline in place") { updateBaseline.getOrElse(false) }
        inputs
            .property(
                "targetJdkReleaseFingerprint",
                targetJdkHome.map { dir -> XrayTaskSupport.fingerprintTargetJdkHome(dir.asFile.toPath()) },
            ).optional(true)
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
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val candidateFile: RegularFileProperty

    /** Logical baseline lockfile path; tracked for up-to-date/cache checks through [effectiveBaselineFile]. */
    @get:Internal
    public abstract val baselineFile: RegularFileProperty

    /** Effective baseline `@InputFile` convention tracking [baselineFile] when [updateBaseline] is false and unset when updating in place. */
    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val effectiveBaselineFile: RegularFileProperty

    @get:Internal
    public abstract val baselineTargetPath: Property<String>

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
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val policyFile: RegularFileProperty

    @get:Optional
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val extraSinksFiles: ConfigurableFileCollection

    @get:Input
    public abstract val allowPartial: Property<Boolean>

    @get:Input
    public abstract val failOnEscalation: Property<Boolean>

    @get:Input
    public abstract val updateBaseline: Property<Boolean>

    @get:Optional
    @get:OutputFile
    public abstract val writeCandidateFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val diffJsonFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val diffMarkdownFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val diffHtmlFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val diffSarifFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val diffTextFile: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val githubSummaryFile: RegularFileProperty

    /** Bootstraps a missing baseline or overwrites an existing baseline with the candidate X-Ray report. */
    @Option(
        option = "update-baseline",
        description = "Bootstraps a missing baseline or overwrites an existing baseline with the candidate X-Ray report.",
    )
    public fun setUpdateBaselineOption(value: Boolean) {
        updateBaseline.set(value)
    }

    @TaskAction
    public fun diffXray() {
        val baselinePath =
            baselineTargetPath.orNull?.let(Path::of)
                ?: baselineFile.orNull?.asFile?.toPath()
                ?: effectiveBaselineFile.orNull?.asFile?.toPath()
                ?: throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing required baselineFile for xrayDiffSbob")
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
        val candidateFilePath = candidateFile.orNull?.asFile?.toPath()
        val hasExplicitInput =
            inputJarPath != null ||
                scanDirPath != null ||
                rootfsDirPath != null ||
                imageArchivePath != null ||
                ociLayoutDirPath != null ||
                candidateFilePath != null
        val inputs =
            XrayTaskSupport.ScanInputs(
                classpathFiles = if (hasExplicitInput) emptyList() else classpath.files.map(File::toPath).sorted(),
                subjectName = subjectName.getOrElse("project"),
                inputJar = inputJarPath,
                scanDir = scanDirPath,
                rootfsDir = rootfsDirPath,
                imageArchive = imageArchivePath,
                ociLayoutDir = ociLayoutDirPath,
                candidateFile = candidateFilePath,
            )
        val outputs =
            XrayTaskSupport.DiffOutputs(
                writeCandidateFile = writeCandidateFile.orNull?.asFile?.toPath(),
                diffJsonFile = diffJsonFile.orNull?.asFile?.toPath(),
                diffMarkdownFile = diffMarkdownFile.orNull?.asFile?.toPath(),
                diffHtmlFile = diffHtmlFile.orNull?.asFile?.toPath(),
                diffSarifFile = diffSarifFile.orNull?.asFile?.toPath(),
                diffTextFile = diffTextFile.orNull?.asFile?.toPath(),
                githubSummaryFile = githubSummaryFile.orNull?.asFile?.toPath(),
            )
        val result =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baselinePath,
                    inputs = inputs,
                    options = options,
                    outputs = outputs,
                    failOnEscalation = failOnEscalation.getOrElse(false),
                    updateBaseline = updateBaseline.getOrElse(false),
                    allowPartial = allowPartial.getOrElse(false),
                    policyFile = policyFile.orNull?.asFile?.toPath(),
                ),
            )
        val actionLabel =
            when {
                result.baselineBootstrapped -> "bootstrapped"
                result.baselineUpdated -> "updated"
                else -> "checked"
            }
        logger.lifecycle(
            "SBoB X-Ray Diff ({}): {} | escalatedArtifacts={} | hasEscalation={}",
            actionLabel,
            result.candidateReport.subjectName,
            result.diffReport.escalatedArtifactCount,
            result.diffReport.hasEscalation,
        )
    }
}
