package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.OciImageReader
import dev.mazewall.sbob.core.internal.XrayArtifactAnalyzer
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Zero-dependency offline capability scanner ("X-Ray") for Docker/OCI container images,
 * unpacked root filesystems, fat JARs/WARs, standalone library/plugin JARs, and JAR directories.
 */
public object DependencyXrayScanner {
    /** Scans a Docker archive (`.tar`/`.tar.gz`), OCI layout tarball, or OCI layout directory. */
    public fun scanImage(
        imagePath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): XrayReport {
        requirePositiveWitnessLimit(options)
        OciImageReader.readImage(imagePath, options.platform, options.imageTag).use { staged ->
            return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
                val hostFeature = Runtime.version().feature()
                val pinnedFeature = options.targetJdkHome?.let { jdkIndex.featureVersion } ?: staged.imageContext.detectedJdkFeature
                val loadResult = XrayArtifactLoader.loadFromStagedImage(staged, hostFeature, pinnedFeature)
                val subject = imagePath.fileName?.toString() ?: imagePath.toString()
                XrayArtifactAnalyzer.analyze(subject, loadResult, staged.imageContext, options, jdkIndex)
            }
        }
    }

    /** Scans an already-unpacked container root filesystem directory. */
    public fun scanRootfsDir(
        rootfsDir: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): XrayReport {
        requirePositiveWitnessLimit(options)
        OciImageReader.readRootfsDir(rootfsDir).use { staged ->
            return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
                val hostFeature = Runtime.version().feature()
                val pinnedFeature = options.targetJdkHome?.let { jdkIndex.featureVersion } ?: staged.imageContext.detectedJdkFeature
                val loadResult = XrayArtifactLoader.loadFromStagedImage(staged, hostFeature, pinnedFeature)
                val subject = rootfsDir.fileName?.toString() ?: rootfsDir.toString()
                XrayArtifactAnalyzer.analyze(subject, loadResult, staged.imageContext, options, jdkIndex)
            }
        }
    }

    /** Scans a single library/plugin/agent JAR, WAR, or fat JAR (decomposing nested libs). */
    public fun scanJar(
        jarPath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): XrayReport {
        requirePositiveWitnessLimit(options)
        if (!Files.isRegularFile(jarPath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "JAR file does not exist: $jarPath")
        }
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val hostFeature = Runtime.version().feature()
            val pinnedFeature = options.targetJdkHome?.let { jdkIndex.featureVersion }
            val loadResult = XrayArtifactLoader.loadFromJar(jarPath, hostFeature, pinnedFeature)
            val subject = jarPath.fileName?.toString() ?: jarPath.toString()
            XrayArtifactAnalyzer.analyze(subject, loadResult, imageContext = null, options = options, jdkIndex = jdkIndex)
        }
    }

    /** Recursively scans a directory of `*.jar`, `*.war`, and loose `*.class` trees. */
    public fun scanDirectory(
        dirPath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): XrayReport {
        requirePositiveWitnessLimit(options)
        if (!Files.isDirectory(dirPath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Directory does not exist: $dirPath")
        }
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val hostFeature = Runtime.version().feature()
            val pinnedFeature = options.targetJdkHome?.let { jdkIndex.featureVersion }
            val loadResult = XrayArtifactLoader.loadFromDirectory(dirPath, hostFeature, pinnedFeature)
            val subject = dirPath.fileName?.toString() ?: dirPath.toString()
            XrayArtifactAnalyzer.analyze(subject, loadResult, imageContext = null, options = options, jdkIndex = jdkIndex)
        }
    }

    /** Scans an explicit collection of JAR/WAR files and loose class directories (e.g., a Gradle classpath). */
    public fun scanFiles(
        files: Collection<Path>,
        subjectName: String,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): XrayReport {
        requirePositiveWitnessLimit(options)
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val hostFeature = Runtime.version().feature()
            val pinnedFeature = options.targetJdkHome?.let { jdkIndex.featureVersion }
            val loadResult = XrayArtifactLoader.loadFromPaths(files, subjectName, hostFeature, pinnedFeature)
            XrayArtifactAnalyzer.analyze(subjectName, loadResult, imageContext = null, options = options, jdkIndex = jdkIndex)
        }
    }

    private fun requirePositiveWitnessLimit(options: DependencyXrayOptions) {
        if (options.maxWitnessesPerCategory < 1) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "maxWitnessesPerCategory must be >= 1, got ${options.maxWitnessesPerCategory}",
            )
        }
        if (options.parallelism < 0) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "parallelism must be >= 0 (0 = auto), got ${options.parallelism}",
            )
        }
    }
}
