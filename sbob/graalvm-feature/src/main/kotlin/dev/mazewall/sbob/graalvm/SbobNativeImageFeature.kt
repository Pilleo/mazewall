package dev.mazewall.sbob.graalvm

import com.oracle.svm.hosted.FeatureImpl
import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.GeneratorResult
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobWaivers
import org.graalvm.nativeimage.hosted.Feature
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.LocalDate
import java.time.format.DateTimeParseException

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * GraalVM `native-image` Path B hosted [Feature] capturing post-points-to reachability
 * during `afterAnalysis` and emitting sealed `META-INF/sbob/` native SBoB artifacts.
 */
public class SbobNativeImageFeature : Feature {
    /** Reads SubstrateVM `AnalysisUniverse` on `AfterAnalysisAccessImpl` and emits SBoB artifacts if configured. */
    public override fun afterAnalysis(access: Feature.AfterAnalysisAccess) {
        val outputDirRaw = System.getProperty(PROP_OUTPUT_DIR)?.takeIf { it.isNotBlank() } ?: return
        if (access !is FeatureImpl.AfterAnalysisAccessImpl) {
            failConfig("SbobNativeImageFeature requires SubstrateVM AfterAnalysisAccessImpl when '$PROP_OUTPUT_DIR' is configured")
        }
        val outputDir = Path.of(outputDirRaw)
        val classesDirsRaw =
            System.getProperty(PROP_CLASSES_DIRS)?.takeIf { it.isNotBlank() }
                ?: failConfig("Property '$PROP_CLASSES_DIRS' is required when '$PROP_OUTPUT_DIR' is configured")
        val classpathUniverse = openPreNativeUniverse(classesDirsRaw)
        val waivers = loadOptionalWaivers()
        val referenceDate = loadOptionalReferenceDate()
        val snapshot = PointsToUniverseExtractor.fromAnalysisUniverseWithOptions(access.universe, classpathUniverse, waivers, referenceDate)
        val binaryPath = System.getProperty(PROP_NATIVE_BINARY_PATH)?.takeIf { it.isNotBlank() }
        val profileName = System.getProperty(PROP_PROFILE_NAME)?.takeIf { it.isNotBlank() }
        val result =
            PointsToUniverseExtractor.generateResult(
                classpathUniverse = classpathUniverse,
                snapshot = snapshot,
                options =
                    GeneratorOptions(
                        packagingLayout = PackagingLayout.NATIVE_BINARY,
                        nativeBinaryPath = binaryPath,
                        profileName = profileName,
                        waivers = waivers,
                        referenceDateUtc = referenceDate,
                    ),
            )
        val _ = SbobArtifactWriter.emitArtifacts(result, outputDir)
    }

    private fun openPreNativeUniverse(classesDirsRaw: String): ClasspathUniverse {
        val classDirs =
            classesDirsRaw
                .split(File.pathSeparator)
                .filter { it.isNotBlank() }
                .map { Path.of(it) }
                .sorted()
        if (classDirs.isEmpty()) {
            failConfig("Property '$PROP_CLASSES_DIRS' must contain at least one directory path")
        }
        val entryClass =
            (System.getProperty(PROP_ENTRY_CLASS) ?: System.getProperty(PROP_START_CLASS))
                ?.takeIf { it.isNotBlank() }
                ?: failConfig("Property '$PROP_ENTRY_CLASS' is required when '$PROP_CLASSES_DIRS' is configured")
        val depJars =
            System
                .getProperty(PROP_DEPENDENCY_JARS)
                ?.split(File.pathSeparator)
                ?.filter { it.isNotBlank() }
                ?.map { Path.of(it) }
                ?.sorted()
                .orEmpty()
        for (jar in depJars) {
            if (!Files.isRegularFile(jar)) {
                failConfig("Dependency JAR listed in '$PROP_DEPENDENCY_JARS' is missing or not a regular file: $jar")
            }
        }
        return ExplodedAotUniverse.openPreNativeClasspath(
            classesDirs = classDirs,
            dependencyJars = depJars,
            entryClass = entryClass,
        )
    }

    private fun loadOptionalWaivers(): SbobWaivers {
        val rawPath = System.getProperty(PROP_WAIVERS_FILE)?.takeIf { it.isNotBlank() } ?: return SbobWaivers()
        val path = Path.of(rawPath)
        val attrs =
            try {
                if (Files.isSymbolicLink(path)) {
                    failConfig("Waivers file listed in '$PROP_WAIVERS_FILE' is missing or not a regular file: $path")
                }
                Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: java.io.IOException) {
                failConfig("Waivers file listed in '$PROP_WAIVERS_FILE' is missing or not a regular file: $path")
            }
        if (!attrs.isRegularFile) {
            failConfig("Waivers file listed in '$PROP_WAIVERS_FILE' is missing or not a regular file: $path")
        }
        if (attrs.size() > MAX_WAIVERS_BYTES) {
            failConfig("Waivers file '$path' exceeds size limit ($MAX_WAIVERS_BYTES bytes)")
        }
        val readLimit = if (MAX_WAIVERS_BYTES >= Int.MAX_VALUE.toLong()) Int.MAX_VALUE else (MAX_WAIVERS_BYTES + 1).toInt()
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(readLimit) }
        if (bytes.size.toLong() > MAX_WAIVERS_BYTES) {
            failConfig("Waivers file '$path' exceeds size limit ($MAX_WAIVERS_BYTES bytes)")
        }
        return SbobWaivers.fromYaml(String(bytes, StandardCharsets.UTF_8))
    }

    private fun loadOptionalReferenceDate(): LocalDate? {
        val raw = System.getProperty(PROP_REFERENCE_DATE)?.takeIf { it.isNotBlank() } ?: return null
        return try {
            LocalDate.parse(raw)
        } catch (ex: DateTimeParseException) {
            failConfig("Invalid '$PROP_REFERENCE_DATE' value '$raw'; expected ISO-8601 YYYY-MM-DD", ex)
        }
    }

    private fun failConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    public companion object {
        public const val PROP_OUTPUT_DIR: String = "sbob.graalvm.outputDir"
        public const val PROP_CLASSES_DIRS: String = "sbob.graalvm.classesDirs"
        public const val PROP_NATIVE_BINARY_PATH: String = "sbob.graalvm.binaryPath"
        public const val PROP_ENTRY_CLASS: String = "sbob.graalvm.entryClass"
        public const val PROP_START_CLASS: String = "sbob.graalvm.startClass"
        public const val PROP_PROFILE_NAME: String = "sbob.graalvm.profileName"
        internal const val PROP_DEPENDENCY_JARS: String = "sbob.graalvm.dependencyJars"
        internal const val PROP_WAIVERS_FILE: String = "sbob.graalvm.waiversFile"
        internal const val PROP_REFERENCE_DATE: String = "sbob.graalvm.referenceDate"
        private const val MAX_WAIVERS_BYTES: Long = 16L * 1024L * 1024L

        /** Writes all 6 SBoB artifacts (`META-INF/sbob/`) deterministically into [outputRoot]. */
        public fun emitArtifacts(
            result: GeneratorResult,
            outputRoot: Path,
        ): List<Path> = SbobArtifactWriter.emitArtifacts(result, outputRoot)
    }
}
