package io.mazewall.sbob.graalvm

import com.oracle.svm.hosted.FeatureImpl
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.ExplodedAotUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import org.graalvm.nativeimage.hosted.Feature
import java.io.File
import java.nio.file.Path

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
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "SbobNativeImageFeature requires SubstrateVM AfterAnalysisAccessImpl when '$PROP_OUTPUT_DIR' is configured",
            )
        }
        val outputDir = Path.of(outputDirRaw)
        val classesDirsRaw =
            System.getProperty(PROP_CLASSES_DIRS)?.takeIf { it.isNotBlank() }
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Property '$PROP_CLASSES_DIRS' is required when '$PROP_OUTPUT_DIR' is configured",
                )
        val classpathUniverse = openPreNativeUniverse(classesDirsRaw)
        val snapshot = PointsToUniverseExtractor.fromAnalysisUniverse(access.universe, classpathUniverse)
        val binaryPath = System.getProperty(PROP_NATIVE_BINARY_PATH)
        val profileName = System.getProperty(PROP_PROFILE_NAME)
        val result =
            PointsToUniverseExtractor.generateResult(
                classpathUniverse = classpathUniverse,
                snapshot = snapshot,
                options =
                    GeneratorOptions(
                        packagingLayout = PackagingLayout.NATIVE_BINARY,
                        nativeBinaryPath = binaryPath,
                        profileName = profileName,
                    ),
            )
        val _ = SbobArtifactWriter.emitArtifacts(result, outputDir)
    }

    private fun openPreNativeUniverse(classesDirsRaw: String): ClasspathUniverse {
        val classDirs = classesDirsRaw.split(File.pathSeparator).filter { it.isNotBlank() }.map { Path.of(it) }
        if (classDirs.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Property '$PROP_CLASSES_DIRS' must contain at least one directory path",
            )
        }
        val entryClass =
            (System.getProperty(PROP_ENTRY_CLASS) ?: System.getProperty(PROP_START_CLASS))?.takeIf { it.isNotBlank() }
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Property '$PROP_ENTRY_CLASS' is required when '$PROP_CLASSES_DIRS' is configured",
                )
        return ExplodedAotUniverse.openPreNativeClasspath(
            classesDirs = classDirs,
            dependencyJars = emptyList(),
            entryClass = entryClass,
        )
    }

    public companion object {
        public const val PROP_OUTPUT_DIR: String = "sbob.graalvm.outputDir"
        public const val PROP_CLASSES_DIRS: String = "sbob.graalvm.classesDirs"
        public const val PROP_NATIVE_BINARY_PATH: String = "sbob.graalvm.binaryPath"
        public const val PROP_ENTRY_CLASS: String = "sbob.graalvm.entryClass"
        public const val PROP_START_CLASS: String = "sbob.graalvm.startClass"
        public const val PROP_PROFILE_NAME: String = "sbob.graalvm.profileName"

        /** Writes all 6 SBoB artifacts (`META-INF/sbob/`) deterministically into [outputRoot]. */
        public fun emitArtifacts(
            result: GeneratorResult,
            outputRoot: Path,
        ): List<Path> = SbobArtifactWriter.emitArtifacts(result, outputRoot)
    }
}
