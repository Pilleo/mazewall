package io.mazewall.sbob.graalvm

import com.oracle.svm.hosted.FeatureImpl
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.ExplodedAotUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import org.graalvm.nativeimage.hosted.Feature
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * GraalVM `native-image` Path B hosted [Feature] capturing post-points-to reachability
 * during `afterAnalysis` and emitting sealed `META-INF/sbob/` native SBoB artifacts.
 */
public class SbobNativeImageFeature : Feature {
    /** Reads SubstrateVM `AnalysisUniverse` on `AfterAnalysisAccessImpl` and emits SBoB artifacts if configured. */
    public override fun afterAnalysis(access: Feature.AfterAnalysisAccess) {
        if (access !is FeatureImpl.AfterAnalysisAccessImpl) {
            return
        }
        val outputDirRaw = System.getProperty(PROP_OUTPUT_DIR)?.takeIf { it.isNotBlank() } ?: return
        val outputDir = Path.of(outputDirRaw)
        val classesDirsRaw = System.getProperty(PROP_CLASSES_DIRS)?.takeIf { it.isNotBlank() }
        val classpathUniverse =
            if (classesDirsRaw != null) {
                openPreNativeUniverse(classesDirsRaw)
            } else {
                null
            }
        val snapshot = PointsToUniverseExtractor.fromAnalysisUniverse(access.universe, classpathUniverse)
        if (classpathUniverse != null) {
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
            SbobArtifactWriter.emitArtifacts(result, outputDir)
        } else {
            val metaInfDir = outputDir.resolve(SbobSealManifest.SBOB_PREFIX.removeSuffix("/"))
            Files.createDirectories(metaInfDir)
            val allowContent = snapshot.reachableClasses.sorted().joinToString("\n", postfix = "\n")
            Files.writeString(metaInfDir.resolve("sbob-classes.allow"), allowContent, StandardCharsets.UTF_8)
        }
    }

    private fun openPreNativeUniverse(classesDirsRaw: String): ClasspathUniverse {
        val classDirs = classesDirsRaw.split(File.pathSeparator).filter { it.isNotBlank() }.map { Path.of(it) }
        val startClass =
            System.getProperty(PROP_START_CLASS)?.takeIf { it.isNotBlank() }
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Property '$PROP_START_CLASS' is required when '$PROP_CLASSES_DIRS' is configured",
                )
        return ExplodedAotUniverse.openPreNativeClasspath(
            classesDirs = classDirs,
            dependencyJars = emptyList(),
            startClass = startClass,
        )
    }

    public companion object {
        public const val PROP_OUTPUT_DIR: String = "sbob.graalvm.outputDir"
        public const val PROP_CLASSES_DIRS: String = "sbob.graalvm.classesDirs"
        public const val PROP_NATIVE_BINARY_PATH: String = "sbob.graalvm.binaryPath"
        public const val PROP_START_CLASS: String = "sbob.graalvm.startClass"
        public const val PROP_PROFILE_NAME: String = "sbob.graalvm.profileName"

        /** Writes all 6 SBoB artifacts (`META-INF/sbob/`) deterministically into [outputRoot]. */
        public fun emitArtifacts(
            result: GeneratorResult,
            outputRoot: Path,
        ): List<Path> = SbobArtifactWriter.emitArtifacts(result, outputRoot)
    }
}
