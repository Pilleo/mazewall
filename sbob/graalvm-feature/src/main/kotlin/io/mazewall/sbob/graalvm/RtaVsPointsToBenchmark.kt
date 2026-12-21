package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Empirical precision and soundness comparison between Path A (`:sbob:core` static RTA)
 * and Path B (GraalVM `Feature.afterAnalysis` context-sensitive points-to analysis).
 */
@Serializable
public data class BenchmarkReport(
    public val artifactName: String,
    public val rtaReachableClasses: Int,
    public val pointsToReachableClasses: Int,
    public val prunedClassesByPointsTo: List<String>,
    public val rtaPhaseAMethods: Int,
    public val pointsToInvokedMethods: Int,
    public val rtaEffects: Set<JvmEffect>,
    public val pointsToEffects: Set<JvmEffect>,
    public val missingInRtaEffects: Set<JvmEffect>,
    public val prunedEffectsByPointsTo: Set<JvmEffect>,
    public val isSound: Boolean,
) {
    /** Renders a deterministic JSON report for CI artifacts or `sbob benchmark-graalvm`. */
    public fun toJson(): String = prettyJson.encodeToString(this) + "\n"

    internal companion object {
        private val prettyJson: Json = Json {
            prettyPrint = true
            encodeDefaults = true
        }
    }
}

/**
 * Evaluates the soundness invariant `Effects(Path B) <= Effects(Path A)` and measures
 * RTA over-approximation against GraalVM points-to analysis.
 */
public object RtaVsPointsToBenchmark {
    /**
     * Runs Path A static RTA on [universe] and compares against Path B [pointsToSnapshot].
     * When [enforceSoundness] is true, any effect in [pointsToSnapshot] missing from Path A throws.
     */
    public fun compare(
        universe: ClasspathUniverse,
        pointsToSnapshot: PointsToGraphSnapshot,
        options: GeneratorOptions = GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY),
        enforceSoundness: Boolean = true,
    ): BenchmarkReport {
        val rtaResult =
            SbobGenerator.analyze(
                universe,
                options.copy(packagingLayout = PackagingLayout.NATIVE_BINARY),
            )
        return compare(
            artifactName = universe.jarName,
            rtaResult = rtaResult,
            pointsToSnapshot = pointsToSnapshot,
            enforceSoundness = enforceSoundness,
        )
    }

    /**
     * Compares an already-computed Path A [rtaResult] against Path B [pointsToSnapshot] without re-running RTA.
     * When [enforceSoundness] is true, any effect in [pointsToSnapshot] missing from Path A throws.
     */
    public fun compare(
        artifactName: String,
        rtaResult: GeneratorResult,
        pointsToSnapshot: PointsToGraphSnapshot,
        enforceSoundness: Boolean = true,
    ): BenchmarkReport {
        val rtaEffects = rtaResult.processEffects
        val pointsToEffects = pointsToSnapshot.processEffects
        val missingInRta = (pointsToEffects - rtaEffects).toSortedSet()
        val prunedEffects = (rtaEffects - pointsToEffects).toSortedSet()
        val prunedClasses = (rtaResult.callGraph.reachableClasses - pointsToSnapshot.reachableClasses).sorted()
        val isSound = missingInRta.isEmpty()

        val report =
            BenchmarkReport(
                artifactName = artifactName,
                rtaReachableClasses = rtaResult.callGraph.reachableClasses.size,
                pointsToReachableClasses = pointsToSnapshot.reachableClasses.size,
                prunedClassesByPointsTo = prunedClasses,
                rtaPhaseAMethods = rtaResult.callGraph.phaseAMethods.size,
                pointsToInvokedMethods = pointsToSnapshot.phaseAMethods.size,
                rtaEffects = rtaEffects,
                pointsToEffects = pointsToEffects,
                missingInRtaEffects = missingInRta,
                prunedEffectsByPointsTo = prunedEffects,
                isSound = isSound,
            )
        if (enforceSoundness && !isSound) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Path A RTA unsoundness detected: Path B reached effects $missingInRta absent in Path A",
            )
        }
        return report
    }
}
