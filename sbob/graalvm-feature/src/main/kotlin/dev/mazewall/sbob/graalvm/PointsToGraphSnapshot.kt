package dev.mazewall.sbob.graalvm

import com.oracle.graal.pointsto.meta.AnalysisUniverse
import dev.mazewall.sbob.core.CallGraphView
import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.GeneratorResult
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.ClassModel
import java.time.LocalDate

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Method-level input record for constructing a [PointsToGraphSnapshot] outside or inside
 * a hosted GraalVM `native-image` `Feature.afterAnalysis` callback.
 */
public data class PointsToMethodNode(
    public val signature: MethodSignature,
    public val callers: Set<MethodSignature> = emptySet(),
    public val isNative: Boolean = false,
    public val isReachable: Boolean = true,
    public val directCalleeEffects: Set<JvmEffect> = emptySet(),
)

/**
 * Serializable/test-friendly representation of GraalVM SubstrateVM's points-to analysis universe.
 */
public data class PointsToUniverseData(
    public val instantiatedTypes: Set<String>,
    public val reachableClasses: Set<String>,
    public val invokedMethods: List<PointsToMethodNode>,
    public val steadyStateEntrypoints: Set<MethodSignature> = emptySet(),
    public val dynamicProxyTuples: Set<List<String>> = emptySet(),
    public val lambdaHostClasses: Set<String> = emptySet(),
)

/**
 * Points-to precision snapshot adapting GraalVM SubstrateVM `AnalysisUniverse` onto `:sbob:core`'s
 * shared [CallGraphView] interface for Path B generation and RTA benchmarking.
 */
public class PointsToGraphSnapshot(
    override val reachableClasses: Set<String>,
    override val phaseAMethods: Set<MethodSignature>,
    override val phaseBMethods: Set<MethodSignature>,
    override val callEdges: Map<MethodSignature, Set<MethodSignature>>,
    override val instantiatedTypes: Set<String>,
    override val dynamicProxyTuples: Set<List<String>>,
    override val lambdaHostClasses: Set<String>,
    override val phase0PreInitClasses: Set<String>,
    private val methodEffectsMap: Map<MethodSignature, Set<JvmEffect>>,
    private val witnessParents: Map<MethodSignature, MethodSignature?>,
) : CallGraphView {
    private class State(
        val snapshot: PointsToGraphSnapshot,
        val appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
    )

    private constructor(state: State) : this(
        reachableClasses = state.snapshot.reachableClasses,
        phaseAMethods = state.snapshot.phaseAMethods,
        phaseBMethods = state.snapshot.phaseBMethods,
        callEdges = state.snapshot.callEdges,
        instantiatedTypes = state.snapshot.instantiatedTypes,
        dynamicProxyTuples = state.snapshot.dynamicProxyTuples,
        lambdaHostClasses = state.snapshot.lambdaHostClasses,
        phase0PreInitClasses = state.snapshot.phase0PreInitClasses,
        methodEffectsMap = state.snapshot.methodEffectsMap,
        witnessParents = state.snapshot.witnessParents,
    ) {
        appliedWaivers = state.appliedWaivers
    }

    internal var appliedWaivers: List<SbobJvmProfile.AppliedWaiver> = emptyList()
        private set

    internal companion object {
        internal fun createWithWaivers(
            snapshot: PointsToGraphSnapshot,
            appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
        ): PointsToGraphSnapshot = PointsToGraphSnapshot(State(snapshot, appliedWaivers))
    }

    /** Direct OS-facing [JvmEffect]s triggered by calling [method]. */
    public override fun methodEffects(method: MethodSignature): Set<JvmEffect> = methodEffectsMap[method].orEmpty()

    /** Shortest deterministic BFS call-chain witness to [targetMethod]. */
    public override fun witnessPath(targetMethod: MethodSignature): List<String> {
        val chain = mutableListOf<String>()
        var current: MethodSignature? = targetMethod
        val seen = HashSet<MethodSignature>()
        while (current != null && seen.add(current)) {
            chain.add(current.toString())
            current = witnessParents[current]
        }
        return chain.asReversed()
    }

    /** Union of all [JvmEffect]s across every invoked method in [phaseAMethods]. */
    public val processEffects: Set<JvmEffect>
        get() = phaseAMethods.flatMapTo(sortedSetOf()) { methodEffects(it) }

    /** Union of all [JvmEffect]s across [phaseBMethods] (or process effects when no Phase B roots exist). */
    public val steadyStateEffects: Set<JvmEffect>
        get() =
            if (phaseBMethods.isEmpty()) {
                processEffects
            } else {
                phaseBMethods.flatMapTo(sortedSetOf()) { methodEffects(it) }
            }
}

/**
 * Extracts [PointsToGraphSnapshot] and native [GeneratorResult] artifacts from GraalVM 25
 * `AnalysisUniverse` (`Feature.afterAnalysis`) or explicit [PointsToUniverseData].
 */
public object PointsToUniverseExtractor {
    /** Extracts a [PointsToGraphSnapshot] directly from a live SubstrateVM [AnalysisUniverse]. */
    public fun fromAnalysisUniverse(
        universe: AnalysisUniverse,
        classpathUniverse: ClasspathUniverse? = null,
        waivers: SbobWaivers = SbobWaivers(),
    ): PointsToGraphSnapshot =
        fromAnalysisUniverseWithOptions(
            universe = universe,
            classpathUniverse = classpathUniverse,
            waivers = waivers,
            referenceDate = null,
        )

    internal fun fromAnalysisUniverseWithOptions(
        universe: AnalysisUniverse,
        classpathUniverse: ClasspathUniverse? = null,
        waivers: SbobWaivers = SbobWaivers(),
        referenceDate: LocalDate? = null,
    ): PointsToGraphSnapshot =
        fromUniverseDataWithReferenceDate(
            data = AnalysisUniverseAdapter.convert(universe),
            classpathUniverse = classpathUniverse,
            waivers = waivers,
            referenceDate = referenceDate,
        )

    /** Resolves effects, call edges, and witness parents from [data] under fail-closed checks. */
    public fun fromUniverseData(
        data: PointsToUniverseData,
        classpathUniverse: ClasspathUniverse? = null,
        waivers: SbobWaivers = SbobWaivers(),
    ): PointsToGraphSnapshot =
        fromUniverseDataWithReferenceDate(
            data = data,
            classpathUniverse = classpathUniverse,
            waivers = waivers,
            referenceDate = null,
        )

    internal fun fromUniverseDataWithReferenceDate(
        data: PointsToUniverseData,
        classpathUniverse: ClasspathUniverse? = null,
        waivers: SbobWaivers = SbobWaivers(),
        referenceDate: LocalDate? = null,
    ): PointsToGraphSnapshot {
        val _ = GraalBytecodeSinkLookup.validateWaiverDates(waivers, referenceDate = referenceDate)
        val cache = HashMap<String, ClassModel>()
        val waiverRecorder = GraalBytecodeSinkLookup.AppliedWaiverRecorder()
        val reachableNodes = data.invokedMethods.filter { it.isReachable }
        val phaseA = reachableNodes.map { it.signature }.toSortedSet()
        val callEdges = linkedMapOf<MethodSignature, MutableSet<MethodSignature>>()
        val methodEffects = linkedMapOf<MethodSignature, MutableSet<JvmEffect>>()
        val hasAnyCaller = HashSet<MethodSignature>()

        for (node in reachableNodes) {
            if (node.callers.isNotEmpty()) {
                hasAnyCaller.add(node.signature)
            }
            for (caller in node.callers) {
                callEdges.computeIfAbsent(caller) { sortedSetOf() }.add(node.signature)
            }
            val bytecodeFx =
                GraalBytecodeSinkLookup.inspectInvokedMethod(
                    sig = node.signature,
                    isNative = node.isNative,
                    classModelCache = cache,
                    universe = classpathUniverse,
                    waivers = waivers,
                    waiverRecorder = waiverRecorder,
                )
            val combined = (bytecodeFx + node.directCalleeEffects).toSortedSet()
            if (combined.isNotEmpty()) {
                methodEffects.computeIfAbsent(node.signature) { sortedSetOf() }.addAll(combined)
            }
        }
        val roots = phaseA.filterTo(HashSet()) { it !in hasAnyCaller }

        val phaseB = AnalysisUniverseAdapter.computeReachableFrom(data.steadyStateEntrypoints, callEdges)
        val witnessParents = AnalysisUniverseAdapter.computeWitnessParents(roots, callEdges)
        val preInit = AnalysisUniverseAdapter.collectPhase0PreInitClasses(data.reachableClasses, waiverRecorder.matchedJniWaivers)

        val baseSnapshot =
            PointsToGraphSnapshot(
                reachableClasses = data.reachableClasses.toSortedSet(),
                phaseAMethods = phaseA,
                phaseBMethods = phaseB,
                callEdges = callEdges.mapValues { it.value.toSet() },
                instantiatedTypes = data.instantiatedTypes.toSortedSet(),
                dynamicProxyTuples = data.dynamicProxyTuples,
                lambdaHostClasses = data.lambdaHostClasses.toSortedSet(),
                phase0PreInitClasses = preInit,
                methodEffectsMap = methodEffects.mapValues { it.value.toSet() },
                witnessParents = witnessParents,
            )
        return PointsToGraphSnapshot.createWithWaivers(baseSnapshot, waiverRecorder.toAppliedWaivers())
    }

    /** Generates SBoB `0.4.0` companion profiles and manifests for a native [snapshot]. */
    public fun generateResult(
        classpathUniverse: ClasspathUniverse,
        snapshot: PointsToGraphSnapshot,
        options: GeneratorOptions = GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY),
        jdkVersion: String = Runtime.version().feature().toString(),
    ): GeneratorResult =
        NativeProfileGenerator.generateResult(
            classpathUniverse = classpathUniverse,
            snapshot = snapshot,
            options = options,
            jdkVersion = jdkVersion,
        )
}
