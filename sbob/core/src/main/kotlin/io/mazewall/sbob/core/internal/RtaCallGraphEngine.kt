package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.CallGraphView
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Stage 3 Two-Pass Rapid Type Analysis (RTA) engine built on OpenJDK 25 `java.lang.classfile`.
 */
internal object RtaCallGraphEngine {
    enum class EscapeType {
        DYNAMIC_CLASS_FOR_NAME,
        DYNAMIC_METHOD_HANDLE_LOOKUP,
        DYNAMIC_DEFINE_CLASS,
        UNSAFE_JACKSON_TYPING,
        FFI_DOWNCALL,
        UNMODELED_NATIVE,
    }

    data class EscapeFinding(
        val type: EscapeType,
        val caller: MethodSignature,
        val detail: String,
        val isApplicationCode: Boolean = true,
        val targetsJdkSinkClass: Boolean = false,
    )

    data class AnalysisOutcome(
        val callGraph: RtaCallGraphView,
        val phaseAEffects: Set<JvmEffect>,
        val phaseBEffects: Set<JvmEffect>,
        val escapeFindings: List<EscapeFinding>,
        val classHierarchy: HierarchyIndex,
        val phaseBMethodEffects: Map<MethodSignature, Set<JvmEffect>> = emptyMap(),
        val phaseBWitnessParents: Map<MethodSignature, MethodSignature?> = emptyMap(),
        val phaseASinkSites: List<RawSinkSite> = emptyList(),
        val phaseBSinkSites: List<RawSinkSite> = emptyList(),
        val appToLibraryEdges: List<AppLibraryBoundaryEdge> = emptyList(),
    )

    data class RtaCallGraphView(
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
        /** Visited non-JDK `ACC_NATIVE` methods across Pass A and Pass B. */
        val nativeMethods: Set<MethodSignature> = emptySet(),
    ) : CallGraphView {
        override fun methodEffects(method: MethodSignature): Set<JvmEffect> = methodEffectsMap[method].orEmpty()

        override fun witnessPath(targetMethod: MethodSignature): List<String> {
            val chain = mutableListOf<String>()
            var current: MethodSignature? = targetMethod
            val visited = HashSet<MethodSignature>()
            while (current != null && visited.add(current)) {
                chain.add(current.toString())
                current = witnessParents[current]
            }
            return chain.asReversed()
        }
    }

    fun analyze(
        universe: ClasspathUniverse,
        jdkIndex: JdkRuntimeIndex,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
    ): AnalysisOutcome {
        val hierarchy = HierarchyIndex(universe, jdkIndex)
        val syntheticReflectiveEdges = UniversalEntrypointExtractor.buildSyntheticReflectionMap(appGraph, waivers)
        val jniUpcallTypes = reachability.jniTypes.filter { hierarchy.modelOf(it) != null }.toSortedSet()
        val seeds =
            RtaPassSeeds(
                instantiated =
                    (appGraph.serviceProviderClasses + jniUpcallTypes + logging.referencedClassesInternal)
                        .filter { hierarchy.modelOf(it) != null }
                        .toSortedSet(),
                rootClasses = jniUpcallTypes,
            )
        val ctx =
            RtaPassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = syntheticReflectiveEdges,
                waivers = waivers,
                seeds = seeds,
                appClasses = universe.appClassNames,
                librarySummaries = librarySummaries,
                isolatedBuildToolClassPrefixes = appGraph.isolatedBuildToolClassPrefixes,
                exemptReflectiveBootstrapOwners = appGraph.exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers = appGraph.reflectiveLookupWrappers,
            )

        val phaseARoots = UniversalEntrypointExtractor.collectPhaseARoots(appGraph, logging, hierarchy)
        val passA =
            RtaPassRunner(
                ctx,
                initialInstantiated = appGraph.phaseAInstantiatedClasses,
                steadyStateNativeOnly = false,
            ).run(phaseARoots)

        val phase0SplitClasses =
            JniLibraryCatalog
                .collectPhase0PreInitClasses(passA.reachableClasses, passA.nativeMethods, waivers, splitOnly = true)
                .filter { hierarchy.modelOf(it) != null }
                .toSet()
        val phase0ClinitSkipClasses =
            JniLibraryCatalog.phase0ClinitPreInitClasses
                .filter { it in passA.reachableClasses && hierarchy.modelOf(it) != null }
                .toSet()
        val phaseBRoots = UniversalEntrypointExtractor.collectPhaseBRoots(appGraph, phaseARoots)
        val passB =
            RtaPassRunner(
                ctx,
                initialInstantiated = passA.instantiatedTypes,
                steadyStateNativeOnly = true,
                phase0SkipClasses = phase0SplitClasses,
                phase0ClinitSkipClasses = phase0ClinitSkipClasses,
            ).run(phaseBRoots)

        val phaseAEffects = passA.effects.toMutableSet()
        val phaseBEffects = passB.effects.toMutableSet()
        phaseAEffects.addAll(appGraph.additionalEffects)
        phaseBEffects.addAll(appGraph.additionalEffects)
        phaseBEffects.addAll(JniLibraryCatalog.collectNettySteadyStateEffects(passA.reachableClasses, phaseAEffects, hierarchy))
        if (logging.usesFileAppender) {
            phaseAEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            phaseBEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
        val nativeMethods = (passA.nativeMethods + passB.nativeMethods).toSortedSet()
        val preInit =
            JniLibraryCatalog
                .collectPhase0PreInitClasses(passA.reachableClasses, nativeMethods, waivers)
                .filter { hierarchy.modelOf(it) != null }
                .toSortedSet()
        val view =
            RtaCallGraphView(
                reachableClasses = passA.reachableClasses,
                phaseAMethods = passA.visitedMethods,
                phaseBMethods = passB.visitedMethods,
                callEdges = passA.callEdges,
                instantiatedTypes = passA.instantiatedTypes,
                dynamicProxyTuples =
                    passA.proxyTuples +
                        ClassStructureTypeExtractor.collectAnnotationProxyTuples(
                            passA.reachableClasses,
                            hierarchy,
                            appGraph.synthesizedAnnotationInterfaces,
                        ),
                lambdaHostClasses = passA.lambdaHosts,
                phase0PreInitClasses = preInit,
                methodEffectsMap = passA.methodEffects,
                witnessParents = passA.witnessParents,
                nativeMethods = nativeMethods,
            )
        return AnalysisOutcome(
            callGraph = view,
            phaseAEffects = phaseAEffects,
            phaseBEffects = phaseBEffects,
            escapeFindings = (passA.escapeFindings + passB.escapeFindings).distinct(),
            classHierarchy = hierarchy,
            phaseBMethodEffects = passB.methodEffects,
            phaseBWitnessParents = passB.witnessParents,
            phaseASinkSites = passA.rawSinkSites,
            phaseBSinkSites = passB.rawSinkSites,
            appToLibraryEdges = passA.appToLibraryEdges,
        )
    }

    /** Computes bean-scoped local RTA reachable effects starting from a single enclave [entrypoint]. */
    fun sliceLocalSubgraph(
        entrypoint: MethodSignature,
        hierarchy: HierarchyIndex,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        processInstantiated: Set<String>,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
        syntheticEdges: Map<MethodSignature, List<String>> = emptyMap(),
        frameworkHooks: FrameworkAnalyzerHooks = FrameworkAnalyzerHooks.EMPTY,
    ): Set<JvmEffect> =
        sliceLocalSubgraphDetailed(
            entrypoint = entrypoint,
            hierarchy = hierarchy,
            jdkIndex = jdkIndex,
            reachability = reachability,
            processInstantiated = processInstantiated,
            waivers = waivers,
            librarySummaries = librarySummaries,
            syntheticEdges = syntheticEdges,
            frameworkHooks = frameworkHooks,
        ).effects

    /**
     * Computes an O(V) local subgraph slice returning spanning-tree [LocalSliceOutcome.witnessParents]
     * and recorded [LocalSliceOutcome.rawSinkSites] without materializing full `callEdges`.
     */
    fun sliceLocalSubgraphDetailed(
        entrypoint: MethodSignature,
        hierarchy: HierarchyIndex,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        processInstantiated: Set<String>,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
        syntheticEdges: Map<MethodSignature, List<String>> = emptyMap(),
        frameworkHooks: FrameworkAnalyzerHooks = FrameworkAnalyzerHooks.EMPTY,
    ): LocalSliceOutcome {
        val ctx =
            RtaPassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = syntheticEdges,
                waivers = waivers,
                seeds = RtaPassSeeds.NONE,
                appClasses = emptySet(),
                librarySummaries = librarySummaries,
                isolatedBuildToolClassPrefixes = frameworkHooks.isolatedBuildToolClassPrefixes,
                exemptReflectiveBootstrapOwners = frameworkHooks.exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers = frameworkHooks.reflectiveLookupWrappers,
            )
        val out =
            RtaPassRunner(
                ctx,
                initialInstantiated = processInstantiated,
                steadyStateNativeOnly = true,
                readOnlySummaries = true,
                recordWitnessParents = true,
            ).run(setOf(entrypoint))
        return LocalSliceOutcome(out.effects, out.witnessParents, out.rawSinkSites)
    }
}
