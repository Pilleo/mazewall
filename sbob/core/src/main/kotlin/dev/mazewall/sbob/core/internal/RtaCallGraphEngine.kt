package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.CallGraphView
import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobWaivers

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Stage 3 Two-Pass Rapid Type Analysis (RTA) engine built on OpenJDK 25 `java.lang.classfile`.
 */
internal object RtaCallGraphEngine {
    enum class EscapeType {
        DYNAMIC_CLASS_FOR_NAME,
        DYNAMIC_METHOD_HANDLE_LOOKUP,
        DYNAMIC_DEFINE_CLASS,
        DYNAMIC_EVAL_OR_JNDI,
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
        val phase0SplitClasses: Set<String> = emptySet(),
        val phase0ClinitSkipClasses: Set<String> = emptySet(),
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
        val witnessParentLines: Map<MethodSignature, Int?> = emptyMap(),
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

        /**
         * Returns per-hop `SourceFile:line` (or `SourceFile` / `null`) locations aligned 1:1 with
         * [witnessPath] for [targetMethod]. Leaf hops emit only the validated `SourceFile` basename.
         */
        internal fun witnessHopLocations(
            targetMethod: MethodSignature,
            hierarchy: HierarchyIndex,
        ): List<String?> {
            val hops = mutableListOf<MethodSignature>()
            var current: MethodSignature? = targetMethod
            val visited = HashSet<MethodSignature>()
            while (current != null && visited.add(current)) {
                hops.add(current)
                current = witnessParents[current]
            }
            val ordered = hops.asReversed()
            return ordered.mapIndexed { idx, hop ->
                val sourceFile = hierarchy.sourceFileOf(hop.owner)
                if (sourceFile == null) {
                    null
                } else if (idx < ordered.lastIndex) {
                    val callLine = witnessParentLines[ordered[idx + 1]]?.takeIf { it > 0 }
                    if (callLine != null) "$sourceFile:$callLine" else sourceFile
                } else {
                    sourceFile
                }
            }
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
        resilienceScanner: ResilienceBytecodeScanner? = null,
    ): AnalysisOutcome {
        val snapshot = universe as? SnapshotUniverse
        val hierarchy = HierarchyIndex(universe, jdkIndex)
        val syntheticReflectiveEdges = UniversalEntrypointExtractor.buildSyntheticReflectionMap(appGraph, waivers)
        val jniUpcallTypes = reachability.jniTypes.filter { hierarchy.hasClass(it) }.toSortedSet()
        val seeds =
            RtaPassSeeds(
                instantiated =
                    (appGraph.serviceProviderClasses + jniUpcallTypes + logging.referencedClassesInternal)
                        .filter { hierarchy.hasClass(it) }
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
                classToLibraryJar = snapshot?.classToLibraryJar.orEmpty(),
                libraryOriginsByJar = snapshot?.libraryOriginsByJar.orEmpty(),
                resilienceScanner = resilienceScanner,
            )

        val phaseARoots = UniversalEntrypointExtractor.collectPhaseARoots(appGraph, logging, hierarchy)
        resilienceScanner?.reset()
        val passA =
            RtaPassRunner(
                ctx,
                initialInstantiated = appGraph.phaseAInstantiatedClasses,
                steadyStateNativeOnly = false,
            ).run(phaseARoots)

        val appClasses = universe.appClassNames
        val classToLibraryJar = snapshot?.classToLibraryJar.orEmpty()
        val phase0SplitClasses =
            JniLibraryCatalog
                .collectPhase0PreInitClasses(passA.reachableClasses, passA.nativeMethods, waivers, splitOnly = true, appClasses, classToLibraryJar)
                .filter { hierarchy.hasClass(it) }
                .toSet()
        val phase0ClinitSkipClasses =
            JniLibraryCatalog
                .collectPhase0ClinitPreInitClasses(passA.reachableClasses, appClasses, classToLibraryJar)
                .filter { hierarchy.hasClass(it) }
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
        phaseBEffects.addAll(
            JniLibraryCatalog.collectNettySteadyStateEffects(
                passA.reachableClasses,
                phaseAEffects,
                hierarchy,
                librarySummaries,
                appClasses,
                classToLibraryJar,
            ),
        )
        phaseAEffects.addAll(logging.detectedEffects)
        phaseBEffects.addAll(logging.detectedEffects)
        val nativeMethods = (passA.nativeMethods + passB.nativeMethods).toSortedSet()
        val preInit =
            JniLibraryCatalog
                .collectPhase0PreInitClasses(passA.reachableClasses, nativeMethods, waivers, splitOnly = false, appClasses, classToLibraryJar)
                .filter { hierarchy.hasClass(it) }
                .toSortedSet()
        val view = buildRtaCallGraphView(passA, passB, nativeMethods, preInit, appGraph, hierarchy)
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
            phase0SplitClasses = phase0SplitClasses,
            phase0ClinitSkipClasses = phase0ClinitSkipClasses,
        )
    }

    private fun buildRtaCallGraphView(
        passA: RtaPassOutput,
        passB: RtaPassOutput,
        nativeMethods: Set<MethodSignature>,
        preInit: Set<String>,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        hierarchy: HierarchyIndex,
    ): RtaCallGraphView =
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
            witnessParentLines = passA.witnessParentLines,
        )

    data class SliceOptions(
        val phase0SkipClasses: Set<String> = emptySet(),
        val phase0ClinitSkipClasses: Set<String> = emptySet(),
        val recordLocalCallEdges: Boolean = false,
        val dispatchRootVirtually: Boolean = false,
        val appClasses: Set<String> = emptySet(),
        val classToLibraryJar: Map<String, String> = emptyMap(),
        val libraryOriginsByJar: Map<String, dev.mazewall.sbob.core.LibraryJarOrigin> = emptyMap(),
        val excludeRootDispatchOwners: Set<String> = emptySet(),
    )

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
        options: SliceOptions = SliceOptions(),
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
            options = options,
        ).effects

    /**
     * Computes a local subgraph slice returning spanning-tree [LocalSliceOutcome.witnessParents],
     * recorded [LocalSliceOutcome.rawSinkSites], and optionally full local `callEdges` and method details.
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
        options: SliceOptions = SliceOptions(),
    ): LocalSliceOutcome {
        val ctx =
            RtaPassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = syntheticEdges,
                waivers = waivers,
                seeds = RtaPassSeeds.NONE,
                appClasses = options.appClasses,
                librarySummaries = librarySummaries,
                isolatedBuildToolClassPrefixes = frameworkHooks.isolatedBuildToolClassPrefixes,
                exemptReflectiveBootstrapOwners = frameworkHooks.exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers = frameworkHooks.reflectiveLookupWrappers,
                classToLibraryJar = options.classToLibraryJar,
                libraryOriginsByJar = options.libraryOriginsByJar,
            )
        val out =
            RtaPassRunner(
                ctx,
                initialInstantiated = processInstantiated,
                steadyStateNativeOnly = true,
                phase0SkipClasses = options.phase0SkipClasses,
                phase0ClinitSkipClasses = options.phase0ClinitSkipClasses,
                readOnlySummaries = true,
                recordWitnessParents = true,
                recordGraphDetails = options.recordLocalCallEdges,
                dispatchRootVirtually = options.dispatchRootVirtually,
                excludeRootDispatchOwners = options.excludeRootDispatchOwners,
            ).run(setOf(entrypoint))
        return LocalSliceOutcome(
            effects = out.effects,
            witnessParents = out.witnessParents,
            rawSinkSites = out.rawSinkSites,
            visitedMethods = out.visitedMethods,
            callEdges = out.callEdges,
            methodEffects = out.methodEffects,
            nativeMethods = out.nativeMethods,
            escapeFindings = out.escapeFindings,
        )
    }

    /** Runs one raw uncapped RTA pass with all built-in suppressions disabled (defaults to every declared method). */
    fun analyzeSinglePassRaw(
        universe: ClasspathUniverse,
        jdkIndex: JdkRuntimeIndex,
        sinkCatalog: SinkCatalogTable = SinkCatalog.DEFAULT,
        roots: Set<MethodSignature>? = null,
        initialInstantiated: Set<String> = universe.allClassNames,
        hierarchy: HierarchyIndex = HierarchyIndex(universe, jdkIndex, sinkCatalog),
        recordGraphDetails: Boolean = true,
        sortVisitedMethods: Boolean = true,
        callEdgeCalleeFilter: ((MethodSignature) -> Boolean)? = null,
    ): AnalysisOutcome {
        val ctx =
            RtaPassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = ReachabilityMetadataParser.ParsedMetadata.EMPTY,
                syntheticEdges = emptyMap(),
                waivers = SbobWaivers(),
                seeds = RtaPassSeeds.NONE,
                appClasses = universe.allClassNames,
                librarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
                disableBuiltinSuppressions = true,
                sinkCatalog = sinkCatalog,
                callEdgeCalleeFilter = callEdgeCalleeFilter,
            )
        val runner =
            RtaPassRunner(
                ctx = ctx,
                initialInstantiated = initialInstantiated,
                steadyStateNativeOnly = false,
                recordWitnessParents = true,
                recordGraphDetails = recordGraphDetails,
            )
        val passOutput =
            if (roots != null) {
                runner.run(roots)
            } else {
                runner.runClasses(universe.allClassNames, sortVisitedMethods = sortVisitedMethods)
            }
        val view =
            RtaCallGraphView(
                reachableClasses = passOutput.reachableClasses,
                phaseAMethods = passOutput.visitedMethods,
                phaseBMethods = passOutput.visitedMethods,
                callEdges = passOutput.callEdges,
                instantiatedTypes = passOutput.instantiatedTypes,
                dynamicProxyTuples = passOutput.proxyTuples,
                lambdaHostClasses = passOutput.lambdaHosts,
                phase0PreInitClasses = emptySet(),
                methodEffectsMap = passOutput.methodEffects,
                witnessParents = passOutput.witnessParents,
                nativeMethods = passOutput.nativeMethods,
                witnessParentLines = passOutput.witnessParentLines,
            )
        return AnalysisOutcome(
            callGraph = view,
            phaseAEffects = passOutput.effects,
            phaseBEffects = passOutput.effects,
            escapeFindings = passOutput.escapeFindings.distinct(),
            classHierarchy = hierarchy,
            phaseBMethodEffects = passOutput.methodEffects,
            phaseBWitnessParents = passOutput.witnessParents,
            phaseASinkSites = passOutput.rawSinkSites,
            phaseBSinkSites = passOutput.rawSinkSites,
            appToLibraryEdges = passOutput.appToLibraryEdges,
        )
    }

    /**
     * Runs a sound `<clinit>()V`-only raw RTA pass starting with zero pre-instantiated types so
     * virtual/interface calls only dispatch to classes actually instantiated during static init.
     */
    fun analyzeClinitRaw(
        hierarchy: HierarchyIndex,
        universe: ClasspathUniverse,
        jdkIndex: JdkRuntimeIndex,
        recordGraphDetails: Boolean = true,
        callEdgeCalleeFilter: ((MethodSignature) -> Boolean)? = null,
    ): RtaPassOutput? {
        val clinitRoots = sortedSetOf<MethodSignature>()
        for (cls in universe.allClassNames) {
            if (hierarchy.hasMethod(cls, "<clinit>", "()V")) {
                clinitRoots.add(MethodSignature(cls, "<clinit>", "()V"))
            }
        }
        if (clinitRoots.isEmpty()) return null
        val ctx =
            RtaPassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = ReachabilityMetadataParser.ParsedMetadata.EMPTY,
                syntheticEdges = emptyMap(),
                waivers = SbobWaivers(),
                seeds = RtaPassSeeds.NONE,
                appClasses = universe.allClassNames,
                librarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
                disableBuiltinSuppressions = true,
                sinkCatalog = hierarchy.sinkCatalog,
                callEdgeCalleeFilter = callEdgeCalleeFilter,
            )
        return RtaPassRunner(
            ctx = ctx,
            initialInstantiated = emptySet(),
            steadyStateNativeOnly = false,
            recordWitnessParents = true,
            recordGraphDetails = recordGraphDetails,
        ).run(clinitRoots)
    }
}
