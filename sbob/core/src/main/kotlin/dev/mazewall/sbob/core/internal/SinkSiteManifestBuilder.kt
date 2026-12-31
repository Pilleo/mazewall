package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.AttributionRoot
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.CappedSinkSite
import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.GeneratorResult
import dev.mazewall.sbob.core.LibraryInternalSummary
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SinkReachabilityWindow
import dev.mazewall.sbob.core.SinkSite
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.StaticHoleArgument
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobWaivers
import dev.mazewall.sbob.schema.Sha256
import dev.mazewall.sbob.schema.TriggerType
import java.nio.charset.StandardCharsets
import java.util.TreeMap

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md

internal object SinkSiteManifestBuilder {
    private const val SITE_ID_HEX_LENGTH = 16

    private data class RootSpec(
        val id: String,
        val method: MethodSignature,
        val kind: AttributionRootKind,
    )

    fun build(
        universe: ClasspathUniverse,
        result: GeneratorResult,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
    ): SinkSiteManifest {
        val snapshot = universe as? SnapshotUniverse
        val classToJar = snapshot?.classToLibraryJar.orEmpty()
        val syntheticEdges = UniversalEntrypointExtractor.buildSyntheticReflectionMap(appGraph, waivers)
        val rootSpecs = collectRootSpecs(appGraph, outcome.callGraph.reachableClasses)

        val phaseBSiteKeys =
            outcome.phaseBSinkSites
                .filter { it.effectiveEffects.isNotEmpty() }
                .map { rawKey(it.caller, it.callee, it.bytecodeIndex, it.occurrenceOrdinal) }
                .toSet()

        val rootsAndMappings =
            computeAttributionRoots(
                rootSpecs = rootSpecs,
                outcome = outcome,
                jdkIndex = jdkIndex,
                reachability = reachability,
                waivers = waivers,
                librarySummaries = librarySummaries,
                syntheticEdges = syntheticEdges,
                appClasses = universe.appClassNames,
                appGraph = appGraph,
            )

        val allRawByKey = LinkedHashMap<String, RawSinkSite>()
        for (raw in outcome.phaseASinkSites) {
            if (raw.effectiveEffects.isNotEmpty()) {
                val key = rawKey(raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal)
                allRawByKey[key] = mergeRawSite(allRawByKey[key], raw)
            }
        }

        val cappedSites = collectCappedSites(outcome.phaseASinkSites + outcome.phaseBSinkSites, classToJar, librarySummaries)
        val assembled =
            assembleRawSites(
                allRawByKey = allRawByKey,
                phaseBSiteKeys = phaseBSiteKeys,
                appClasses = universe.appClassNames,
                classToJar = classToJar,
                librarySummaries = librarySummaries,
                rootsByRawKey = rootsAndMappings.rootsByRawKey,
                callGraph = outcome.callGraph,
                hierarchy = outcome.classHierarchy,
            )

        val boundarySites =
            buildBoundarySites(
                BoundaryBuildRequest(
                    edges = outcome.appToLibraryEdges,
                    callGraph = outcome.callGraph,
                    libEffectsByMethod = assembled.libEffectsByMethod,
                    libPhaseBEffectsByMethod = assembled.libPhaseBEffectsByMethod,
                    libOriginsByMethod = assembled.libOriginsByMethod,
                    rootsByAppCaller = rootsAndMappings.rootsByAppCaller,
                    phaseBMethods = outcome.callGraph.phaseBMethods,
                    classToJar = classToJar,
                    librarySummaries = librarySummaries,
                    syntheticGlueClasses = appGraph.syntheticGlueClasses,
                    hierarchy = outcome.classHierarchy,
                ),
            )
        recordBoundaryRoots(boundarySites, outcome.appToLibraryEdges, rootsAndMappings)

        val allSites =
            (assembled.appSites + boundarySites + assembled.libSites).sortedWith(
                compareBy({ it.tier.ordinal }, { it.callerMethod }, { it.bytecodeIndex }, { it.sinkCallee }),
            )
        val libSummaries = summarizeLibraryInternal(assembled.libSites, classToJar, librarySummaries)
        val attributionRoots = buildAttributionRoots(rootSpecs, rootsAndMappings)

        return SinkSiteManifest(
            jarName = universe.jarName,
            profileName = result.baseProfile.metadata.name,
            canonicalContentSha256 = result.canonicalContentSha256,
            sinkSites = allSites,
            attributionRoots = attributionRoots,
            libraryInternalSummaries = libSummaries,
            cappedSites = cappedSites,
        )
    }

    private data class AssembledSites(
        val appSites: List<SinkSite>,
        val libSites: List<SinkSite>,
        val libEffectsByMethod: Map<MethodSignature, Set<JvmEffect>>,
        val libPhaseBEffectsByMethod: Map<MethodSignature, Set<JvmEffect>>,
        val libOriginsByMethod: Map<MethodSignature, Set<SinkOriginKind>>,
    )

    private fun assembleRawSites(
        allRawByKey: Map<String, RawSinkSite>,
        phaseBSiteKeys: Set<String>,
        appClasses: Set<String>,
        classToJar: Map<String, String>,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        rootsByRawKey: Map<String, MutableSet<String>>,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        hierarchy: HierarchyIndex,
    ): AssembledSites {
        val appSites = mutableListOf<SinkSite>()
        val libSites = mutableListOf<SinkSite>()
        val libEffectsByMethod = HashMap<MethodSignature, MutableSet<JvmEffect>>()
        val libPhaseBEffectsByMethod = HashMap<MethodSignature, MutableSet<JvmEffect>>()
        val libOriginsByMethod = HashMap<MethodSignature, MutableSet<SinkOriginKind>>()
        for (raw in allRawByKey.values) {
            val rawSiteKey = rawKey(raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal)
            val tier = if (raw.caller.owner in appClasses) SinkSiteTier.APPLICATION else SinkSiteTier.LIBRARY_INTERNAL
            val jar = classToJar[raw.caller.owner]
            val rootsForSite = rootsByRawKey[rawSiteKey].orEmpty().sorted()
            val inPhaseB = rawSiteKey in phaseBSiteKeys
            val site =
                SinkSite(
                    id = siteId(tier, raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal),
                    tier = tier,
                    callerMethod = raw.caller.toString(),
                    sinkCallee = raw.callee.toString(),
                    bytecodeIndex = raw.bytecodeIndex,
                    lineNumber = raw.lineNumber,
                    occurrenceOrdinal = raw.occurrenceOrdinal,
                    originKind = raw.originKind,
                    originLabel = originLabel(raw.caller.owner, appClasses, jar),
                    matchedSummaryId = jar?.let(librarySummaries::summaryIdForJar),
                    phase = resolvePhase(inPhaseB, rootsForSite.isNotEmpty()),
                    effects = raw.effectiveEffects.sortedBy { it.ordinal },
                    reachableFromRoots = rootsForSite,
                    witnessChain = callGraph.witnessPath(raw.caller),
                    argumentHint = raw.argumentHint,
                    sourceFile = hierarchy.sourceFileOf(raw.caller.owner),
                )
            if (tier == SinkSiteTier.APPLICATION) {
                appSites.add(site)
            } else {
                libSites.add(site)
                libEffectsByMethod.computeIfAbsent(raw.caller) { sortedSetOf() }.addAll(raw.effectiveEffects)
                libOriginsByMethod.computeIfAbsent(raw.caller) { sortedSetOf(compareBy(SinkOriginKind::ordinal)) }.add(raw.originKind)
                if (inPhaseB) {
                    libPhaseBEffectsByMethod.computeIfAbsent(raw.caller) { sortedSetOf() }.addAll(raw.effectiveEffects)
                }
            }
        }
        return AssembledSites(appSites, libSites, libEffectsByMethod, libPhaseBEffectsByMethod, libOriginsByMethod)
    }

    private data class RootComputation(
        val rootsByRawKey: Map<String, MutableSet<String>>,
        val rootsByAppCaller: Map<MethodSignature, MutableSet<String>>,
        val sitesByRootId: MutableMap<String, MutableSet<String>>,
        val witnessesByRootId: MutableMap<String, MutableMap<String, List<String>>>,
        val witnessParentsByRootId: Map<String, Map<MethodSignature, MethodSignature?>>,
        val visitedMethodsByRootId: Map<String, Set<MethodSignature>>,
    )

    private data class BoundaryBuildRequest(
        val edges: List<AppLibraryBoundaryEdge>,
        val callGraph: RtaCallGraphEngine.RtaCallGraphView,
        val libEffectsByMethod: Map<MethodSignature, Set<JvmEffect>>,
        val libPhaseBEffectsByMethod: Map<MethodSignature, Set<JvmEffect>>,
        val libOriginsByMethod: Map<MethodSignature, Set<SinkOriginKind>>,
        val rootsByAppCaller: Map<MethodSignature, Set<String>>,
        val phaseBMethods: Set<MethodSignature>,
        val classToJar: Map<String, String>,
        val librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        val syntheticGlueClasses: Set<String>,
        val hierarchy: HierarchyIndex,
    )

    private fun collectRootSpecs(
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        reachableClasses: Set<String>,
    ): List<RootSpec> {
        val seen = HashSet<String>()
        val out = mutableListOf<RootSpec>()
        for (candidate in appGraph.scopedCandidates) {
            if (candidate.method.owner in reachableClasses && seen.add(candidate.id)) {
                val kind =
                    when (candidate.triggerType) {
                        TriggerType.SBOB_SCOPE -> AttributionRootKind.SBOB_SCOPE
                        TriggerType.AI_TOOL -> AttributionRootKind.AI_TOOL
                        TriggerType.WEB_ENDPOINT -> AttributionRootKind.WEB_ENDPOINT
                        TriggerType.MESSAGE_LISTENER -> AttributionRootKind.MESSAGE_LISTENER
                    }
                out.add(RootSpec(candidate.id, candidate.method, kind))
            }
        }
        for (scheduled in appGraph.scheduledMethods) {
            val id = scheduled.toString()
            if (scheduled.owner in reachableClasses && seen.add(id)) {
                out.add(RootSpec(id, scheduled, AttributionRootKind.SCHEDULED_TASK))
            }
        }
        return out.sortedBy { it.id }
    }

    private fun computeAttributionRoots(
        rootSpecs: List<RootSpec>,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        syntheticEdges: Map<MethodSignature, List<String>>,
        appClasses: Set<String>,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
    ): RootComputation {
        val rootsByRawKey = HashMap<String, MutableSet<String>>()
        val rootsByAppCaller = HashMap<MethodSignature, MutableSet<String>>()
        val sitesByRootId = LinkedHashMap<String, MutableSet<String>>()
        val witnessesByRootId = LinkedHashMap<String, MutableMap<String, List<String>>>()
        val witnessParentsByRootId = LinkedHashMap<String, Map<MethodSignature, MethodSignature?>>()
        val visitedMethodsByRootId = LinkedHashMap<String, Set<MethodSignature>>()

        for (spec in rootSpecs) {
            val slice =
                RtaCallGraphEngine.sliceLocalSubgraphDetailed(
                    entrypoint = spec.method,
                    hierarchy = outcome.classHierarchy,
                    jdkIndex = jdkIndex,
                    reachability = reachability,
                    processInstantiated = outcome.callGraph.instantiatedTypes,
                    waivers = waivers,
                    librarySummaries = librarySummaries,
                    syntheticEdges = syntheticEdges,
                    frameworkHooks =
                        FrameworkAnalyzerHooks(
                            isolatedBuildToolClassPrefixes = appGraph.isolatedBuildToolClassPrefixes,
                            exemptReflectiveBootstrapOwners = appGraph.exemptReflectiveBootstrapOwners,
                            reflectiveLookupWrappers = appGraph.reflectiveLookupWrappers,
                        ),
                    options =
                        RtaCallGraphEngine.SliceOptions(
                            phase0SkipClasses = outcome.phase0SplitClasses,
                            phase0ClinitSkipClasses = outcome.phase0ClinitSkipClasses,
                            dispatchRootVirtually = true,
                            appClasses = appClasses,
                        ),
                )
            witnessParentsByRootId[spec.id] = slice.witnessParents
            visitedMethodsByRootId[spec.id] = slice.visitedMethods
            val siteSet = sitesByRootId.computeIfAbsent(spec.id) { sortedSetOf() }
            val witnessMap = witnessesByRootId.computeIfAbsent(spec.id) { linkedMapOf() }
            for (method in slice.visitedMethods) {
                if (method.owner in appClasses) {
                    rootsByAppCaller.computeIfAbsent(method) { sortedSetOf() }.add(spec.id)
                }
            }
            for (raw in slice.rawSinkSites) {
                if (raw.effectiveEffects.isEmpty()) continue
                val key = rawKey(raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal)
                val tier = if (raw.caller.owner in appClasses) SinkSiteTier.APPLICATION else SinkSiteTier.LIBRARY_INTERNAL
                val id = siteId(tier, raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal)
                rootsByRawKey.computeIfAbsent(key) { sortedSetOf() }.add(spec.id)
                siteSet.add(id)
                witnessMap.putIfAbsent(id, reconstructChain(raw.caller, slice.witnessParents))
            }
        }
        return RootComputation(rootsByRawKey, rootsByAppCaller, sitesByRootId, witnessesByRootId, witnessParentsByRootId, visitedMethodsByRootId)
    }

    private fun recordBoundaryRoots(
        boundarySites: List<SinkSite>,
        edges: List<AppLibraryBoundaryEdge>,
        computed: RootComputation,
    ) {
        val edgeBySiteId =
            edges.associateBy { edge ->
                siteId(SinkSiteTier.LIBRARY_BOUNDARY, edge.appCaller, edge.libraryCallee, edge.bytecodeIndex, edge.occurrenceOrdinal)
            }
        for (boundary in boundarySites) {
            val edge = edgeBySiteId[boundary.id] ?: continue
            for (rootId in boundary.reachableFromRoots) {
                computed.sitesByRootId.computeIfAbsent(rootId) { sortedSetOf() }.add(boundary.id)
                val parents = computed.witnessParentsByRootId[rootId].orEmpty()
                val visited = computed.visitedMethodsByRootId[rootId].orEmpty()
                val chain =
                    if (edge.appCaller in visited) {
                        reconstructChain(edge.appCaller, parents) + edge.libraryCallee.toString()
                    } else {
                        boundary.witnessChain
                    }
                computed.witnessesByRootId.computeIfAbsent(rootId) { linkedMapOf() }.putIfAbsent(boundary.id, chain)
            }
        }
    }

    private fun buildBoundarySites(req: BoundaryBuildRequest): List<SinkSite> {
        val memo = HashMap<MethodSignature, Set<JvmEffect>>()
        val memoB = HashMap<MethodSignature, Set<JvmEffect>>()
        val originMemo = HashMap<MethodSignature, Set<SinkOriginKind>>()
        val seenKeys = HashSet<String>()
        val out = mutableListOf<SinkSite>()
        for (edge in req.edges) {
            val dedupKey = rawKey(edge.appCaller, edge.libraryCallee, edge.bytecodeIndex, edge.occurrenceOrdinal)
            if (seenKeys.add(dedupKey) && edge.appCaller.owner !in req.syntheticGlueClasses) {
                val reached = reachableLibraryValues(edge.libraryCallee, req.callGraph.callEdges, req.libEffectsByMethod, memo)
                if (reached.isNotEmpty()) {
                    val reachedB = reachableLibraryValues(edge.libraryCallee, req.callGraph.callEdges, req.libPhaseBEffectsByMethod, memoB)
                    val origins = reachableLibraryValues(edge.libraryCallee, req.callGraph.callEdges, req.libOriginsByMethod, originMemo)
                    val jar = req.classToJar[edge.libraryCallee.owner]
                    val summaryId = jar?.let(req.librarySummaries::summaryIdForJar)
                    val roots = req.rootsByAppCaller[edge.appCaller].orEmpty().sorted()
                    val phase = resolvePhase(edge.appCaller in req.phaseBMethods && reachedB.isNotEmpty(), roots.isNotEmpty())
                    out.add(
                        SinkSite(
                            id =
                                siteId(
                                    SinkSiteTier.LIBRARY_BOUNDARY,
                                    edge.appCaller,
                                    edge.libraryCallee,
                                    edge.bytecodeIndex,
                                    edge.occurrenceOrdinal,
                                ),
                            tier = SinkSiteTier.LIBRARY_BOUNDARY,
                            callerMethod = edge.appCaller.toString(),
                            sinkCallee = edge.libraryCallee.toString(),
                            bytecodeIndex = edge.bytecodeIndex,
                            lineNumber = edge.lineNumber,
                            occurrenceOrdinal = edge.occurrenceOrdinal,
                            originKind = selectBoundaryOriginKind(origins),
                            originLabel = jar?.let { "jar:$it" } ?: "classpath:${edge.libraryCallee.owner}",
                            matchedSummaryId = summaryId,
                            phase = phase,
                            effects = reached.sortedBy { it.ordinal },
                            reachableFromRoots = roots,
                            witnessChain = req.callGraph.witnessPath(edge.appCaller) + edge.libraryCallee.toString(),
                            sourceFile = req.hierarchy.sourceFileOf(edge.appCaller.owner),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun selectBoundaryOriginKind(origins: Set<SinkOriginKind>): SinkOriginKind =
        when {
            SinkOriginKind.FFI_DOWNCALL in origins -> SinkOriginKind.FFI_DOWNCALL
            SinkOriginKind.JNI_WAIVER in origins -> SinkOriginKind.JNI_WAIVER
            SinkOriginKind.JNI_BUILTIN in origins -> SinkOriginKind.JNI_BUILTIN
            SinkOriginKind.JDK_METHOD_HANDLE in origins -> SinkOriginKind.JDK_METHOD_HANDLE
            SinkOriginKind.LOGGING_CONFIG in origins -> SinkOriginKind.LOGGING_CONFIG
            else -> SinkOriginKind.JDK_CATALOG
        }

    private fun <T> reachableLibraryValues(
        start: MethodSignature,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        directValues: Map<MethodSignature, Set<T>>,
        memo: MutableMap<MethodSignature, Set<T>>,
    ): Set<T> {
        memo[start]?.let { return it }
        val visited = HashSet<MethodSignature>()
        val queue = ArrayDeque<MethodSignature>()
        val values = LinkedHashSet<T>()
        if (visited.add(start)) queue.addLast(start)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            directValues[cur]?.let(values::addAll)
            for (next in callEdges[cur].orEmpty()) {
                if (visited.add(next)) queue.addLast(next)
            }
        }
        val immutable = values.toSet()
        memo[start] = immutable
        return immutable
    }

    private fun summarizeLibraryInternal(
        libSites: List<SinkSite>,
        classToJar: Map<String, String>,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
    ): List<LibraryInternalSummary> {
        val grouped = TreeMap<String, MutableList<SinkSite>>()
        for (site in libSites) {
            val owner = site.callerMethod.substringBefore('#')
            val jar = classToJar[owner] ?: "classpath:$owner"
            grouped.computeIfAbsent(jar) { mutableListOf() }.add(site)
        }
        return grouped.map { (jar, sites) ->
            LibraryInternalSummary(
                jarName = jar,
                matchedSummaryId = librarySummaries.summaryIdForJar(jar),
                siteCount = sites.size,
                effects = sites.flatMap { it.effects }.toSortedSet(compareBy { it.ordinal }).toList(),
                siteIds = sites.map { it.id }.sorted(),
            )
        }
    }

    private fun collectCappedSites(
        rawSites: List<RawSinkSite>,
        classToJar: Map<String, String>,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
    ): List<CappedSinkSite> =
        rawSites
            .mapNotNull { raw ->
                val jar = classToJar[raw.caller.owner]
                val summaryId = jar?.let { librarySummaries.summaryIdForJar(it) }
                if (raw.cappedEffects.isEmpty() || summaryId == null) {
                    null
                } else {
                    CappedSinkSite(
                        callerMethod = raw.caller.toString(),
                        sinkCallee = raw.callee.toString(),
                        bytecodeIndex = raw.bytecodeIndex,
                        librarySummaryId = summaryId,
                        suppressedEffects = raw.cappedEffects.sortedBy { it.ordinal },
                    )
                }
            }.distinctBy { "${it.callerMethod}|${it.sinkCallee}|${it.bytecodeIndex}|${it.librarySummaryId}" }
            .sortedWith(compareBy({ it.callerMethod }, { it.bytecodeIndex }, { it.sinkCallee }))

    private fun buildAttributionRoots(
        rootSpecs: List<RootSpec>,
        computed: RootComputation,
    ): List<AttributionRoot> =
        rootSpecs.map { spec ->
            AttributionRoot(
                id = spec.id,
                method = spec.method.toString(),
                kind = spec.kind,
                reachableSinkSiteIds = computed.sitesByRootId[spec.id].orEmpty().toList(),
                witnessesBySinkSiteId = computed.witnessesByRootId[spec.id].orEmpty(),
            )
        }

    private fun reconstructChain(
        target: MethodSignature,
        parents: Map<MethodSignature, MethodSignature?>,
    ): List<String> {
        val chain = mutableListOf<String>()
        var current: MethodSignature? = target
        val visited = HashSet<MethodSignature>()
        while (current != null && visited.add(current)) {
            chain.add(current.toString())
            current = parents[current]
        }
        return chain.asReversed()
    }

    private fun resolvePhase(
        inPhaseB: Boolean,
        hasScopedRoot: Boolean,
    ): SinkReachabilityWindow =
        when {
            !inPhaseB -> SinkReachabilityWindow.PHASE_A_STARTUP_ONLY
            hasScopedRoot -> SinkReachabilityWindow.PHASE_B_SCOPED
            else -> SinkReachabilityWindow.PHASE_B_AMBIENT
        }

    private fun originLabel(
        owner: String,
        appClasses: Set<String>,
        jar: String?,
    ): String =
        when {
            owner in appClasses -> "application"
            jar != null -> "jar:$jar"
            else -> "classpath:$owner"
        }

    private fun mergeRawSite(
        existing: RawSinkSite?,
        incoming: RawSinkSite,
    ): RawSinkSite =
        if (existing == null) {
            incoming
        } else {
            existing.copy(
                effectiveEffects = existing.effectiveEffects + incoming.effectiveEffects,
                argumentHint =
                    if (existing.argumentHint is StaticHoleArgument.StaticLiteral) {
                        existing.argumentHint
                    } else {
                        incoming.argumentHint
                    },
            )
        }

    private fun rawKey(
        caller: MethodSignature,
        callee: MethodSignature,
        bci: Int,
        ordinal: Int,
    ): String = "$caller|$callee|$bci|$ordinal"

    private fun siteId(
        tier: SinkSiteTier,
        caller: MethodSignature,
        callee: MethodSignature,
        bci: Int,
        ordinal: Int,
    ): String = Sha256.hex("${tier.name}|$caller|$callee|$bci|$ordinal".toByteArray(StandardCharsets.UTF_8)).take(SITE_ID_HEX_LENGTH)
}
