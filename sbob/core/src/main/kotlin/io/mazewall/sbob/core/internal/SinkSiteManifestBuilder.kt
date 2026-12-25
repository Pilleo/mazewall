package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.AttributionRoot
import io.mazewall.sbob.core.AttributionRootKind
import io.mazewall.sbob.core.CappedSinkSite
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.core.LibraryInternalSummary
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SinkOriginKind
import io.mazewall.sbob.core.SinkReachabilityWindow
import io.mazewall.sbob.core.SinkSite
import io.mazewall.sbob.core.SinkSiteManifest
import io.mazewall.sbob.core.SinkSiteTier
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.core.StaticHoleArgument
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers
import io.mazewall.sbob.schema.Sha256
import io.mazewall.sbob.schema.TriggerType
import java.nio.charset.StandardCharsets
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-006-library-capability-summaries-over-bytecode-heuristics.md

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

        val cappedSites = collectCappedSites(outcome.phaseASinkSites, classToJar, librarySummaries)
        val appSites = mutableListOf<SinkSite>()
        val libSites = mutableListOf<SinkSite>()
        val libEffectsByMethod = HashMap<MethodSignature, MutableSet<JvmEffect>>()

        for (raw in allRawByKey.values) {
            val tier = if (raw.caller.owner in universe.appClassNames) SinkSiteTier.APPLICATION else SinkSiteTier.LIBRARY_INTERNAL
            val siteId = siteId(tier, raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal)
            val jar = classToJar[raw.caller.owner]
            val summaryId = jar?.let(librarySummaries::summaryIdForJar)
            val originLabel = originLabel(raw.caller.owner, universe.appClassNames, jar)
            val rootsForSite = rootsAndMappings.rootsByRawKey[rawKey(raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal)].orEmpty().sorted()
            val phase = resolvePhase(rawKey(raw.caller, raw.callee, raw.bytecodeIndex, raw.occurrenceOrdinal) in phaseBSiteKeys, rootsForSite.isNotEmpty())
            val site =
                SinkSite(
                    id = siteId,
                    tier = tier,
                    callerMethod = raw.caller.toString(),
                    sinkCallee = raw.callee.toString(),
                    bytecodeIndex = raw.bytecodeIndex,
                    lineNumber = raw.lineNumber,
                    occurrenceOrdinal = raw.occurrenceOrdinal,
                    originKind = raw.originKind,
                    originLabel = originLabel,
                    matchedSummaryId = summaryId,
                    phase = phase,
                    effects = raw.effectiveEffects.sortedBy { it.ordinal },
                    reachableFromRoots = rootsForSite,
                    witnessChain = outcome.callGraph.witnessPath(raw.caller),
                    argumentHint = raw.argumentHint,
                )
            if (tier == SinkSiteTier.APPLICATION) {
                appSites.add(site)
            } else {
                libSites.add(site)
                libEffectsByMethod.computeIfAbsent(raw.caller) { sortedSetOf() }.addAll(raw.effectiveEffects)
            }
        }

        val boundarySites =
            buildBoundarySites(
                edges = outcome.appToLibraryEdges,
                callGraph = outcome.callGraph,
                libEffectsByMethod = libEffectsByMethod,
                rootsByAppCaller = rootsAndMappings.rootsByAppCaller,
                phaseBMethods = outcome.callGraph.phaseBMethods,
                classToJar = classToJar,
                librarySummaries = librarySummaries,
                syntheticGlueClasses = appGraph.syntheticGlueClasses,
            )

        val allSites = (appSites + boundarySites + libSites).sortedWith(compareBy({ it.tier.ordinal }, { it.callerMethod }, { it.bytecodeIndex }, { it.sinkCallee }))
        val libSummaries = summarizeLibraryInternal(libSites, classToJar, librarySummaries)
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

    private data class RootComputation(
        val rootsByRawKey: Map<String, MutableSet<String>>,
        val rootsByAppCaller: Map<MethodSignature, MutableSet<String>>,
        val sitesByRootId: Map<String, MutableSet<String>>,
        val witnessesByRootId: Map<String, MutableMap<String, List<String>>>,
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
                )
            val siteSet = sitesByRootId.computeIfAbsent(spec.id) { sortedSetOf() }
            val witnessMap = witnessesByRootId.computeIfAbsent(spec.id) { linkedMapOf() }
            for (method in slice.witnessParents.keys) {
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
        return RootComputation(rootsByRawKey, rootsByAppCaller, sitesByRootId, witnessesByRootId)
    }

    private fun buildBoundarySites(
        edges: List<AppLibraryBoundaryEdge>,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        libEffectsByMethod: Map<MethodSignature, Set<JvmEffect>>,
        rootsByAppCaller: Map<MethodSignature, Set<String>>,
        phaseBMethods: Set<MethodSignature>,
        classToJar: Map<String, String>,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        syntheticGlueClasses: Set<String>,
    ): List<SinkSite> {
        val memo = HashMap<MethodSignature, Set<JvmEffect>>()
        val seenKeys = HashSet<String>()
        val out = mutableListOf<SinkSite>()
        for (edge in edges) {
            val dedupKey = rawKey(edge.appCaller, edge.libraryCallee, edge.bytecodeIndex, edge.occurrenceOrdinal)
            if (seenKeys.add(dedupKey) && edge.appCaller.owner !in syntheticGlueClasses) {
                val reached = reachableLibraryEffects(edge.libraryCallee, callGraph.callEdges, libEffectsByMethod, memo)
                if (reached.isNotEmpty()) {
                    val jar = classToJar[edge.libraryCallee.owner]
                    val summaryId = jar?.let(librarySummaries::summaryIdForJar)
                    val roots = rootsByAppCaller[edge.appCaller].orEmpty().sorted()
                    val phase = resolvePhase(edge.appCaller in phaseBMethods, roots.isNotEmpty())
                    out.add(
                        SinkSite(
                            id = siteId(SinkSiteTier.LIBRARY_BOUNDARY, edge.appCaller, edge.libraryCallee, edge.bytecodeIndex, edge.occurrenceOrdinal),
                            tier = SinkSiteTier.LIBRARY_BOUNDARY,
                            callerMethod = edge.appCaller.toString(),
                            sinkCallee = edge.libraryCallee.toString(),
                            bytecodeIndex = edge.bytecodeIndex,
                            lineNumber = edge.lineNumber,
                            occurrenceOrdinal = edge.occurrenceOrdinal,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = jar?.let { "jar:$it" } ?: "classpath:${edge.libraryCallee.owner}",
                            matchedSummaryId = summaryId,
                            phase = phase,
                            effects = reached.sortedBy { it.ordinal },
                            reachableFromRoots = roots,
                            witnessChain = callGraph.witnessPath(edge.appCaller) + edge.libraryCallee.toString(),
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun reachableLibraryEffects(
        start: MethodSignature,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        directEffects: Map<MethodSignature, Set<JvmEffect>>,
        memo: MutableMap<MethodSignature, Set<JvmEffect>>,
    ): Set<JvmEffect> {
        memo[start]?.let { return it }
        val visited = HashSet<MethodSignature>()
        val queue = ArrayDeque<MethodSignature>()
        val fx = sortedSetOf<JvmEffect>()
        if (visited.add(start)) queue.addLast(start)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            directEffects[cur]?.let(fx::addAll)
            for (next in callEdges[cur].orEmpty()) {
                if (visited.add(next)) queue.addLast(next)
            }
        }
        val immutable = fx.toSet()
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
                argumentHint = if (existing.argumentHint is StaticHoleArgument.StaticLiteral) existing.argumentHint else incoming.argumentHint,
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
