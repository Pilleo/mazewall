package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.ConcurrencySite
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.ProxyModeHint
import dev.mazewall.sbob.core.ResilienceInventory
import dev.mazewall.sbob.core.ResourceSite
import dev.mazewall.sbob.core.SbobResilienceAdapter
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.TransactionBoundary
import dev.mazewall.sbob.core.TransactionRiskTag
import dev.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.ClassModel
import java.util.ServiceLoader
import java.util.TreeMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Builds the advisory [ResilienceInventory] from a completed [RtaCallGraphEngine.AnalysisOutcome]
 * and its fused [ResilienceBytecodeScanner] state using a single O(V + E) reverse 5-bit mask worklist.
 */
internal object ResilienceInventoryBuilder {
    private const val BIT_EXTERNAL_NETWORK = 1 shl 0
    private const val BIT_DISK_IO = 1 shl 1
    private const val BIT_REQUIRES_NEW = 1 shl 2
    private const val BIT_ASYNC_DISPATCH = 1 shl 3
    private const val BIT_WRITE_SINK = 1 shl 4

    private val NETWORK_EFFECTS =
        setOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )

    private val DISK_EFFECTS =
        setOf(
            JvmEffect.JVM_EFFECT_FS_READ,
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
        )

    private val DEFAULT_BLIND_SPOTS =
        listOf(
            "Dynamic reflection, runtime-selected Spring AOP pointcuts, and XML-configured transactions are not fully resolved.",
            "Pool capacities, queue bounds, and timeouts supplied via external configuration or variables are not evaluated.",
            "Native JNI/FFM resource lifetimes and blocking syscalls outside modeled sinks are outside bytecode visibility.",
            "Local close hygiene is intra-procedural only and does not verify inter-procedural ownership transfer.",
        )

    fun build(
        universe: ClasspathUniverse,
        profileName: String,
        canonicalContentSha256: String,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        scanner: ResilienceBytecodeScanner,
        existingManifest: SinkSiteManifest? = null,
        extraBlindSpots: List<String> = emptyList(),
    ): ResilienceInventory {
        val snapshot = universe as? SnapshotUniverse
        val appClasses = universe.appClassNames
        val classToJar = snapshot?.classToLibraryJar.orEmpty()
        val adapterMode = resolveProxyMode(universe, outcome)

        val txRiskMasks = propagateRiskMasks(outcome, scanner)
        val libraryCounts = TreeMap<String, Int>()
        val boundaryCallees = collectLibraryBoundaryCallees(outcome, appClasses)

        val resourceSites = buildResourceSites(scanner, outcome, appClasses, classToJar, boundaryCallees, libraryCounts)
        val txBoundaries = buildTransactionBoundaries(scanner, outcome, txRiskMasks, appClasses, classToJar, boundaryCallees, adapterMode, libraryCounts)
        val concurrencySites = buildConcurrencySites(scanner, appClasses, classToJar, boundaryCallees, libraryCounts)

        val blindSpots =
            buildList {
                addAll(DEFAULT_BLIND_SPOTS)
                addAll(extraBlindSpots)
                if (existingManifest != null && existingManifest.cappedSites.isNotEmpty()) {
                    add("Advisory manifest includes ${existingManifest.cappedSites.size} library-capped sink site(s).")
                }
            }

        return ResilienceInventory(
            schemaVersion = ResilienceInventory.CURRENT_SCHEMA_VERSION,
            policyEligibility = false,
            jarName = universe.jarName,
            profileName = profileName,
            canonicalContentSha256 = canonicalContentSha256,
            proxyMode = adapterMode,
            resourceSites = resourceSites,
            transactionBoundaries = txBoundaries,
            concurrencySites = concurrencySites,
            libraryInternalCountsByJar = libraryCounts,
            blindSpots = blindSpots,
        )
    }

    private fun resolveProxyMode(
        universe: ClasspathUniverse,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): ProxyModeHint {
        val loader = SbobResilienceAdapter::class.java.classLoader
        val adapters = ServiceLoader.load(SbobResilienceAdapter::class.java, loader).toList()
        if (adapters.isEmpty()) return ProxyModeHint.CGLIB_OR_UNKNOWN
        val appModels = LinkedHashMap<String, ClassModel>()
        for (cls in universe.appClassNames) {
            outcome.classHierarchy.modelOf(cls)?.let { appModels[cls] = it }
        }
        return adapters.first().aopProxyMode(appModels)
    }

    private fun propagateRiskMasks(
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        scanner: ResilienceBytecodeScanner,
    ): Map<MethodSignature, Int> {
        val masks = HashMap<MethodSignature, Int>()
        val reverseEdges = HashMap<MethodSignature, MutableList<MethodSignature>>()
        val worklist = ArrayDeque<MethodSignature>()

        for ((caller, callees) in outcome.callGraph.callEdges) {
            for (callee in callees) {
                reverseEdges.computeIfAbsent(callee) { mutableListOf() }.add(caller)
            }
        }

        val methods = outcome.callGraph.phaseAMethods
        for (m in methods) {
            val seed = computeSeedMask(m, outcome.callGraph.methodEffects(m), scanner)
            if (seed != 0) {
                masks[m] = seed
                worklist.addLast(m)
            }
        }

        while (worklist.isNotEmpty()) {
            val current = worklist.removeFirst()
            val currentMask = masks[current] ?: 0
            val callers = reverseEdges[current] ?: continue
            for (caller in callers) {
                val prev = masks[caller] ?: 0
                val next = prev or currentMask
                if (next != prev) {
                    masks[caller] = next
                    worklist.addLast(caller)
                }
            }
        }
        return masks
    }

    private fun computeSeedMask(
        method: MethodSignature,
        effects: Set<JvmEffect>,
        scanner: ResilienceBytecodeScanner,
    ): Int {
        var mask = 0
        if (effects.any { it in NETWORK_EFFECTS }) mask = mask or BIT_EXTERNAL_NETWORK
        if (effects.any { it in DISK_EFFECTS }) mask = mask or BIT_DISK_IO
        if (JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects) mask = mask or BIT_WRITE_SINK
        val tx = scanner.declarativeTransactions[method]
        if (tx?.propagation == "REQUIRES_NEW") mask = mask or BIT_REQUIRES_NEW
        if (method in scanner.asyncMethods || scanner.concurrencySites.any { it.caller == method }) {
            mask = mask or BIT_ASYNC_DISPATCH
        }
        return mask
    }

    private fun collectLibraryBoundaryCallees(
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        appClasses: Set<String>,
    ): Set<MethodSignature> =
        outcome.appToLibraryEdges
            .map { it.libraryCallee }
            .filterTo(HashSet()) { it.owner !in appClasses }

    private fun buildResourceSites(
        scanner: ResilienceBytecodeScanner,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        appClasses: Set<String>,
        classToJar: Map<String, String>,
        boundaryCallees: Set<MethodSignature>,
        libraryCounts: MutableMap<String, Int>,
    ): List<ResourceSite> {
        val sites = mutableListOf<ResourceSite>()
        for (hint in scanner.resourceHints) {
            val tier = classifyTier(hint.caller, appClasses, boundaryCallees)
            val jar = classToJar[hint.caller.owner]
            if (tier == SinkSiteTier.LIBRARY_INTERNAL) {
                incrementJarCount(libraryCounts, jar)
                continue
            }
            val effects = outcome.callGraph.methodEffects(hint.caller).sortedBy { it.ordinal }
            val callerStr = hint.caller.toString()
            sites.add(
                ResourceSite(
                    id = ResilienceInventory.computeSiteId("RES", callerStr, hint.callee, hint.bytecodeIndex),
                    tier = tier,
                    callerMethod = callerStr,
                    calleeMethod = hint.callee,
                    bytecodeIndex = hint.bytecodeIndex,
                    lineNumber = hint.lineNumber,
                    effects = effects,
                    closeHygiene = hint.closeHygiene,
                    jarName = jar,
                ),
            )
        }
        return sites.sortedWith(compareBy({ it.tier.ordinal }, { it.callerMethod }, { it.bytecodeIndex }, { it.calleeMethod }))
    }

    private fun buildTransactionBoundaries(
        scanner: ResilienceBytecodeScanner,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        txRiskMasks: Map<MethodSignature, Int>,
        appClasses: Set<String>,
        classToJar: Map<String, String>,
        boundaryCallees: Set<MethodSignature>,
        proxyMode: ProxyModeHint,
        libraryCounts: MutableMap<String, Int>,
    ): List<TransactionBoundary> {
        val allRaw = scanner.declarativeTransactions.values + scanner.programmaticTransactions
        val boundaries = mutableListOf<TransactionBoundary>()
        for (raw in allRaw) {
            val tier = classifyTier(raw.method, appClasses, boundaryCallees)
            val jar = classToJar[raw.method.owner]
            if (tier == SinkSiteTier.LIBRARY_INTERNAL) {
                incrementJarCount(libraryCounts, jar)
                continue
            }
            val mask = txRiskMasks[raw.method] ?: 0
            val risks = decodeRiskTags(raw, mask)
            val methodStr = raw.method.toString()
            val propagatedEffects = outcome.callGraph.methodEffects(raw.method).sortedBy { it.ordinal }
            boundaries.add(
                TransactionBoundary(
                    id = ResilienceInventory.computeSiteId("TX", methodStr, raw.kind.name, 0),
                    tier = tier,
                    method = methodStr,
                    kind = raw.kind,
                    readOnly = raw.readOnly,
                    propagation = raw.propagation,
                    proxyMode = proxyMode,
                    riskTags = risks.sortedBy { it.ordinal },
                    propagatedEffects = propagatedEffects,
                    jarName = jar,
                    selfInvocationTargets = raw.selfInvocationTargets.sorted(),
                    sameEffectiveAttributes = raw.sameEffectiveAttributes,
                ),
            )
        }
        return boundaries
            .distinctBy { it.id }
            .sortedWith(compareBy({ it.tier.ordinal }, { it.method }, { it.kind.ordinal }))
    }

    private fun decodeRiskTags(
        raw: ResilienceBytecodeScanner.RawTransaction,
        mask: Int,
    ): Set<TransactionRiskTag> =
        buildSet {
            addAll(raw.bypassTags)
            if ((mask and BIT_EXTERNAL_NETWORK) != 0) add(TransactionRiskTag.EXTERNAL_NETWORK_IN_TX)
            if ((mask and BIT_DISK_IO) != 0) add(TransactionRiskTag.DISK_IO_IN_TX)
            if ((mask and BIT_REQUIRES_NEW) != 0 && raw.propagation != "REQUIRES_NEW") {
                add(TransactionRiskTag.NESTED_REQUIRES_NEW_IN_TX)
            }
            if ((mask and BIT_ASYNC_DISPATCH) != 0) add(TransactionRiskTag.ASYNC_DISPATCH_IN_TX)
            if (raw.readOnly && (mask and BIT_WRITE_SINK) != 0) {
                add(TransactionRiskTag.READ_ONLY_WITH_WRITE_SINK)
            }
        }

    private fun buildConcurrencySites(
        scanner: ResilienceBytecodeScanner,
        appClasses: Set<String>,
        classToJar: Map<String, String>,
        boundaryCallees: Set<MethodSignature>,
        libraryCounts: MutableMap<String, Int>,
    ): List<ConcurrencySite> {
        val sites = mutableListOf<ConcurrencySite>()
        for (raw in scanner.concurrencySites) {
            val tier = classifyTier(raw.caller, appClasses, boundaryCallees)
            val jar = classToJar[raw.caller.owner]
            if (tier == SinkSiteTier.LIBRARY_INTERNAL) {
                incrementJarCount(libraryCounts, jar)
                continue
            }
            val callerStr = raw.caller.toString()
            sites.add(
                ConcurrencySite(
                    id = ResilienceInventory.computeSiteId("CONC", callerStr, raw.callee, raw.bytecodeIndex),
                    tier = tier,
                    callerMethod = callerStr,
                    calleeMethod = raw.callee,
                    bytecodeIndex = raw.bytecodeIndex,
                    lineNumber = raw.lineNumber,
                    kind = raw.kind,
                    hygieneTags = raw.hygieneTags.sortedBy { it.ordinal },
                    jarName = jar,
                ),
            )
        }
        return sites.sortedWith(compareBy({ it.tier.ordinal }, { it.callerMethod }, { it.bytecodeIndex }, { it.calleeMethod }))
    }

    private fun classifyTier(
        method: MethodSignature,
        appClasses: Set<String>,
        boundaryCallees: Set<MethodSignature>,
    ): SinkSiteTier =
        when {
            method.owner in appClasses -> SinkSiteTier.APPLICATION
            method in boundaryCallees -> SinkSiteTier.LIBRARY_BOUNDARY
            else -> SinkSiteTier.LIBRARY_INTERNAL
        }

    private fun incrementJarCount(
        counts: MutableMap<String, Int>,
        jarName: String?,
    ) {
        val key = jarName ?: "unknown"
        counts[key] = (counts[key] ?: 0) + 1
    }
}
