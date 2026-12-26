package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.ScopeCleanupTip
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LineNumber

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal object ScopeDominatorCutFinder {
    private data class CallSiteKey(
        val caller: MethodSignature,
        val callee: MethodSignature,
        val lineNumber: Int?,
    )

    private data class CutCandidate(
        val depth: Int,
        val caller: MethodSignature,
        val callee: MethodSignature,
        val lineNumber: Int?,
        val blockedTargets: Set<MethodSignature>,
        val isDirectSink: Boolean,
        val directSinkSite: RawSinkSite? = null,
    )

    fun findCleanupTips(
        root: MethodSignature,
        slice: LocalSliceOutcome,
        hierarchy: HierarchyIndex,
        appClasses: Set<String>,
        sourceFileOf: (String) -> String?,
    ): List<ScopeCleanupTip> {
        if (slice.effects.isEmpty()) {
            return emptyList()
        }
        val depths = bfsDepths(root, slice.callEdges)
        val sitesByEffect = slice.rawSinkSites.flatMap { site -> site.effectiveEffects.map { fx -> fx to site } }.groupBy({ it.first }, { it.second })
        val directSinkMethods = slice.methodEffects.entries
        val tips = mutableListOf<ScopeCleanupTip>()
        for (effect in slice.effects.sortedBy { it.ordinal }) {
            val emitterMethods = directSinkMethods.filter { (_, fxSet) -> effect in fxSet }.map { it.key }.toSet()
            val effectSites = sitesByEffect[effect].orEmpty()
            if (emitterMethods.isEmpty() && effectSites.isEmpty()) {
                continue
            }
            val best =
                findBestCutForEffect(
                    root = root,
                    depths = depths,
                    slice = slice,
                    emitterMethods = emitterMethods,
                    effectSites = effectSites,
                    hierarchy = hierarchy,
                    appClasses = appClasses,
                ) ?: continue
            val location = formatSourceLocation(best.caller, best.lineNumber, sourceFileOf)
            val description = ScopeSuitabilityFormatter.describeEffect(effect)
            val displayCallee = ScopeSignatureInspector.formatShortCall(best.callee)
            val zeroOs = slice.effects.size == 1 && effect in slice.effects
            val outcomePhrase =
                if (zeroOs) {
                    "this method becomes completely OS-free (no OS access)"
                } else {
                    "this method no longer needs $description"
                }
            tips.add(
                ScopeCleanupTip(
                    effect = effect,
                    effectDescription = description,
                    callerMethod = best.caller.toString(),
                    sourceLocation = location,
                    calleeMethod = best.callee.toString(),
                    yieldsZeroOsAccess = zeroOs,
                    message =
                        "Removing or moving the single call at $location -> $displayCallee means $outcomePhrase.",
                ),
            )
        }
        return tips
    }

    private fun findBestCutForEffect(
        root: MethodSignature,
        depths: Map<MethodSignature, Int>,
        slice: LocalSliceOutcome,
        emitterMethods: Set<MethodSignature>,
        effectSites: List<RawSinkSite>,
        hierarchy: HierarchyIndex,
        appClasses: Set<String>,
    ): CutCandidate? {
        val candidates = mutableListOf<CutCandidate>()
        directSinkCutCandidate(root, depths, slice.callEdges, emitterMethods, effectSites, appClasses)?.let(candidates::add)
        collectOutgoingCallCuts(root, depths, slice.callEdges, emitterMethods, effectSites, hierarchy, appClasses, candidates)
        return candidates.maxWithOrNull(
            compareBy<CutCandidate> { it.depth }
                .thenByDescending { it.caller.toString() }
                .thenByDescending { it.lineNumber ?: Int.MAX_VALUE }
                .thenByDescending { it.callee.toString() },
        )
    }

    private fun directSinkCutCandidate(
        root: MethodSignature,
        depths: Map<MethodSignature, Int>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        emitterMethods: Set<MethodSignature>,
        effectSites: List<RawSinkSite>,
        appClasses: Set<String>,
    ): CutCandidate? {
        val site = effectSites.singleOrNull()
        val onlyEmitter = emitterMethods.singleOrNull()
        val valid =
            site != null &&
                onlyEmitter != null &&
                site.caller == onlyEmitter &&
                site.caller.owner in appClasses &&
                site.caller in depths &&
                isReachableOnlyViaMethod(root, callEdges, site.caller, emitterMethods)
        return if (valid) {
            CutCandidate(
                depth = depths[site.caller] ?: 0,
                caller = site.caller,
                callee = site.callee,
                lineNumber = site.lineNumber,
                blockedTargets = emptySet(),
                isDirectSink = true,
                directSinkSite = site,
            )
        } else {
            null
        }
    }

    private fun collectOutgoingCallCuts(
        root: MethodSignature,
        depths: Map<MethodSignature, Int>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        emitterMethods: Set<MethodSignature>,
        effectSites: List<RawSinkSite>,
        hierarchy: HierarchyIndex,
        appClasses: Set<String>,
        candidates: MutableList<CutCandidate>,
    ) {
        val activeAppCallers =
            depths.keys.filter { it.owner in appClasses && hierarchy.findMethod(it)?.code()?.isPresent == true }
        for (caller in activeAppCallers) {
            val depth = depths[caller] ?: continue
            val outgoing = callEdges[caller].orEmpty()
            if (outgoing.isEmpty()) continue
            for ((site, blocked) in exclusiveCutSitesForCaller(caller, outgoing, callEdges, hierarchy)) {
                if (disconnectsAllEmitters(root, caller, blocked, callEdges, emitterMethods, effectSites)) {
                    candidates.add(
                        CutCandidate(
                            depth = depth,
                            caller = caller,
                            callee = site.callee,
                            lineNumber = site.lineNumber,
                            blockedTargets = blocked,
                            isDirectSink = false,
                        ),
                    )
                }
            }
        }
    }

    private fun exclusiveCutSitesForCaller(
        caller: MethodSignature,
        outgoing: Set<MethodSignature>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        hierarchy: HierarchyIndex,
    ): List<Pair<CallSiteKey, Set<MethodSignature>>> {
        val matchedBySite =
            findInvokeSites(caller, hierarchy).map { site ->
                site to matchOutgoingTargets(site.callee, outgoing, callEdges, hierarchy)
            }
        val targetSiteCounts = HashMap<MethodSignature, Int>()
        matchedBySite.forEach { (_, targets) ->
            targets.forEach { target ->
                targetSiteCounts[target] = (targetSiteCounts[target] ?: 0) + 1
            }
        }
        return matchedBySite.filter { (_, blocked) ->
            blocked.isNotEmpty() && blocked.all { targetSiteCounts[it] == 1 }
        }
    }

    private fun isReachableOnlyViaMethod(
        root: MethodSignature,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        target: MethodSignature,
        emitters: Set<MethodSignature>,
    ): Boolean = emitters.singleOrNull() == target && target in bfsDepths(root, callEdges)

    private fun findInvokeSites(
        caller: MethodSignature,
        hierarchy: HierarchyIndex,
    ): List<CallSiteKey> {
        val code = hierarchy.findMethod(caller)?.code()?.orElse(null) ?: return emptyList()
        val sites = mutableListOf<CallSiteKey>()
        var line: Int? = null
        for (el in code.elementList()) {
            if (el is LineNumber) {
                line = el.line()
            } else if (el is InvokeInstruction) {
                val callee = MethodSignature(el.owner().asInternalName(), el.name().stringValue(), el.typeSymbol().descriptorString())
                sites.add(CallSiteKey(caller, callee, line))
            }
        }
        return sites
    }

    private fun matchOutgoingTargets(
        declaredCallee: MethodSignature,
        directOutgoing: Set<MethodSignature>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        hierarchy: HierarchyIndex,
    ): Set<MethodSignature> {
        val targets = HashSet<MethodSignature>()
        if (declaredCallee in directOutgoing) {
            targets.add(declaredCallee)
        }
        val resolvedFromDeclared = callEdges[declaredCallee].orEmpty()
        for (candidate in resolvedFromDeclared) {
            if (candidate in directOutgoing) {
                targets.add(candidate)
            }
        }
        if (targets.isEmpty()) {
            val hierarchyTarget = hierarchy.resolveMethodHierarchy(declaredCallee.owner, declaredCallee.name, declaredCallee.descriptor)
            if (hierarchyTarget != null && hierarchyTarget in directOutgoing) {
                targets.add(hierarchyTarget)
            }
        }
        return targets
    }

    private fun disconnectsAllEmitters(
        root: MethodSignature,
        cutCaller: MethodSignature,
        blockedTargets: Set<MethodSignature>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        emitterMethods: Set<MethodSignature>,
        effectSites: List<RawSinkSite>,
    ): Boolean {
        val seen = HashSet<MethodSignature>()
        val queue = ArrayDeque<MethodSignature>()
        if (seen.add(root)) {
            queue.add(root)
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            if (cur in emitterMethods) {
                return false
            }
            val nexts = callEdges[cur].orEmpty()
            for (next in nexts) {
                if (cur == cutCaller && next in blockedTargets) {
                    continue
                }
                if (seen.add(next)) {
                    queue.addLast(next)
                }
            }
        }
        return effectSites.none { it.caller in seen }
    }

    private fun bfsDepths(
        root: MethodSignature,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
    ): Map<MethodSignature, Int> {
        val depths = LinkedHashMap<MethodSignature, Int>()
        val queue = ArrayDeque<MethodSignature>()
        depths[root] = 0
        queue.add(root)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            val curDepth = depths[cur] ?: 0
            for (next in callEdges[cur].orEmpty()) {
                if (!depths.containsKey(next)) {
                    depths[next] = curDepth + 1
                    queue.addLast(next)
                }
            }
        }
        return depths
    }

    private fun formatSourceLocation(
        caller: MethodSignature,
        lineNumber: Int?,
        sourceFileOf: (String) -> String?,
    ): String {
        val fileName = sourceFileOf(caller.owner) ?: "${caller.owner.substringAfterLast('/')}.class"
        return if (lineNumber != null) "$fileName:$lineNumber" else "$fileName (${caller.name})"
    }
}
