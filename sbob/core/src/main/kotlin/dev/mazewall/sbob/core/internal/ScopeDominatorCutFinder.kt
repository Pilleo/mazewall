package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.ScopeCleanupTip
import dev.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LineNumber
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal object ScopeDominatorCutFinder {
    private const val UNDEFINED = -1
    private const val MAX_CONST_DESC_DEPTH = 8

    private data class CallSiteKey(
        val caller: MethodSignature,
        val callee: MethodSignature,
        val lineNumber: Int?,
    )

    private data class CallerRefs(
        val invokeSites: List<CallSiteKey>,
        val nonInvokeTargets: List<MethodSignature>,
    )

    private data class CutCandidate(
        val depth: Int,
        val caller: MethodSignature,
        val callee: MethodSignature,
        val lineNumber: Int?,
        val blockedTargets: Set<MethodSignature>,
    )

    private class DominatorGraph(
        val rpo: List<MethodSignature>,
        val nodeIndex: Map<MethodSignature, Int>,
        val idom: IntArray,
        val bfsDepths: IntArray,
    ) {
        fun dominatorChainFrom(startIdx: Int): List<Int> {
            val chain = mutableListOf<Int>()
            var cur = startIdx
            while (cur != UNDEFINED) {
                chain.add(cur)
                if (cur == 0) break
                cur = idom[cur]
            }
            return chain
        }

        fun lca(targets: Collection<MethodSignature>): Int {
            var acc = nodeIndex.getValue(targets.first())
            for (t in targets) {
                acc = intersect(acc, nodeIndex.getValue(t), idom)
            }
            return acc
        }
    }

    fun findCleanupTips(
        root: MethodSignature,
        slice: LocalSliceOutcome,
        hierarchy: HierarchyIndex,
        appClasses: Set<String>,
        sourceFileOf: (String) -> String?,
        allowedEffects: Set<JvmEffect> = slice.effects,
        extraSteadyEffects: Set<JvmEffect> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): List<ScopeCleanupTip> {
        if (slice.effects.isEmpty()) {
            return emptyList()
        }
        val ctx =
            CutContext(
                dom = buildDominatorGraph(root, slice.callEdges),
                callEdges = slice.callEdges,
                methodEffects = slice.methodEffects,
                sitesByEffect =
                    slice.rawSinkSites
                        .flatMap { site -> site.effectiveEffects.map { fx -> fx to site } }
                        .groupBy({ it.first }, { it.second }),
                hierarchy = hierarchy,
                appClasses = appClasses,
                allowedEffects = allowedEffects,
                extraSteadyEffects = extraSteadyEffects,
                builtinEffects = collectBuiltinEffects(slice.visitedMethods, appClasses, classToLibraryJar),
                sourceFileOf = sourceFileOf,
            )
        return slice.effects.sortedBy { it.ordinal }.mapNotNull { effect -> evaluateEffectTip(effect, ctx) }
    }

    private class CutContext(
        val dom: DominatorGraph,
        val callEdges: Map<MethodSignature, Set<MethodSignature>>,
        val methodEffects: Map<MethodSignature, Set<JvmEffect>>,
        val sitesByEffect: Map<JvmEffect, List<RawSinkSite>>,
        val hierarchy: HierarchyIndex,
        val appClasses: Set<String>,
        val allowedEffects: Set<JvmEffect>,
        val extraSteadyEffects: Set<JvmEffect>,
        val builtinEffects: Set<JvmEffect>,
        val sourceFileOf: (String) -> String?,
    ) {
        val exclusiveCutCache: MutableMap<MethodSignature, List<Pair<CallSiteKey, Set<MethodSignature>>>> = HashMap()
    }

    private fun evaluateEffectTip(
        effect: JvmEffect,
        ctx: CutContext,
    ): ScopeCleanupTip? {
        if (effect in ctx.extraSteadyEffects || effect in ctx.builtinEffects) return null
        val emitterMethods = ctx.methodEffects.filter { (_, fxSet) -> effect in fxSet }.keys
        val effectSites = ctx.sitesByEffect[effect].orEmpty()
        val allTargets = LinkedHashSet<MethodSignature>(emitterMethods.size + effectSites.size)
        allTargets.addAll(emitterMethods)
        effectSites.forEach { allTargets.add(it.caller) }
        val best =
            if (allTargets.isEmpty() || allTargets.any { it !in ctx.dom.nodeIndex }) {
                null
            } else {
                findBestCutForEffect(
                    dom = ctx.dom,
                    callEdges = ctx.callEdges,
                    emitterMethods = emitterMethods,
                    effectSites = effectSites,
                    allTargets = allTargets,
                    hierarchy = ctx.hierarchy,
                    appClasses = ctx.appClasses,
                    exclusiveCutCache = ctx.exclusiveCutCache,
                )
            }
        return best?.let { buildTip(effect, it, ctx.allowedEffects, ctx.sourceFileOf) }
    }

    private fun collectBuiltinEffects(
        visitedMethods: Set<MethodSignature>,
        appClasses: Set<String>,
        classToLibraryJar: Map<String, String>,
    ): Set<JvmEffect> {
        val effects = HashSet<JvmEffect>()
        val seenOwners = HashSet<String>()
        for (method in visitedMethods) {
            if (!seenOwners.add(method.owner)) continue
            JniLibraryCatalog.findBuiltinForClass(method.owner, appClasses, classToLibraryJar)?.let { effects.addAll(it.steadyStateEffects) }
        }
        return effects
    }

    private fun buildTip(
        effect: JvmEffect,
        best: CutCandidate,
        allowedEffects: Set<JvmEffect>,
        sourceFileOf: (String) -> String?,
    ): ScopeCleanupTip {
        val location = formatSourceLocation(best.caller, best.lineNumber, sourceFileOf)
        val description = ScopeSuitabilityFormatter.describeEffect(effect)
        val displayCallee = ScopeSignatureInspector.formatShortCall(best.callee)
        val zeroOs = allowedEffects.size == 1 && effect in allowedEffects
        val outcomePhrase =
            if (zeroOs) {
                "this method becomes completely OS-free (no OS access)"
            } else {
                "this method no longer needs $description"
            }
        return ScopeCleanupTip(
            effect = effect,
            effectDescription = description,
            callerMethod = best.caller.toString(),
            sourceLocation = location,
            calleeMethod = best.callee.toString(),
            yieldsZeroOsAccess = zeroOs,
            message = "Removing or moving the single call at $location -> $displayCallee means $outcomePhrase.",
        )
    }

    private fun findBestCutForEffect(
        dom: DominatorGraph,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        emitterMethods: Set<MethodSignature>,
        effectSites: List<RawSinkSite>,
        allTargets: Set<MethodSignature>,
        hierarchy: HierarchyIndex,
        appClasses: Set<String>,
        exclusiveCutCache: MutableMap<MethodSignature, List<Pair<CallSiteKey, Set<MethodSignature>>>>,
    ): CutCandidate? {
        val root = dom.rpo[0]
        val candidates = mutableListOf<CutCandidate>()
        directSinkCutCandidate(dom, emitterMethods, effectSites, appClasses)?.let(candidates::add)
        val eligibleCallers =
            dom.dominatorChainFrom(dom.lca(allTargets)).filter { callerIdx ->
                val caller = dom.rpo[callerIdx]
                caller.owner in appClasses &&
                    callEdges[caller].orEmpty().isNotEmpty() &&
                    hierarchy.findMethod(caller)?.code()?.isPresent == true
            }
        for (callerIdx in eligibleCallers) {
            val caller = dom.rpo[callerIdx]
            val outgoing = callEdges[caller].orEmpty()
            val cuts =
                exclusiveCutCache.getOrPut(caller) {
                    exclusiveCutSitesForCaller(caller, outgoing, callEdges, hierarchy)
                }
            val depth = dom.bfsDepths[callerIdx]
            for ((site, blocked) in cuts) {
                if (disconnectsAllEmitters(root, caller, blocked, callEdges, emitterMethods, effectSites)) {
                    candidates.add(CutCandidate(depth, caller, site.callee, site.lineNumber, blocked))
                }
            }
        }
        return candidates.maxWithOrNull(
            compareBy<CutCandidate> { it.depth }
                .thenByDescending { it.caller.toString() }
                .thenByDescending { it.lineNumber ?: Int.MAX_VALUE }
                .thenByDescending { it.callee.toString() },
        )
    }

    private fun directSinkCutCandidate(
        dom: DominatorGraph,
        emitterMethods: Set<MethodSignature>,
        effectSites: List<RawSinkSite>,
        appClasses: Set<String>,
    ): CutCandidate? {
        val site = effectSites.singleOrNull()
        val onlyEmitter = emitterMethods.singleOrNull()
        val callerIdx = site?.let { dom.nodeIndex[it.caller] }
        return if (site != null && callerIdx != null && site.caller == onlyEmitter && site.caller.owner in appClasses) {
            CutCandidate(dom.bfsDepths[callerIdx], site.caller, site.callee, site.lineNumber, emptySet())
        } else {
            null
        }
    }

    private fun exclusiveCutSitesForCaller(
        caller: MethodSignature,
        outgoing: Set<MethodSignature>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        hierarchy: HierarchyIndex,
    ): List<Pair<CallSiteKey, Set<MethodSignature>>> {
        val refs = findCallerRefs(caller, hierarchy)
        val matchedInvokes =
            refs.invokeSites.map { site ->
                site to matchOutgoingTargets(site.callee, outgoing, callEdges, hierarchy)
            }
        val targetSiteCounts = HashMap<MethodSignature, Int>()
        matchedInvokes.forEach { (_, targets) ->
            targets.forEach { target -> targetSiteCounts[target] = (targetSiteCounts[target] ?: 0) + 1 }
        }
        refs.nonInvokeTargets.forEach { ref ->
            matchOutgoingTargets(ref, outgoing, callEdges, hierarchy).forEach { target ->
                targetSiteCounts[target] = (targetSiteCounts[target] ?: 0) + 1
            }
        }
        return matchedInvokes.filter { (_, blocked) ->
            blocked.isNotEmpty() && blocked.all { targetSiteCounts[it] == 1 }
        }
    }

    private fun findCallerRefs(
        caller: MethodSignature,
        hierarchy: HierarchyIndex,
    ): CallerRefs {
        val code = hierarchy.findMethod(caller)?.code()?.orElse(null) ?: return CallerRefs(emptyList(), emptyList())
        val invokeSites = mutableListOf<CallSiteKey>()
        val nonInvokeTargets = mutableListOf<MethodSignature>()
        var line: Int? = null
        for (el in code.elementList()) {
            when (el) {
                is LineNumber -> line = el.line()
                is InvokeInstruction -> {
                    val callee = MethodSignature(el.owner().asInternalName(), el.name().stringValue(), el.typeSymbol().descriptorString())
                    invokeSites.add(CallSiteKey(caller, callee, line))
                }
                is InvokeDynamicInstruction -> {
                    collectConstMethodRefs(el.bootstrapMethod(), nonInvokeTargets, HashSet(), 0)
                    el.bootstrapArgs().forEach { collectConstMethodRefs(it, nonInvokeTargets, HashSet(), 0) }
                }
                is ConstantInstruction -> collectConstMethodRefs(el.constantValue(), nonInvokeTargets, HashSet(), 0)
                else -> Unit
            }
        }
        return CallerRefs(invokeSites, nonInvokeTargets)
    }

    private fun collectConstMethodRefs(
        value: Any?,
        out: MutableList<MethodSignature>,
        visited: MutableSet<Any>,
        depth: Int,
    ) {
        if (value == null || depth > MAX_CONST_DESC_DEPTH || !visited.add(value)) return
        when (value) {
            is DirectMethodHandleDesc -> {
                val rawOwner = value.owner().descriptorString()
                if (rawOwner.startsWith('L') && rawOwner.endsWith(';')) {
                    val owner = BytecodeLookupShared.descriptorToInternal(rawOwner)
                    val kind = value.kind()
                    val isField =
                        kind == DirectMethodHandleDesc.Kind.GETTER ||
                            kind == DirectMethodHandleDesc.Kind.STATIC_GETTER ||
                            kind == DirectMethodHandleDesc.Kind.SETTER ||
                            kind == DirectMethodHandleDesc.Kind.STATIC_SETTER
                    if (!isField) {
                        out.add(MethodSignature(owner, value.methodName(), value.lookupDescriptor()))
                    }
                }
            }
            is DynamicConstantDesc<*> -> {
                collectConstMethodRefs(value.bootstrapMethod(), out, visited, depth + 1)
                value.bootstrapArgsList().forEach { collectConstMethodRefs(it, out, visited, depth + 1) }
            }
        }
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
        for (candidate in callEdges[declaredCallee].orEmpty()) {
            if (candidate in directOutgoing && isDispatchTarget(declaredCallee, candidate, hierarchy)) {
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

    private fun isDispatchTarget(
        declaredCallee: MethodSignature,
        candidate: MethodSignature,
        hierarchy: HierarchyIndex,
    ): Boolean =
        candidate.name == declaredCallee.name &&
            candidate.descriptor == declaredCallee.descriptor &&
            declaredCallee.owner in hierarchy.supertypesPlusSelf(candidate.owner)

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
        seen.add(root)
        queue.add(root)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            if (cur in emitterMethods) {
                return false
            }
            for (next in callEdges[cur].orEmpty()) {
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

    private fun buildDominatorGraph(
        root: MethodSignature,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
    ): DominatorGraph {
        val rpo = computeReversePostOrder(root, callEdges)
        val n = rpo.size
        val nodeIndex = HashMap<MethodSignature, Int>(n * 2)
        for (i in 0 until n) nodeIndex[rpo[i]] = i
        val predLists = buildPredLists(n, rpo, nodeIndex, callEdges)
        val idom = computeIdom(n, predLists)
        return DominatorGraph(rpo, nodeIndex, idom, computeBfsDepths(n, rpo, nodeIndex, callEdges))
    }

    private fun buildPredLists(
        n: Int,
        rpo: List<MethodSignature>,
        nodeIndex: Map<MethodSignature, Int>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
    ): Array<MutableList<Int>> {
        val predLists = Array(n) { mutableListOf<Int>() }
        for (u in 0 until n) {
            callEdges[rpo[u]].orEmpty().mapNotNull { nodeIndex[it] }.forEach { v -> predLists[v].add(u) }
        }
        return predLists
    }

    private fun computeIdom(
        n: Int,
        predLists: Array<MutableList<Int>>,
    ): IntArray {
        val idom = IntArray(n) { UNDEFINED }
        idom[0] = 0
        var changed = true
        while (changed) {
            changed = false
            for (b in 1 until n) {
                val newIdom =
                    predLists[b]
                        .filter { idom[it] != UNDEFINED }
                        .reduceOrNull { acc, p -> intersect(p, acc, idom) }
                if (newIdom != null && idom[b] != newIdom) {
                    idom[b] = newIdom
                    changed = true
                }
            }
        }
        return idom
    }

    private fun computeReversePostOrder(
        root: MethodSignature,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
    ): List<MethodSignature> {
        val visited = hashSetOf(root)
        val postOrder = mutableListOf<MethodSignature>()
        val stack = ArrayDeque<Pair<MethodSignature, Iterator<MethodSignature>>>()
        stack.addLast(root to callEdges[root].orEmpty().iterator())
        while (stack.isNotEmpty()) {
            val (node, iter) = stack.last()
            if (iter.hasNext()) {
                val next = iter.next()
                if (visited.add(next)) {
                    stack.addLast(next to callEdges[next].orEmpty().iterator())
                }
            } else {
                stack.removeLast()
                postOrder.add(node)
            }
        }
        postOrder.reverse()
        return postOrder
    }

    private fun computeBfsDepths(
        n: Int,
        rpo: List<MethodSignature>,
        nodeIndex: Map<MethodSignature, Int>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
    ): IntArray {
        val depths = IntArray(n) { UNDEFINED }
        val queue = ArrayDeque<Int>()
        depths[0] = 0
        queue.addLast(0)
        while (queue.isNotEmpty()) {
            val u = queue.removeFirst()
            val nextDepth = depths[u] + 1
            for (next in callEdges[rpo[u]].orEmpty()) {
                val v = nodeIndex[next] ?: continue
                if (depths[v] == UNDEFINED) {
                    depths[v] = nextDepth
                    queue.addLast(v)
                }
            }
        }
        return depths
    }

    private fun intersect(
        a: Int,
        b: Int,
        idom: IntArray,
    ): Int {
        var f1 = a
        var f2 = b
        while (f1 != f2) {
            while (f1 > f2) f1 = idom[f1]
            while (f2 > f1) f2 = idom[f2]
        }
        return f1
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
