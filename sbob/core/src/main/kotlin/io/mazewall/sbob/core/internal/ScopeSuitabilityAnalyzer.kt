package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.ScopeFinding
import io.mazewall.sbob.core.ScopeFindingKind
import io.mazewall.sbob.core.ScopeFindingSeverity
import io.mazewall.sbob.core.ScopeSuitabilityVerdict
import io.mazewall.sbob.core.ScopeTargetAssessment
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobWaivers

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal data class ScopeEvaluationResult(
    val assessment: ScopeTargetAssessment,
    val appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
    val extraProcessEffects: Set<JvmEffect>,
    val extraSteadyStateEffects: Set<JvmEffect>,
)

internal object ScopeSuitabilityAnalyzer {
    fun evaluate(
        method: MethodSignature,
        slice: LocalSliceOutcome,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        appIndex: ScopeAppIndex,
        waivers: SbobWaivers,
        isExplicitScope: Boolean,
        scopeId: String? = null,
        isReachable: Boolean = true,
    ): ScopeEvaluationResult {
        val sigStr = method.toString()
        val hierarchy = outcome.classHierarchy
        val findings = mutableListOf<ScopeFinding>()
        val appliedWaivers = LinkedHashMap<String, SbobJvmProfile.AppliedWaiver>()
        val extraProcessEffects = linkedSetOf<JvmEffect>()
        val extraSteadyEffects = linkedSetOf<JvmEffect>()

        val sliceSignals = scanSliceSignals(method, slice, appIndex)

        evaluateAsyncEscape(
            method = method,
            sigStr = sigStr,
            sliceSignals = sliceSignals,
            hierarchy = hierarchy,
            waivers = waivers,
            findings = findings,
            appliedWaivers = appliedWaivers,
            extraProcessEffects = extraProcessEffects,
            extraSteadyEffects = extraSteadyEffects,
        )
        evaluateLiveHandleOrPool(
            method = method,
            sigStr = sigStr,
            sliceSignals = sliceSignals,
            hierarchy = hierarchy,
            waivers = waivers,
            findings = findings,
            appliedWaivers = appliedWaivers,
            extraProcessEffects = extraProcessEffects,
            extraSteadyEffects = extraSteadyEffects,
        )
        evaluateThreadLocals(sliceSignals, appIndex, findings)
        evaluateNativeOrFfi(slice, sliceSignals, findings)
        evaluateLoopCallSites(method, appIndex, findings)

        val allowedEffects = (slice.effects + extraSteadyEffects).sortedBy { it.ordinal }
        val blockedEffects = outcome.phaseBEffects.filter { it !in allowedEffects }.sortedBy { it.ordinal }
        val cleanupTips =
            ScopeDominatorCutFinder.findCleanupTips(
                root = method,
                slice = slice,
                hierarchy = hierarchy,
                appClasses = appIndex.appClasses,
                sourceFileOf = appIndex::sourceFileOf,
            )

        if (blockedEffects.isEmpty()) {
            findings.add(
                ScopeFinding(
                    kind = ScopeFindingKind.NO_EXTRA_OS_RESTRICTION,
                    severity = ScopeFindingSeverity.INFO,
                    summary = "No extra OS restriction compared to your running app",
                    detail =
                        "After startup, this method needs the same OS permissions as the rest of your app, " +
                            "so sandboxing it separately does not lock down any extra OS capability.",
                ),
            )
        }
        if (!isReachable) {
            findings.add(
                ScopeFinding(
                    kind = ScopeFindingKind.UNREACHED_METHOD,
                    severity = ScopeFindingSeverity.INFO,
                    summary = "Method is not currently reachable from your app's entrypoints",
                    detail =
                        "This method was inspected directly even though startup analysis did not reach it from main(). " +
                            "Dynamic calls made by other classes at runtime might not be reflected here.",
                ),
            )
        }

        val sortedFindings =
            findings.sortedWith(
                compareBy<ScopeFinding> { it.severity.ordinal }
                    .thenBy { it.kind.ordinal }
                    .thenBy { it.summary },
            )
        val waiverIds = appliedWaivers.keys.sorted()
        val verdict = chooseVerdict(sortedFindings, cleanupTips.isNotEmpty())
        val assessment =
            ScopeTargetAssessment(
                methodSignature = sigStr,
                displaySignature = ScopeSignatureInspector.formatDisplaySignature(method),
                isExplicitScope = isExplicitScope,
                scopeId = scopeId,
                isReachable = isReachable,
                verdict = verdict,
                verdictHeadline = ScopeSuitabilityFormatter.verdictHeadline(verdict, cleanupTips.size, waiverIds),
                allowedEffects = allowedEffects,
                blockedEffectsVsSteadyState = blockedEffects,
                cleanupTips = cleanupTips,
                findings = sortedFindings,
                appliedWaiverIds = waiverIds,
            )
        return ScopeEvaluationResult(
            assessment = assessment,
            appliedWaivers = appliedWaivers.values.sortedBy { it.id },
            extraProcessEffects = extraProcessEffects,
            extraSteadyStateEffects = extraSteadyEffects,
        )
    }

    private data class SliceSignals(
        val asyncWitnesses: List<String>,
        val poolWitnesses: List<String>,
        val threadLocalReads: List<ThreadLocalReadWitness>,
        val threadLocalWrites: Set<ThreadLocalKey>,
        val hasFfiDowncall: Boolean,
    )

    private fun scanSliceSignals(
        root: MethodSignature,
        slice: LocalSliceOutcome,
        appIndex: ScopeAppIndex,
    ): SliceSignals {
        val methodsToScan = (slice.visitedMethods + root).toSortedSet()
        val asyncWitnesses = sortedSetOf<String>()
        val poolWitnesses = sortedSetOf<String>()
        val tlReads = mutableListOf<ThreadLocalReadWitness>()
        val tlWrites = HashSet<ThreadLocalKey>()
        var hasFfi = false

        for (m in methodsToScan) {
            val sig = appIndex.scanMethod(m)
            for (call in sig.asyncCalls) {
                asyncWitnesses.add(formatCallWitness(call, appIndex))
            }
            for (call in sig.poolCalls) {
                poolWitnesses.add(formatCallWitness(call, appIndex))
            }
            tlReads.addAll(sig.threadLocalReads)
            tlWrites.addAll(sig.threadLocalWrites)
            if (sig.hasFfiDowncall) {
                hasFfi = true
            }
        }
        return SliceSignals(asyncWitnesses.toList(), poolWitnesses.toList(), tlReads, tlWrites, hasFfi)
    }

    private fun evaluateAsyncEscape(
        method: MethodSignature,
        sigStr: String,
        sliceSignals: SliceSignals,
        hierarchy: HierarchyIndex,
        waivers: SbobWaivers,
        findings: MutableList<ScopeFinding>,
        appliedWaivers: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
        extraProcessEffects: MutableSet<JvmEffect>,
        extraSteadyEffects: MutableSet<JvmEffect>,
    ) {
        val witnesses = mutableListOf<String>()
        ScopeSignatureInspector.findAsyncSignatureIssue(method, hierarchy)?.let(witnesses::add)
        witnesses.addAll(sliceSignals.asyncWitnesses)
        if (witnesses.isEmpty()) {
            return
        }
        val waiver = findExactScopeWaiver(waivers, EscapeKind.SCOPE_ASYNC_ESCAPE, sigStr)
        if (waiver != null) {
            recordAppliedWaiver(waiver, appliedWaivers, extraProcessEffects, extraSteadyEffects)
        }
        findings.add(
            ScopeFinding(
                kind = ScopeFindingKind.SCOPE_ASYNC_ESCAPE,
                severity = if (waiver != null) ScopeFindingSeverity.WAIVED else ScopeFindingSeverity.ERROR,
                summary = "Background or async work escapes the thread sandbox",
                detail =
                    "A thread sandbox only restricts work running on that single thread. " +
                        "This method returns an async/reactive result or hands work to another thread or executor, " +
                        "where those OS calls run outside the sandbox without being blocked.",
                witnesses = witnesses.distinct().sorted(),
                waivedById = waiver?.id,
            ),
        )
    }

    private fun evaluateLiveHandleOrPool(
        method: MethodSignature,
        sigStr: String,
        sliceSignals: SliceSignals,
        hierarchy: HierarchyIndex,
        waivers: SbobWaivers,
        findings: MutableList<ScopeFinding>,
        appliedWaivers: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
        extraProcessEffects: MutableSet<JvmEffect>,
        extraSteadyEffects: MutableSet<JvmEffect>,
    ) {
        val witnesses = mutableListOf<String>()
        witnesses.addAll(ScopeSignatureInspector.findLiveHandleSignatureIssues(method, hierarchy))
        witnesses.addAll(sliceSignals.poolWitnesses)
        if (witnesses.isEmpty()) {
            return
        }
        val waiver = findExactScopeWaiver(waivers, EscapeKind.SCOPE_LIVE_HANDLE_OR_POOL, sigStr)
        if (waiver != null) {
            recordAppliedWaiver(waiver, appliedWaivers, extraProcessEffects, extraSteadyEffects)
        }
        findings.add(
            ScopeFinding(
                kind = ScopeFindingKind.SCOPE_LIVE_HANDLE_OR_POOL,
                severity = if (waiver != null) ScopeFindingSeverity.WAIVED else ScopeFindingSeverity.ERROR,
                summary = "Uses an already-open stream, socket, or connection pool",
                detail =
                    "Thread sandboxing restricts opening new files and sockets, not using handles that were already opened. " +
                        "Pass plain data (such as String, bytes, or Path) instead of live streams/connections, " +
                        "or leave pool-backed database and HTTP calls under your whole-app sandbox.",
                witnesses = witnesses.distinct().sorted(),
                waivedById = waiver?.id,
            ),
        )
    }

    private fun evaluateThreadLocals(
        sliceSignals: SliceSignals,
        appIndex: ScopeAppIndex,
        findings: MutableList<ScopeFinding>,
    ) {
        val externalReads =
            sliceSignals.threadLocalReads
                .filter { it.key !in sliceSignals.threadLocalWrites && it.key !in appIndex.selfInitializingThreadLocals }
                .sortedWith(compareBy({ it.key.toString() }, { it.caller.toString() }, { it.lineNumber ?: Int.MAX_VALUE }))
        if (externalReads.isEmpty()) {
            return
        }
        val witnesses =
            externalReads
                .map { read ->
                    val loc = formatSourceLocation(read.caller, read.lineNumber, appIndex)
                    val scopeNote = if (read.key in appIndex.appThreadLocalWriters) "populated elsewhere in your app" else "not populated inside this method"
                    "$loc reads ${read.key} ($scopeNote)"
                }.distinct()
        findings.add(
            ScopeFinding(
                kind = ScopeFindingKind.CALLER_THREAD_LOCAL_READ,
                severity = ScopeFindingSeverity.WARNING,
                summary = "Reads ThreadLocal state that does not cross to the sandbox thread",
                detail =
                    "Running @SbobScope hops to a fresh platform thread, so caller ThreadLocal values " +
                        "(such as active transactions, security context, request scope, or logging MDC) will be missing or null. " +
                        "Pass the values you need as plain method arguments instead.",
                witnesses = witnesses,
            ),
        )
    }

    private fun evaluateNativeOrFfi(
        slice: LocalSliceOutcome,
        sliceSignals: SliceSignals,
        findings: MutableList<ScopeFinding>,
    ) {
        val witnesses = sortedSetOf<String>()
        slice.nativeMethods.forEach { witnesses.add("Native method: ${ScopeSignatureInspector.formatDisplaySignature(it)}") }
        slice.escapeFindings
            .filter { it.type == RtaCallGraphEngine.EscapeType.FFI_DOWNCALL }
            .forEach { witnesses.add("Foreign function call in ${ScopeSignatureInspector.formatDisplaySignature(it.caller)}") }
        if (witnesses.isEmpty() && (sliceSignals.hasFfiDowncall || JvmEffect.JVM_EFFECT_FFI_DOWNCALL in slice.effects)) {
            witnesses.add("Reachable foreign function downcall inside this method")
        }
        if (witnesses.isEmpty()) {
            return
        }
        findings.add(
            ScopeFinding(
                kind = ScopeFindingKind.SHARED_HEAP_NATIVE_CODE,
                severity = ScopeFindingSeverity.WARNING,
                summary = "Reaches native or foreign-function code in shared process memory",
                detail =
                    "A thread sandbox shares memory with the rest of your JVM. " +
                        "If native code handles untrusted input and crashes or corrupts memory, the whole app is affected. " +
                        "Consider running it in a separate process (:portals:* or MazewallProcess) instead.",
                witnesses = witnesses.toList(),
            ),
        )
    }

    private fun evaluateLoopCallSites(
        method: MethodSignature,
        appIndex: ScopeAppIndex,
        findings: MutableList<ScopeFinding>,
    ) {
        val loopSites = appIndex.loopCallSitesFor(method)
        if (loopSites.isEmpty()) {
            return
        }
        findings.add(
            ScopeFinding(
                kind = ScopeFindingKind.CALLED_IN_LOOP,
                severity = ScopeFindingSeverity.WARNING,
                summary = "Called inside a loop (thread-per-call overhead)",
                detail =
                    "Each @SbobScope call spawns a fresh OS platform thread. Calling it inside a loop can hurt throughput; " +
                        "consider isolating the outer batch method once instead of the inner item method.",
                witnesses = loopSites.map { formatCallWitness(it, appIndex) }.distinct(),
            ),
        )
    }

    private fun chooseVerdict(
        findings: List<ScopeFinding>,
        hasCleanupTips: Boolean,
    ): ScopeSuitabilityVerdict =
        when {
            findings.any { it.severity == ScopeFindingSeverity.ERROR } -> ScopeSuitabilityVerdict.DO_NOT_USE_SBOB_SCOPE
            findings.any { it.severity == ScopeFindingSeverity.WAIVED } -> ScopeSuitabilityVerdict.ALLOWED_VIA_WAIVER
            findings.any { it.kind == ScopeFindingKind.SHARED_HEAP_NATIVE_CODE } -> ScopeSuitabilityVerdict.BETTER_AS_PORTAL_PROCESS
            findings.any { it.kind == ScopeFindingKind.NO_EXTRA_OS_RESTRICTION } && !hasCleanupTips -> ScopeSuitabilityVerdict.LOW_VALUE_SCOPE
            else -> ScopeSuitabilityVerdict.GOOD_CANDIDATE
        }

    private fun findExactScopeWaiver(
        waivers: SbobWaivers,
        kind: EscapeKind,
        methodSignature: String,
    ): SbobWaivers.WaiverEntry? = waivers.waivers.firstOrNull { it.escapeKind == kind && it.caller == methodSignature }

    private fun recordAppliedWaiver(
        waiver: SbobWaivers.WaiverEntry,
        appliedWaivers: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
        extraProcessEffects: MutableSet<JvmEffect>,
        extraSteadyEffects: MutableSet<JvmEffect>,
    ) {
        appliedWaivers.putIfAbsent(
            waiver.id,
            SbobJvmProfile.AppliedWaiver(
                id = waiver.id,
                sha256 = waiver.auditDigest(),
                expiresOnUtc = waiver.expiresOnUtc,
            ),
        )
        extraProcessEffects.addAll(waiver.declaredEffects)
        extraSteadyEffects.addAll(waiver.steadyStateEffects ?: waiver.declaredEffects)
    }

    private fun formatCallWitness(
        call: MethodCallWitness,
        appIndex: ScopeAppIndex,
    ): String = "${formatSourceLocation(call.caller, call.lineNumber, appIndex)} -> ${ScopeSignatureInspector.formatShortCall(call.callee)}"

    private fun formatSourceLocation(
        caller: MethodSignature,
        lineNumber: Int?,
        appIndex: ScopeAppIndex,
    ): String {
        val fileName = appIndex.sourceFileOf(caller.owner) ?: "${caller.owner.substringAfterLast('/')}.class"
        return if (lineNumber != null) "$fileName:$lineNumber" else "$fileName (${caller.name})"
    }
}
