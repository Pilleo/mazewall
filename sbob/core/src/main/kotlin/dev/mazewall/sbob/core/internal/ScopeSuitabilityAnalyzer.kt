package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.ScopeFinding
import dev.mazewall.sbob.core.ScopeFindingKind
import dev.mazewall.sbob.core.ScopeFindingSeverity
import dev.mazewall.sbob.core.ScopeSuitabilityVerdict
import dev.mazewall.sbob.core.ScopeTargetAssessment
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobWaivers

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
        classToLibraryJar: Map<String, String> = emptyMap(),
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
        val allowedSet = allowedEffects.toSet()
        val blockedEffects = outcome.phaseBEffects.filter { it !in allowedSet }.sortedBy { it.ordinal }
        val cleanupTips =
            ScopeDominatorCutFinder.findCleanupTips(
                root = method,
                slice = slice,
                hierarchy = hierarchy,
                appClasses = appIndex.appClasses,
                sourceFileOf = appIndex::sourceFileOf,
                allowedEffects = allowedSet,
                extraSteadyEffects = extraSteadyEffects,
                classToLibraryJar = classToLibraryJar,
            )

        if (blockedEffects.isEmpty()) {
            findings.add(noExtraRestrictionFinding())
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

        val sortedFindings = sortFindings(findings)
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

    fun finalizeWithSteadyState(
        result: ScopeEvaluationResult,
        mergedSteadyStateEffects: Set<JvmEffect>,
    ): ScopeEvaluationResult {
        val current = result.assessment
        val allowedSet = current.allowedEffects.toSet()
        val blockedEffects = mergedSteadyStateEffects.filter { it !in allowedSet }.sortedBy { it.ordinal }
        val updatedFindings =
            current.findings
                .filterNot { it.kind == ScopeFindingKind.NO_EXTRA_OS_RESTRICTION }
                .toMutableList()
        if (blockedEffects.isEmpty()) {
            updatedFindings.add(noExtraRestrictionFinding())
        }
        val sortedFindings = sortFindings(updatedFindings)
        val verdict = chooseVerdict(sortedFindings, current.cleanupTips.isNotEmpty())
        val updatedAssessment =
            current.copy(
                verdict = verdict,
                verdictHeadline = ScopeSuitabilityFormatter.verdictHeadline(verdict, current.cleanupTips.size, current.appliedWaiverIds),
                blockedEffectsVsSteadyState = blockedEffects,
                findings = sortedFindings,
            )
        return result.copy(assessment = updatedAssessment)
    }

    private fun noExtraRestrictionFinding(): ScopeFinding =
        ScopeFinding(
            kind = ScopeFindingKind.NO_EXTRA_OS_RESTRICTION,
            severity = ScopeFindingSeverity.INFO,
            summary = "No extra OS restriction compared to your running app",
            detail =
                "After startup, this method needs the same OS permissions as the rest of your app, " +
                    "so sandboxing it separately does not lock down any extra OS capability.",
        )

    private fun sortFindings(findings: List<ScopeFinding>): List<ScopeFinding> =
        findings.sortedWith(
            compareBy<ScopeFinding> { it.severity.ordinal }
                .thenBy { it.kind.ordinal }
                .thenBy { it.summary },
        )

    private data class SliceSignals(
        val asyncWitnesses: List<String>,
        val poolWitnesses: List<String>,
        val liveHandleFieldWitnesses: List<String>,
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
        val fieldWitnesses = sortedSetOf<String>()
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
            for (field in sig.liveHandleFieldReads) {
                val loc = formatSourceLocation(field.caller, field.lineNumber, appIndex)
                val ownerShort = field.fieldOwner.substringAfterLast('/')
                fieldWitnesses.add(
                    "$loc reads field $ownerShort.${field.fieldName} " +
                        "(${field.internalType.replace('/', '.')}, a live ${field.matchedHandle.substringAfterLast('/')} handle)",
                )
            }
            tlReads.addAll(sig.threadLocalReads)
            tlWrites.addAll(sig.threadLocalWrites)
            if (sig.hasFfiDowncall) {
                hasFfi = true
            }
        }
        return SliceSignals(asyncWitnesses.toList(), poolWitnesses.toList(), fieldWitnesses.toList(), tlReads, tlWrites, hasFfi)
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
        witnesses.addAll(sliceSignals.liveHandleFieldWitnesses)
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
                .filter { read ->
                    read.key !in sliceSignals.threadLocalWrites &&
                        (read.key !in appIndex.selfInitializingThreadLocals || read.key in appIndex.appThreadLocalWriters)
                }.sortedWith(compareBy({ it.key.toString() }, { it.caller.toString() }, { it.lineNumber ?: Int.MAX_VALUE }))
        if (externalReads.isEmpty()) {
            return
        }
        val witnesses =
            externalReads
                .map { read ->
                    val loc = formatSourceLocation(read.caller, read.lineNumber, appIndex)
                    val scopeNote =
                        if (read.key in appIndex.appThreadLocalWriters) {
                            "populated elsewhere in your app"
                        } else {
                            "not populated inside this method"
                        }
                    "$loc reads ${read.key} ($scopeNote)"
                }.distinct()
        findings.add(
            ScopeFinding(
                kind = ScopeFindingKind.CALLER_THREAD_LOCAL_READ,
                severity = ScopeFindingSeverity.WARNING,
                summary = "Reads ThreadLocal or ScopedValue state that does not cross to the sandbox thread",
                detail =
                    "Running @SbobScope hops to a fresh platform thread, so caller ThreadLocal and ScopedValue bindings " +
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
        val nativeWitnesses = sortedSetOf<String>()
        slice.nativeMethods.forEach { nativeWitnesses.add("Native method: ${ScopeSignatureInspector.formatDisplaySignature(it)}") }
        slice.escapeFindings
            .filter { it.type == RtaCallGraphEngine.EscapeType.FFI_DOWNCALL || it.type == RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE }
            .forEach { nativeWitnesses.add("${escapeLabel(it.type)} in ${ScopeSignatureInspector.formatDisplaySignature(it.caller)}") }
        if (slice.rawSinkSites.any { it.callee.owner == "java/lang/foreign/Linker" && it.callee.name == "upcallStub" }) {
            nativeWitnesses.add("Foreign function upcall stub registration inside this method")
        }
        if (JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in slice.effects) {
            nativeWitnesses.add("Loads a native shared library inside this method")
        }
        if (nativeWitnesses.isEmpty() && (sliceSignals.hasFfiDowncall || JvmEffect.JVM_EFFECT_FFI_DOWNCALL in slice.effects)) {
            nativeWitnesses.add("Reachable foreign function downcall or upcall inside this method")
        }
        if (nativeWitnesses.isNotEmpty()) {
            findings.add(
                ScopeFinding(
                    kind = ScopeFindingKind.SHARED_HEAP_NATIVE_CODE,
                    severity = ScopeFindingSeverity.WARNING,
                    summary = "Reaches native or foreign-function code in shared process memory",
                    detail =
                        "A thread sandbox shares memory with the rest of your JVM. " +
                            "If native code handles untrusted input and crashes or corrupts memory, the whole app is affected. " +
                            "Consider running it in a separate process (:portals:* or MazewallProcess) instead.",
                    witnesses = nativeWitnesses.toList(),
                ),
            )
        }
        evaluateDynamicEscapes(slice, findings)
    }

    private fun evaluateDynamicEscapes(
        slice: LocalSliceOutcome,
        findings: MutableList<ScopeFinding>,
    ) {
        val dynamicWitnesses =
            slice.escapeFindings
                .filter {
                    it.type != RtaCallGraphEngine.EscapeType.FFI_DOWNCALL &&
                        it.type != RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE
                }.map { "${escapeLabel(it.type)} in ${ScopeSignatureInspector.formatDisplaySignature(it.caller)}: ${it.detail}" }
                .distinct()
                .sorted()
        if (dynamicWitnesses.isEmpty()) return
        findings.add(
            ScopeFinding(
                kind = ScopeFindingKind.SHARED_HEAP_NATIVE_CODE,
                severity = ScopeFindingSeverity.WARNING,
                summary = "Dynamic reflection, class loading, or unsafe deserialization prevents full static verification",
                detail =
                    "This method reaches dynamic class loading, reflective lookup, runtime bytecode definition, or unsafe " +
                        "deserialization, so static analysis cannot guarantee every OS call inside the thread sandbox. " +
                        "Remove the dynamic call, narrow it with an explicit waiver, or isolate it in a separate process.",
                witnesses = dynamicWitnesses,
            ),
        )
    }

    private fun escapeLabel(type: RtaCallGraphEngine.EscapeType): String =
        when (type) {
            RtaCallGraphEngine.EscapeType.FFI_DOWNCALL -> "Foreign function call"
            RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE -> "Unmodeled native call"
            RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME -> "Dynamic Class.forName"
            RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP -> "Dynamic MethodHandles lookup"
            RtaCallGraphEngine.EscapeType.DYNAMIC_DEFINE_CLASS -> "Dynamic class definition"
            RtaCallGraphEngine.EscapeType.DYNAMIC_EVAL_OR_JNDI -> "Dynamic scripting, JNDI, or SpEL evaluation"
            RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING -> "Unsafe Jackson polymorphic typing"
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
