package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine.EscapeFinding
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine.EscapeType
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobWaivers
import java.time.LocalDate
import java.time.ZoneOffset

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Stage 4 fail-closed soundness verifier checking reflection escapes, `defineClass`,
 * unsafe Jackson default typing, FFM downcalls, unmodeled JNI, and waiver expirations.
 */
internal object UnsoundnessGuard {
    data class VerifiedAudit(
        val appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
        val effectiveReferenceDateUtc: String?,
        val boundedLibraryEscapes: List<String> = emptyList(),
    )

    private data class VerifyContext(
        val appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        val activeReflectionTargets: Set<String>,
        val callGraph: RtaCallGraphEngine.RtaCallGraphView,
        val waivers: SbobWaivers,
        val strictLibraryClassLoading: Boolean,
        val appClasses: Set<String>,
        val classToLibraryJar: Map<String, String>,
        val hierarchy: HierarchyIndex?,
        val sinkCatalog: SinkCatalogTable = hierarchy?.sinkCatalog ?: SinkCatalog.DEFAULT,
        val applied: MutableMap<String, SbobJvmProfile.AppliedWaiver> = linkedMapOf(),
        val boundedEscapes: MutableSet<String> = sortedSetOf(),
    )

    fun verify(
        findings: List<EscapeFinding>,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        waivers: SbobWaivers,
        explicitReferenceDate: LocalDate?,
        strictLibraryClassLoading: Boolean = false,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
        hierarchy: HierarchyIndex? = null,
    ): VerifiedAudit {
        val evalDate = explicitReferenceDate ?: LocalDate.now(ZoneOffset.UTC)
        validateAllWaiverDates(waivers, evalDate)

        val ctx =
            VerifyContext(
                appGraph = appGraph,
                activeReflectionTargets = computeActiveReflectionTargets(reachability, callGraph, hierarchy),
                callGraph = callGraph,
                waivers = waivers,
                strictLibraryClassLoading = strictLibraryClassLoading,
                appClasses = appClasses,
                classToLibraryJar = classToLibraryJar,
                hierarchy = hierarchy,
                sinkCatalog = hierarchy?.sinkCatalog ?: SinkCatalog.DEFAULT,
            )
        for (finding in findings) {
            handleFinding(finding, ctx)
        }
        recordUsedJniWaivers(waivers, callGraph, ctx.appClasses, ctx.classToLibraryJar, ctx.applied)

        val refDateOut =
            when {
                ctx.applied.isNotEmpty() -> evalDate.toString()
                explicitReferenceDate != null -> explicitReferenceDate.toString()
                else -> null
            }
        return VerifiedAudit(
            appliedWaivers = ctx.applied.values.sortedBy { it.id },
            effectiveReferenceDateUtc = refDateOut,
            boundedLibraryEscapes = ctx.boundedEscapes.toList(),
        )
    }

    private fun handleFinding(
        finding: EscapeFinding,
        ctx: VerifyContext,
    ) {
        when (finding.type) {
            EscapeType.DYNAMIC_CLASS_FOR_NAME -> handleClassForNameFinding(finding, ctx)
            EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP -> handleMethodHandleLookupFinding(finding, ctx)
            EscapeType.UNMODELED_NATIVE ->
                failEscape(ExitCode.ERR_UNMODELED_NATIVE_METHOD, finding, ctx.callGraph)
            EscapeType.FFI_DOWNCALL ->
                verifyWaivableEscape(finding, EscapeKind.FFI_DOWNCALL, ctx.callGraph, ctx.waivers, ctx.applied)
            EscapeType.DYNAMIC_DEFINE_CLASS ->
                if (finding.isApplicationCode || ctx.strictLibraryClassLoading) {
                    failEscape(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, finding, ctx.callGraph)
                } else {
                    ctx.boundedEscapes.add("DYNAMIC_DEFINE_CLASS:${finding.caller}")
                }
            EscapeType.DYNAMIC_EVAL_OR_JNDI ->
                if (finding.isApplicationCode || ctx.strictLibraryClassLoading) {
                    failEscape(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, finding, ctx.callGraph)
                } else {
                    ctx.boundedEscapes.add("DYNAMIC_EVAL_OR_JNDI:${finding.caller}")
                }
            EscapeType.UNSAFE_JACKSON_TYPING ->
                failEscape(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, finding, ctx.callGraph)
        }
    }

    private fun failEscape(
        exitCode: ExitCode,
        finding: EscapeFinding,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
    ): Nothing = throw SbobFailureException(exitCode, finding.detail, callGraph.witnessPath(finding.caller))

    private fun handleMethodHandleLookupFinding(
        finding: EscapeFinding,
        ctx: VerifyContext,
    ) {
        if (finding.isApplicationCode || ctx.strictLibraryClassLoading || finding.targetsJdkSinkClass) {
            verifyWaivableEscape(finding, EscapeKind.DYNAMIC_CLASS_FOR_NAME, ctx.callGraph, ctx.waivers, ctx.applied)
            return
        }
        val callerStr = finding.caller.toString()
        val match = ctx.waivers.waivers.firstOrNull {
            it.escapeKind == EscapeKind.DYNAMIC_CLASS_FOR_NAME && it.caller == callerStr
        }
        if (match != null) {
            ctx.applied[match.id] = toAppliedWaiver(match)
            return
        }
        ctx.boundedEscapes.add("DYNAMIC_METHOD_HANDLE_LOOKUP:${finding.caller}")
    }

    private fun handleClassForNameFinding(
        finding: EscapeFinding,
        ctx: VerifyContext,
    ) {
        if (finding.isApplicationCode || ctx.strictLibraryClassLoading) {
            verifyReflectionFinding(finding, ctx)
            return
        }
        val annotatedTargets = ctx.appGraph.reflectiveCallerBindings[finding.caller]
        if (annotatedTargets != null &&
            annotatedTargets.isNotEmpty() &&
            annotatedTargets.none { isJdkSinkTarget(it, ctx.hierarchy, ctx.sinkCatalog) } &&
            annotatedTargets.all { it in ctx.activeReflectionTargets }
        ) {
            return
        }
        val callerStr = finding.caller.toString()
        val match = ctx.waivers.waivers.firstOrNull {
            it.escapeKind == EscapeKind.DYNAMIC_CLASS_FOR_NAME && it.caller == callerStr
        }
        if (match != null) {
            ctx.applied[match.id] = toAppliedWaiver(match)
            return
        }
        ctx.boundedEscapes.add("DYNAMIC_CLASS_FOR_NAME:${finding.caller}")
    }

    private fun computeActiveReflectionTargets(
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        hierarchy: HierarchyIndex?,
    ): Set<String> {
        val active = HashSet<String>(reachability.allRegisteredReflectionTargets)
        val reached = callGraph.reachableClasses
        for ((trigger, targets) in reachability.conditionalReflectionByTrigger) {
            val isTriggered =
                trigger in reached ||
                    (hierarchy != null && reached.any { trigger in hierarchy.supertypesPlusSelf(it) })
            if (isTriggered) {
                active.addAll(targets)
            }
        }
        return active
    }

    private fun isJdkSinkTarget(
        internalName: String,
        hierarchy: HierarchyIndex?,
        sinkCatalog: SinkCatalogTable = hierarchy?.sinkCatalog ?: SinkCatalog.DEFAULT,
    ): Boolean =
        internalName in sinkCatalog.knownSinkOwners ||
            hierarchy?.supertypesPlusSelf(internalName)?.any { it in sinkCatalog.knownSinkOwners } == true

    private fun recordUsedJniWaivers(
        waivers: SbobWaivers,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        appClasses: Set<String>,
        classToLibraryJar: Map<String, String>,
        applied: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
    ) {
        val covered = linkedMapOf<String, MutableSet<String>>()
        for (native in callGraph.nativeMethods) {
            val sig = native.toString()
            if (JniLibraryCatalog.findBuiltinForClass(native.owner, appClasses, classToLibraryJar) != null) {
                continue
            }
            JniLibraryCatalog.resolveWaiver(sig, waivers)?.let { waiver ->
                covered.getOrPut(waiver.id) { sortedSetOf() }.add(sig)
            }
        }
        for (waiver in waivers.waivers) {
            if (waiver.escapeKind != EscapeKind.JNI_NATIVE_SUMMARY) {
                continue
            }
            val hits = covered[waiver.id].orEmpty()
            val exactReached =
                !waiver.isWildcard &&
                    MethodSignature.parseOrNull(waiver.caller)?.let { it in callGraph.phaseAMethods } == true
            if (hits.isNotEmpty() || exactReached) {
                applied[waiver.id] = toAppliedWaiver(waiver, if (waiver.isWildcard) hits.sorted() else emptyList())
            }
        }
    }

    private fun validateAllWaiverDates(
        waivers: SbobWaivers,
        evalDate: LocalDate,
    ) {
        for (entry in waivers.waivers) {
            if (entry.isExpiredOn(evalDate)) {
                val exp = entry.expiresOnUtc.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_EXPIRED_WAIVER,
                    "Waiver '${entry.id}' for '${entry.caller}' expired on $exp (ref date: $evalDate)",
                )
            }
        }
    }

    private fun verifyReflectionFinding(
        finding: EscapeFinding,
        ctx: VerifyContext,
    ) {
        val annotatedTargets = ctx.appGraph.reflectiveCallerBindings[finding.caller]
        if (annotatedTargets != null) {
            val jdkSinkTargets = annotatedTargets.filter { isJdkSinkTarget(it, ctx.hierarchy, ctx.sinkCatalog) }
            if (jdkSinkTargets.isNotEmpty()) {
                throw SbobFailureException(
                    ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                    "@SbobReflectiveCaller on ${finding.caller} cannot authorize JDK sink classes: $jdkSinkTargets",
                    ctx.callGraph.witnessPath(finding.caller),
                )
            }
            val missingMetadata = annotatedTargets.filter { it !in ctx.activeReflectionTargets }
            if (missingMetadata.isEmpty() && annotatedTargets.isNotEmpty()) {
                return
            }
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "@SbobReflectiveCaller on ${finding.caller} targets missing reachability-metadata.json: $missingMetadata",
                ctx.callGraph.witnessPath(finding.caller),
            )
        }
        verifyWaivableEscape(finding, EscapeKind.DYNAMIC_CLASS_FOR_NAME, ctx.callGraph, ctx.waivers, ctx.applied)
    }

    private fun verifyWaivableEscape(
        finding: EscapeFinding,
        kind: EscapeKind,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        waivers: SbobWaivers,
        applied: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
    ) {
        val callerStr = finding.caller.toString()
        val match = waivers.waivers.firstOrNull { it.escapeKind == kind && it.caller == callerStr }
            ?: throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                finding.detail,
                callGraph.witnessPath(finding.caller),
            )
        applied[match.id] = toAppliedWaiver(match)
    }

    private fun toAppliedWaiver(
        entry: SbobWaivers.WaiverEntry,
        coveredMethods: List<String> = emptyList(),
    ): SbobJvmProfile.AppliedWaiver =
        SbobJvmProfile.AppliedWaiver(
            id = entry.id,
            sha256 = entry.auditDigest(),
            expiresOnUtc = entry.expiresOnUtc,
            coveredMethods = coveredMethods,
        )
}
