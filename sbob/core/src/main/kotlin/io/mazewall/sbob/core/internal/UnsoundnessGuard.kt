package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.internal.RtaCallGraphEngine.EscapeFinding
import io.mazewall.sbob.core.internal.RtaCallGraphEngine.EscapeType
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobWaivers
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
    )

    fun verify(
        findings: List<EscapeFinding>,
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        waivers: SbobWaivers,
        explicitReferenceDate: LocalDate?,
    ): VerifiedAudit {
        val evalDate = explicitReferenceDate ?: LocalDate.now(ZoneOffset.UTC)
        validateAllWaiverDates(waivers, evalDate)

        val applied = linkedMapOf<String, SbobJvmProfile.AppliedWaiver>()
        for (finding in findings) {
            handleFinding(finding, aotGraph, reachability, callGraph, waivers, applied)
        }
        recordUsedJniWaivers(waivers, callGraph, applied)

        val refDateOut =
            when {
                applied.isNotEmpty() -> evalDate.toString()
                explicitReferenceDate != null -> explicitReferenceDate.toString()
                else -> null
            }
        return VerifiedAudit(
            appliedWaivers = applied.values.sortedBy { it.id },
            effectiveReferenceDateUtc = refDateOut,
        )
    }

    private fun handleFinding(
        finding: EscapeFinding,
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        waivers: SbobWaivers,
        applied: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
    ) {
        when (finding.type) {
            EscapeType.DYNAMIC_CLASS_FOR_NAME ->
                verifyReflectionFinding(finding, aotGraph, reachability, callGraph, waivers, applied)
            EscapeType.UNMODELED_NATIVE ->
                throw SbobFailureException(
                    ExitCode.ERR_UNMODELED_NATIVE_METHOD,
                    finding.detail,
                    callGraph.witnessPath(finding.caller),
                )
            EscapeType.FFI_DOWNCALL ->
                verifyWaivableEscape(finding, EscapeKind.FFI_DOWNCALL, callGraph, waivers, applied)
            EscapeType.DYNAMIC_DEFINE_CLASS,
            EscapeType.UNSAFE_JACKSON_TYPING,
            ->
                throw SbobFailureException(
                    ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                    finding.detail,
                    callGraph.witnessPath(finding.caller),
                )
        }
    }

    private fun recordUsedJniWaivers(
        waivers: SbobWaivers,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        applied: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
    ) {
        val covered = linkedMapOf<String, MutableSet<String>>()
        for (native in callGraph.nativeMethods) {
            val sig = native.toString()
            if (JniLibraryCatalog.findBuiltinForClass(native.owner) != null) {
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
                    runCatching { MethodSignature.parse(waiver.caller) }.getOrNull()?.let { it in callGraph.phaseAMethods } == true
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
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        waivers: SbobWaivers,
        applied: MutableMap<String, SbobJvmProfile.AppliedWaiver>,
    ) {
        val annotatedTargets = aotGraph.reflectiveCallerBindings[finding.caller]
        if (annotatedTargets != null) {
            val missingMetadata = annotatedTargets.filter { it !in reachability.allRegisteredReflectionTargets }
            if (missingMetadata.isEmpty() && annotatedTargets.isNotEmpty()) {
                return
            }
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "@SbobReflectiveCaller on ${finding.caller} targets missing reachability-metadata.json: $missingMetadata",
                callGraph.witnessPath(finding.caller),
            )
        }
        verifyWaivableEscape(finding, EscapeKind.DYNAMIC_CLASS_FOR_NAME, callGraph, waivers, applied)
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
