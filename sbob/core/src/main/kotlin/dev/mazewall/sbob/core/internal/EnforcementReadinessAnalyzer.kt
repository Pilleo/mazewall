package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ControlReadinessStatus
import dev.mazewall.sbob.core.ControlReadinessTier
import dev.mazewall.sbob.core.EnforcementControl
import dev.mazewall.sbob.core.XrayArtifactReport
import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayEnforcementReadiness
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayRiskFlag
import dev.mazewall.sbob.schema.JvmEffect
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Pure, fail-closed analyzer deriving per-control enforcement readiness from an [XrayReport].
 *
 * Calibrated so `NO_NETWORK` covers all 5 `JVM_EFFECT_NET_*` effects, `SHADED_OR_UNIDENTIFIED_ARTIFACT`
 * only escalates to Rank 4 when the artifact actually blocks the control, and `runsAsRoot` stays advisory.
 */
internal object EnforcementReadinessAnalyzer {
    private val networkEffects =
        setOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )
    private val nativeEffects =
        setOf(
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
        )

    private class ControlAccumulator(
        val trackReachability: Boolean,
    ) {
        var tier: ControlReadinessTier = ControlReadinessTier.STATICALLY_CLEAN
        val blockingArtifacts = TreeSet<String>()
        val appReachableBlockingArtifacts = TreeSet<String>()
        val jarOnlyBlockingArtifacts = TreeSet<String>()
        var clinitBlockerCount = 0
        var nonClinitBlockerCount = 0
        val caveats = TreeSet<String>()

        fun raiseTier(candidate: ControlReadinessTier) {
            if (candidate.rank > tier.rank) {
                tier = candidate
            }
        }

        fun recordPostureBlocker(id: String) {
            if (blockingArtifacts.add(id)) {
                nonClinitBlockerCount++
            }
            if (trackReachability) {
                appReachableBlockingArtifacts.add(id)
            }
        }
    }

    fun analyze(report: XrayReport): XrayEnforcementReadiness {
        val trackReachability = hasReachabilityData(report)
        return XrayEnforcementReadiness(
            controls = EnforcementControl.entries.map { control -> evaluateControl(report, control, trackReachability) },
            runsAsRootAdvisory = report.imageContext?.runsAsRoot,
        )
    }

    private fun hasReachabilityData(report: XrayReport): Boolean =
        report.appPackagePrefixes.isNotEmpty() ||
            report.artifacts.any { art ->
                art.appReachableEffects.isNotEmpty() || art.witnesses.any { w -> w.reachability != null }
            }

    private fun evaluateControl(
        report: XrayReport,
        control: EnforcementControl,
        trackReachability: Boolean,
    ): ControlReadinessStatus {
        val acc = ControlAccumulator(trackReachability)
        if (report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED) {
            acc.raiseTier(ControlReadinessTier.INCOMPLETE_SCAN)
            acc.caveats.add("PARTIAL_UNVERIFIED")
        }
        if (report.unanalyzedArtifactCount > 0) {
            acc.raiseTier(ControlReadinessTier.INCOMPLETE_SCAN)
            acc.caveats.add("UNANALYZED_ARTIFACTS:${report.unanalyzedArtifactCount}")
        }
        for (artifact in report.artifacts) {
            evaluateArtifact(artifact, control, acc)
        }
        if (control == EnforcementControl.NO_EXEC && report.imageContext?.shellWrappedEntrypoint == true) {
            acc.recordPostureBlocker("<image>:shell-entrypoint")
            acc.raiseTier(ControlReadinessTier.APP_OR_POSTURE_BLOCKED)
        }
        for (gap in report.guaranteeGaps) {
            evaluateGap(gap, report, control, acc)
        }
        val blockers = acc.blockingArtifacts.toList()
        val caveats = acc.caveats.toList()
        return ControlReadinessStatus(
            control = control,
            tier = acc.tier,
            blockingArtifacts = blockers,
            clinitBlockerCount = acc.clinitBlockerCount,
            nonClinitBlockerCount = acc.nonClinitBlockerCount,
            caveats = caveats,
            rationale = buildRationale(acc.tier, blockers, acc.clinitBlockerCount, acc.nonClinitBlockerCount, caveats),
            appReachableBlockingArtifacts = acc.appReachableBlockingArtifacts.toList(),
            jarOnlyBlockingArtifacts = acc.jarOnlyBlockingArtifacts.toList(),
        )
    }

    private fun evaluateArtifact(
        artifact: XrayArtifactReport,
        control: EnforcementControl,
        acc: ControlAccumulator,
    ) {
        if (!blocksControl(artifact, control)) return
        val clinitBlocked = hasClinitBlocker(artifact, control)
        if (acc.blockingArtifacts.add(artifact.id)) {
            if (clinitBlocked) {
                acc.clinitBlockerCount++
            } else {
                acc.nonClinitBlockerCount++
            }
        }
        if (acc.trackReachability) {
            val isReachableOrProcessWide =
                clinitBlocked ||
                    hasAppReachableControlEffect(artifact, control) ||
                    hasProcessWideNativeBlocker(artifact, control)
            if (isReachableOrProcessWide) {
                acc.appReachableBlockingArtifacts.add(artifact.id)
            } else {
                acc.jarOnlyBlockingArtifacts.add(artifact.id)
            }
        }
        acc.raiseTier(blockerTierFor(artifact))
    }

    private fun hasAppReachableControlEffect(
        artifact: XrayArtifactReport,
        control: EnforcementControl,
    ): Boolean =
        when (control) {
            EnforcementControl.NO_EXEC -> JvmEffect.JVM_EFFECT_PROCESS_EXEC in artifact.appReachableEffects
            EnforcementControl.NO_NETWORK -> artifact.appReachableEffects.any { it in networkEffects }
            EnforcementControl.READ_ONLY_FS -> JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in artifact.appReachableEffects
            EnforcementControl.NO_NATIVE_FFI -> artifact.appReachableEffects.any { it in nativeEffects }
        }

    private fun hasProcessWideNativeBlocker(
        artifact: XrayArtifactReport,
        control: EnforcementControl,
    ): Boolean =
        control == EnforcementControl.NO_NATIVE_FFI &&
            (XrayRiskFlag.NATIVE_OR_FFI_CODE in artifact.riskFlags || artifact.requiresNativeAccess || artifact.bundledNativeLibraries.isNotEmpty())

    private fun blocksControl(
        artifact: XrayArtifactReport,
        control: EnforcementControl,
    ): Boolean =
        when (control) {
            EnforcementControl.NO_EXEC -> JvmEffect.JVM_EFFECT_PROCESS_EXEC in artifact.effects
            EnforcementControl.NO_NETWORK -> artifact.effects.any { it in networkEffects }
            EnforcementControl.READ_ONLY_FS -> JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in artifact.effects
            EnforcementControl.NO_NATIVE_FFI ->
                artifact.effects.any { it in nativeEffects } ||
                    XrayRiskFlag.NATIVE_OR_FFI_CODE in artifact.riskFlags ||
                    artifact.requiresNativeAccess ||
                    artifact.bundledNativeLibraries.isNotEmpty()
        }

    private fun hasClinitBlocker(
        artifact: XrayArtifactReport,
        control: EnforcementControl,
    ): Boolean =
        when (control) {
            EnforcementControl.NO_EXEC -> JvmEffect.JVM_EFFECT_PROCESS_EXEC in artifact.clinitEffects
            EnforcementControl.NO_NETWORK -> artifact.clinitEffects.any { it in networkEffects }
            EnforcementControl.READ_ONLY_FS -> JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in artifact.clinitEffects
            EnforcementControl.NO_NATIVE_FFI -> artifact.clinitEffects.any { it in nativeEffects }
        }

    private fun blockerTierFor(artifact: XrayArtifactReport): ControlReadinessTier =
        when {
            XrayArtifactRole.APP_ARCHIVE in artifact.roles -> ControlReadinessTier.APP_OR_POSTURE_BLOCKED
            artifact.embeddedCoordinates.size > 1 ||
                XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT in artifact.guaranteeGapCodes ->
                ControlReadinessTier.SHADED_OR_UNATTRIBUTED_BLOCKED
            else -> ControlReadinessTier.LIBRARY_ONLY_BLOCKED
        }

    private fun evaluateGap(
        gap: XrayGuaranteeGap,
        report: XrayReport,
        control: EnforcementControl,
        acc: ControlAccumulator,
    ) {
        when (gap.code) {
            XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
            XrayGuaranteeGapCode.UNANALYZED_CLASSFILE,
            -> {
                acc.caveats.add(gap.code.name)
                acc.raiseTier(ControlReadinessTier.INCOMPLETE_SCAN)
            }
            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH -> evaluateUnresolvedJvmPathGap(gap, control, acc)
            XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE -> {
                acc.caveats.add(gap.code.name)
                acc.raiseTier(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED)
            }
            XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED ->
                if (
                    gap.subject != "<image>" ||
                    (report.imageContext?.nonJvmFileCount ?: 0) > 0 ||
                    report.imageContext?.shellWrappedEntrypoint == true
                ) {
                    acc.caveats.add(gap.code.name)
                    acc.raiseTier(ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS)
                }
            XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
            XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH,
            XrayGuaranteeGapCode.UNRESOLVED_ENV_OR_SYSPROP,
            XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK,
            XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
            XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN,
            XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE,
            -> {
                acc.caveats.add(gap.code.name)
                acc.raiseTier(ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS)
            }
            XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE -> Unit
        }
        if (gap.severity == XrayGuaranteeGapSeverity.INCOMPLETE) {
            acc.caveats.add(gap.code.name)
            acc.raiseTier(ControlReadinessTier.INCOMPLETE_SCAN)
        }
    }

    private fun evaluateUnresolvedJvmPathGap(
        gap: XrayGuaranteeGap,
        control: EnforcementControl,
        acc: ControlAccumulator,
    ) {
        if (isNativeAgentGap(gap)) {
            if (control == EnforcementControl.NO_NATIVE_FFI) {
                acc.recordPostureBlocker(gap.subject)
                acc.raiseTier(ControlReadinessTier.APP_OR_POSTURE_BLOCKED)
            } else {
                acc.caveats.add("${gap.code.name}:${gap.subject}")
                acc.raiseTier(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED)
            }
        } else {
            acc.caveats.add("${gap.code.name}:${gap.subject}")
            acc.raiseTier(ControlReadinessTier.INCOMPLETE_SCAN)
        }
    }

    private fun isNativeAgentGap(gap: XrayGuaranteeGap): Boolean = gap.subject.startsWith("-agentlib:") || gap.subject.startsWith("-agentpath:")

    private fun buildRationale(
        tier: ControlReadinessTier,
        blockers: List<String>,
        clinitCount: Int,
        nonClinitCount: Int,
        caveats: List<String>,
    ): String =
        when (tier) {
            ControlReadinessTier.STATICALLY_CLEAN ->
                "Zero static blockers and zero caveats (static analysis only, not runtime proof)."
            ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS ->
                "No direct static blockers; caveats remain: ${caveats.joinToString(", ")}."
            ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED ->
                "Unverified native code boundary obscures this control (${caveats.joinToString(", ")})."
            ControlReadinessTier.LIBRARY_ONLY_BLOCKED ->
                "${blockers.size} library blocker(s) (clinit=$clinitCount, nonClinit=$nonClinitCount)."
            ControlReadinessTier.SHADED_OR_UNATTRIBUTED_BLOCKED ->
                "${blockers.size} blocker(s) incl. shaded/unattributed artifact(s) (clinit=$clinitCount, nonClinit=$nonClinitCount)."
            ControlReadinessTier.APP_OR_POSTURE_BLOCKED ->
                "${blockers.size} blocker(s) incl. app or posture blocker(s) (clinit=$clinitCount, nonClinit=$nonClinitCount)."
            ControlReadinessTier.INCOMPLETE_SCAN ->
                "Incomplete scan or unresolved JVM artifact/path (${caveats.joinToString(", ")})."
        }
}
