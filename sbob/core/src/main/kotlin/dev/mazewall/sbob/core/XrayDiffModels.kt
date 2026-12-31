package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.XrayDiffRenderer
import dev.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Output format for [XrayDiffReport.render]. */
public enum class XrayDiffFormat {
    TEXT,
    MARKDOWN,
    JSON,
    SARIF,
    HTML,
}

/** Classification of a single artifact across baseline and candidate [XrayReport] snapshots. */
public enum class XrayArtifactDiffStatus {
    ADDED,
    REMOVED,
    ESCALATED,
    CHANGED_NO_ESCALATION,
}

/** Per-artifact capability and risk-flag delta computed by [XrayReportDiffer]. */
public data class XrayArtifactDiff(
    public val id: String,
    public val status: XrayArtifactDiffStatus,
    public val baselineVersion: String? = null,
    public val candidateVersion: String? = null,
    public val baselineSha256: String? = null,
    public val candidateSha256: String? = null,
    public val location: String,
    public val roles: List<XrayArtifactRole> = emptyList(),
    public val addedRoles: List<XrayArtifactRole> = emptyList(),
    public val addedEffects: List<JvmEffect> = emptyList(),
    public val removedEffects: List<JvmEffect> = emptyList(),
    public val addedClinitEffects: List<JvmEffect> = emptyList(),
    public val removedClinitEffects: List<JvmEffect> = emptyList(),
    public val addedRiskFlags: List<XrayRiskFlag> = emptyList(),
    public val removedRiskFlags: List<XrayRiskFlag> = emptyList(),
    public val addedEnvVars: List<String> = emptyList(),
    public val removedEnvVars: List<String> = emptyList(),
    public val readsFullEnvEscalated: Boolean = false,
    public val hasDynamicEnvEscalated: Boolean = false,
    public val addedSystemProperties: List<String> = emptyList(),
    public val requiresNativeAccessEscalated: Boolean = false,
    public val addedNativeLibraries: List<String> = emptyList(),
    public val removedNativeLibraries: List<String> = emptyList(),
    public val addedHighImpactRefs: List<String> = emptyList(),
    public val addedGapCodes: List<XrayGuaranteeGapCode> = emptyList(),
    public val newWitnesses: List<XrayWitness> = emptyList(),
    public val isEscalated: Boolean = false,
)

/** Container runtime posture delta across baseline and candidate [XrayImageContext] values. */
public data class XrayImagePostureDiff(
    public val runsAsRootEscalated: Boolean = false,
    public val shellWrappedEntrypointEscalated: Boolean = false,
    public val baselineUser: String? = null,
    public val candidateUser: String? = null,
    public val baselineJdkFeature: Int? = null,
    public val candidateJdkFeature: Int? = null,
    public val addedJvmFlags: List<String> = emptyList(),
    public val removedJvmFlags: List<String> = emptyList(),
    public val addedEnvVarNames: List<String> = emptyList(),
    public val entrypointChanged: Boolean = false,
    public val cmdChanged: Boolean = false,
) {
    /** True when container posture widened to root, shell-wrapped entrypoint, or new JVM flags. */
    public val hasEscalation: Boolean
        get() = runsAsRootEscalated || shellWrappedEntrypointEscalated || addedJvmFlags.isNotEmpty()

    /** True when any container posture attribute changed. */
    public val hasAnyChange: Boolean
        get() =
            hasEscalation ||
                baselineUser != candidateUser ||
                baselineJdkFeature != candidateJdkFeature ||
                removedJvmFlags.isNotEmpty() ||
                addedEnvVarNames.isNotEmpty() ||
                entrypointChanged ||
                cmdChanged
}

/** Per-control enforcement readiness transition computed by [XrayReportDiffer]. */
public data class XrayControlReadinessDiff(
    public val control: EnforcementControl,
    public val baselineTier: ControlReadinessTier,
    public val candidateTier: ControlReadinessTier,
    public val addedBlockers: List<String> = emptyList(),
    public val removedBlockers: List<String> = emptyList(),
    public val regressed: Boolean = false,
)

/** Provenance delta comparing analyzer version and sink catalog digest across two [XrayReport] snapshots. */
public data class XrayProvenanceDiff(
    public val baselineAnalyzerVersion: String?,
    public val candidateAnalyzerVersion: String?,
    public val baselineCatalogSha256: String?,
    public val candidateCatalogSha256: String?,
) {
    /** True when either analyzer version or sink catalog SHA-256 differs between baseline and candidate. */
    public val hasDrift: Boolean
        get() =
            baselineAnalyzerVersion != candidateAnalyzerVersion ||
                baselineCatalogSha256 != candidateCatalogSha256
}

/** Complete capability lockfile diff between a baseline and candidate [XrayReport]. */
public data class XrayDiffReport(
    public val baselineSubject: String,
    public val candidateSubject: String,
    public val baselineCompleteness: XrayCompleteness,
    public val candidateCompleteness: XrayCompleteness,
    public val completenessRegressed: Boolean,
    public val baselineUnanalyzedCount: Int,
    public val candidateUnanalyzedCount: Int,
    public val imagePostureDiff: XrayImagePostureDiff? = null,
    public val addedGlobalGaps: List<XrayGuaranteeGap> = emptyList(),
    public val candidateGuaranteeGaps: List<XrayGuaranteeGap> = emptyList(),
    public val artifactDiffs: List<XrayArtifactDiff> = emptyList(),
    public val unchangedArtifactCount: Int = 0,
    public val readinessDiffs: List<XrayControlReadinessDiff> = emptyList(),
    public val nonJvmFileCountEscalated: Boolean = false,
    public val provenanceDiff: XrayProvenanceDiff? = null,
    public val policyAudit: XrayPolicyAuditSummary? = null,
    public val appPackagePrefixes: List<String> = emptyList(),
) {
    /** Binary-compatible 12-argument constructor omitting readiness, provenance, policy audit, and app prefixes. */
    public constructor(
        baselineSubject: String,
        candidateSubject: String,
        baselineCompleteness: XrayCompleteness,
        candidateCompleteness: XrayCompleteness,
        completenessRegressed: Boolean,
        baselineUnanalyzedCount: Int,
        candidateUnanalyzedCount: Int,
        imagePostureDiff: XrayImagePostureDiff?,
        addedGlobalGaps: List<XrayGuaranteeGap>,
        candidateGuaranteeGaps: List<XrayGuaranteeGap>,
        artifactDiffs: List<XrayArtifactDiff>,
        unchangedArtifactCount: Int,
    ) : this(
        baselineSubject = baselineSubject,
        candidateSubject = candidateSubject,
        baselineCompleteness = baselineCompleteness,
        candidateCompleteness = candidateCompleteness,
        completenessRegressed = completenessRegressed,
        baselineUnanalyzedCount = baselineUnanalyzedCount,
        candidateUnanalyzedCount = candidateUnanalyzedCount,
        imagePostureDiff = imagePostureDiff,
        addedGlobalGaps = addedGlobalGaps,
        candidateGuaranteeGaps = candidateGuaranteeGaps,
        artifactDiffs = artifactDiffs,
        unchangedArtifactCount = unchangedArtifactCount,
        readinessDiffs = emptyList(),
        nonJvmFileCountEscalated = false,
        provenanceDiff = null,
        policyAudit = null,
        appPackagePrefixes = emptyList(),
    )

    /** Binary-compatible 14-argument constructor omitting [provenanceDiff], [policyAudit], and [appPackagePrefixes]. */
    public constructor(
        baselineSubject: String,
        candidateSubject: String,
        baselineCompleteness: XrayCompleteness,
        candidateCompleteness: XrayCompleteness,
        completenessRegressed: Boolean,
        baselineUnanalyzedCount: Int,
        candidateUnanalyzedCount: Int,
        imagePostureDiff: XrayImagePostureDiff?,
        addedGlobalGaps: List<XrayGuaranteeGap>,
        candidateGuaranteeGaps: List<XrayGuaranteeGap>,
        artifactDiffs: List<XrayArtifactDiff>,
        unchangedArtifactCount: Int,
        readinessDiffs: List<XrayControlReadinessDiff>,
        nonJvmFileCountEscalated: Boolean,
    ) : this(
        baselineSubject = baselineSubject,
        candidateSubject = candidateSubject,
        baselineCompleteness = baselineCompleteness,
        candidateCompleteness = candidateCompleteness,
        completenessRegressed = completenessRegressed,
        baselineUnanalyzedCount = baselineUnanalyzedCount,
        candidateUnanalyzedCount = candidateUnanalyzedCount,
        imagePostureDiff = imagePostureDiff,
        addedGlobalGaps = addedGlobalGaps,
        candidateGuaranteeGaps = candidateGuaranteeGaps,
        artifactDiffs = artifactDiffs,
        unchangedArtifactCount = unchangedArtifactCount,
        readinessDiffs = readinessDiffs,
        nonJvmFileCountEscalated = nonJvmFileCountEscalated,
        provenanceDiff = null,
        policyAudit = null,
        appPackagePrefixes = emptyList(),
    )

    /** Binary-compatible 15-argument constructor omitting [policyAudit] and [appPackagePrefixes]. */
    public constructor(
        baselineSubject: String,
        candidateSubject: String,
        baselineCompleteness: XrayCompleteness,
        candidateCompleteness: XrayCompleteness,
        completenessRegressed: Boolean,
        baselineUnanalyzedCount: Int,
        candidateUnanalyzedCount: Int,
        imagePostureDiff: XrayImagePostureDiff?,
        addedGlobalGaps: List<XrayGuaranteeGap>,
        candidateGuaranteeGaps: List<XrayGuaranteeGap>,
        artifactDiffs: List<XrayArtifactDiff>,
        unchangedArtifactCount: Int,
        readinessDiffs: List<XrayControlReadinessDiff>,
        nonJvmFileCountEscalated: Boolean,
        provenanceDiff: XrayProvenanceDiff?,
    ) : this(
        baselineSubject = baselineSubject,
        candidateSubject = candidateSubject,
        baselineCompleteness = baselineCompleteness,
        candidateCompleteness = candidateCompleteness,
        completenessRegressed = completenessRegressed,
        baselineUnanalyzedCount = baselineUnanalyzedCount,
        candidateUnanalyzedCount = candidateUnanalyzedCount,
        imagePostureDiff = imagePostureDiff,
        addedGlobalGaps = addedGlobalGaps,
        candidateGuaranteeGaps = candidateGuaranteeGaps,
        artifactDiffs = artifactDiffs,
        unchangedArtifactCount = unchangedArtifactCount,
        readinessDiffs = readinessDiffs,
        nonJvmFileCountEscalated = nonJvmFileCountEscalated,
        provenanceDiff = provenanceDiff,
        policyAudit = null,
        appPackagePrefixes = emptyList(),
    )

    /** True when any enforcement control regressed to a higher risk rank or non-JVM image content crossed `0 -> >0`. */
    public val hasReadinessRegression: Boolean
        get() = nonJvmFileCountEscalated || readinessDiffs.any { it.regressed }

    /** True when any completeness, posture, readiness, global-gap, or artifact escalation was detected. */
    public val hasEscalation: Boolean
        get() =
            completenessRegressed ||
                candidateUnanalyzedCount > baselineUnanalyzedCount ||
                imagePostureDiff?.hasEscalation == true ||
                hasReadinessRegression ||
                addedGlobalGaps.any { it.severity != XrayGuaranteeGapSeverity.LIMITATION } ||
                artifactDiffs.any { it.isEscalated }

    /** Count of escalated artifact diffs. */
    public val escalatedArtifactCount: Int
        get() = artifactDiffs.count { it.isEscalated }

    /** Renders this diff report in the requested [format]. */
    public fun render(format: XrayDiffFormat): String =
        when (format) {
            XrayDiffFormat.TEXT -> toText()
            XrayDiffFormat.MARKDOWN -> toMarkdown()
            XrayDiffFormat.JSON -> toJson()
            XrayDiffFormat.SARIF -> toSarif()
            XrayDiffFormat.HTML -> toHtml()
        }

    /** Renders a terminal-friendly diff summary keeping static guarantee disclaimers visible. */
    public fun toText(): String = XrayDiffRenderer.renderText(this)

    /** Renders a GitHub PR-comment-ready Markdown diff summary. */
    public fun toMarkdown(): String = XrayDiffRenderer.renderMarkdown(this)

    /** Renders a deterministic reflection-free JSON payload. */
    public fun toJson(): String = XrayDiffRenderer.renderJson(this)

    /** Renders a SARIF 2.1.0 code-scanning report covering detected escalations. */
    public fun toSarif(): String = XrayDiffRenderer.renderSarif(this)

    /** Renders a self-contained offline interactive HTML diff report. */
    public fun toHtml(): String = XrayDiffRenderer.renderHtml(this)

    /** Renders a deterministic advisory `xray-policy.yaml` snippet covering suppressible escalations, or `null` if none exist. */
    public fun renderSuggestedPolicyYaml(): String? =
        dev.mazewall.sbob.core.internal.XrayPolicySnippetGenerator
            .renderSuggestedPolicyYaml(this)
}
