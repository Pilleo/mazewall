package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.XrayComparisonRenderer
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import java.util.Collections
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Aggregated capability nutrition label for one candidate [XrayReport] in a side-by-side comparison. */
public data class XrayComparisonCandidate(
    public val subjectName: String,
    public val completeness: XrayCompleteness,
    public val readinessTier: String,
    public val readinessRank: Int,
    public val effects: Set<JvmEffect>,
    public val clinitEffects: Set<JvmEffect>,
    public val riskFlags: Set<XrayRiskFlag>,
    public val nativeLibraries: Set<String>,
    public val envVars: Set<String>,
    public val readsFullEnv: Boolean,
    public val sysProps: Set<String>,
    public val guaranteeGapCount: Int,
    public val hasDynamicEnv: Boolean = false,
) {
    /** Binary-compatible constructor matching the prior 12-argument signature. */
    public constructor(
        subjectName: String,
        completeness: XrayCompleteness,
        readinessTier: String,
        readinessRank: Int,
        effects: Set<JvmEffect>,
        clinitEffects: Set<JvmEffect>,
        riskFlags: Set<XrayRiskFlag>,
        nativeLibraries: Set<String>,
        envVars: Set<String>,
        readsFullEnv: Boolean,
        sysProps: Set<String>,
        guaranteeGapCount: Int,
    ) : this(
        subjectName = subjectName,
        completeness = completeness,
        readinessTier = readinessTier,
        readinessRank = readinessRank,
        effects = effects,
        clinitEffects = clinitEffects,
        riskFlags = riskFlags,
        nativeLibraries = nativeLibraries,
        envVars = envVars,
        readsFullEnv = readsFullEnv,
        sysProps = sysProps,
        guaranteeGapCount = guaranteeGapCount,
        hasDynamicEnv = false,
    )
}

/** One row in the deterministic capability matrix produced by [XrayLibraryComparator]. */
public data class XrayCapabilityMatrixRow(
    public val capability: String,
    public val kind: String,
    public val statusByCandidate: List<String>,
    public val uniqueToCandidateIndex: Int?,
)

/** Output format for [XrayComparisonReport.render]. */
public enum class XrayComparisonFormat {
    TEXT,
    MARKDOWN,
    JSON,
    HTML,
}

/** Side-by-side comparison report across two or more candidate [XrayReport] snapshots. */
public data class XrayComparisonReport(
    public val candidates: List<XrayComparisonCandidate>,
    public val matrix: List<XrayCapabilityMatrixRow>,
) {
    /** Renders this comparison report in the requested [format]. */
    public fun render(format: XrayComparisonFormat): String =
        when (format) {
            XrayComparisonFormat.TEXT -> toText()
            XrayComparisonFormat.MARKDOWN -> toMarkdown()
            XrayComparisonFormat.JSON -> toJson()
            XrayComparisonFormat.HTML -> toHtml()
        }

    /** Renders a terminal-friendly comparison summary with sanitized untrusted strings. */
    public fun toText(): String = XrayComparisonRenderer.renderText(this)

    /** Renders a GitHub-flavored Markdown comparison table with sanitized cells. */
    public fun toMarkdown(): String = XrayComparisonRenderer.renderMarkdown(this)

    /** Renders a deterministic reflection-free JSON comparison payload. */
    public fun toJson(): String = XrayComparisonRenderer.renderJson(this)

    /** Renders a self-contained offline interactive HTML comparison report. */
    public fun toHtml(): String = XrayComparisonRenderer.renderHtml(this)
}

/** Computes side-by-side capability and readiness comparisons across candidate [XrayReport] instances. */
public object XrayLibraryComparator {
    private const val MIN_CANDIDATES = 2
    private const val KIND_EFFECT = "EFFECT"
    private const val KIND_RISK_FLAG = "RISK_FLAG"
    private const val STATUS_CLINIT = "CLINIT"
    private const val STATUS_YES = "YES"
    private const val STATUS_NO = "NO"

    /**
     * Compares [reports] side-by-side, requiring at least two candidate reports.
     * Fails closed with [ExitCode.ERR_INVALID_CONFIGURATION] when fewer than two reports are provided.
     */
    public fun compare(reports: List<XrayReport>): XrayComparisonReport {
        if (reports.size < MIN_CANDIDATES) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "xray-compare requires at least $MIN_CANDIDATES reports (got ${reports.size})",
            )
        }
        val candidates = reports.map(::toCandidate)
        val matrix = buildMatrix(candidates)
        return XrayComparisonReport(candidates = candidates, matrix = matrix)
    }

    private fun toCandidate(report: XrayReport): XrayComparisonCandidate {
        val readiness = report.enforcementReadiness()
        val worstControl = readiness.controls.maxByOrNull { it.tier.rank }
        val tier = worstControl?.tier ?: ControlReadinessTier.STATICALLY_CLEAN
        val effects = TreeSet<JvmEffect>(compareBy { it.name })
        val clinitEffects = TreeSet<JvmEffect>(compareBy { it.name })
        val riskFlags = TreeSet<XrayRiskFlag>(compareBy { it.name })
        val nativeLibraries = TreeSet<String>()
        val envVars = TreeSet<String>()
        val sysProps = TreeSet<String>()
        var readsFullEnv = false
        var hasDynamicEnv = false
        for (artifact in report.artifacts) {
            effects.addAll(artifact.effects)
            clinitEffects.addAll(artifact.clinitEffects)
            riskFlags.addAll(artifact.riskFlags)
            nativeLibraries.addAll(artifact.bundledNativeLibraries)
            envVars.addAll(artifact.envVars)
            sysProps.addAll(artifact.systemProperties)
            if (artifact.readsFullEnv) readsFullEnv = true
            if (artifact.hasDynamicEnv) hasDynamicEnv = true
        }
        return XrayComparisonCandidate(
            subjectName = report.subjectName,
            completeness = report.completeness,
            readinessTier = tier.name,
            readinessRank = tier.rank,
            effects = Collections.unmodifiableSet(effects),
            clinitEffects = Collections.unmodifiableSet(clinitEffects),
            riskFlags = Collections.unmodifiableSet(riskFlags),
            nativeLibraries = Collections.unmodifiableSet(nativeLibraries),
            envVars = Collections.unmodifiableSet(envVars),
            readsFullEnv = readsFullEnv,
            sysProps = Collections.unmodifiableSet(sysProps),
            guaranteeGapCount = report.guaranteeGaps.size,
            hasDynamicEnv = hasDynamicEnv,
        )
    }

    private fun buildMatrix(candidates: List<XrayComparisonCandidate>): List<XrayCapabilityMatrixRow> {
        val allEffects = TreeSet<JvmEffect>(compareBy { it.name })
        val allRiskFlags = TreeSet<XrayRiskFlag>(compareBy { it.name })
        for (candidate in candidates) {
            allEffects.addAll(candidate.effects)
            allEffects.addAll(candidate.clinitEffects)
            allRiskFlags.addAll(candidate.riskFlags)
        }
        return buildList {
            for (effect in allEffects) {
                val statuses =
                    candidates.map { candidate ->
                        when {
                            effect in candidate.clinitEffects -> STATUS_CLINIT
                            effect in candidate.effects -> STATUS_YES
                            else -> STATUS_NO
                        }
                    }
                add(matrixRow(effect.name, KIND_EFFECT, statuses))
            }
            for (flag in allRiskFlags) {
                val statuses = candidates.map { candidate -> if (flag in candidate.riskFlags) STATUS_YES else STATUS_NO }
                add(matrixRow(flag.name, KIND_RISK_FLAG, statuses))
            }
        }
    }

    private fun matrixRow(
        capability: String,
        kind: String,
        statuses: List<String>,
    ): XrayCapabilityMatrixRow {
        val activeIndices = statuses.indices.filter { idx -> statuses[idx] != STATUS_NO }
        val uniqueIndex = if (activeIndices.size == 1) activeIndices[0] else null
        return XrayCapabilityMatrixRow(
            capability = capability,
            kind = kind,
            statusByCandidate = statuses,
            uniqueToCandidateIndex = uniqueIndex,
        )
    }
}
