package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayCapabilityMatrixRow
import dev.mazewall.sbob.core.XrayComparisonCandidate
import dev.mazewall.sbob.core.XrayComparisonReport
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Deterministic, reflection-free renderers for [XrayComparisonReport] (`text`, `markdown`, `json`, and offline HTML). */
internal object XrayComparisonRenderer {
    private const val HTML_TEMPLATE_PATH = "/dev/mazewall/sbob/core/xray-compare-report.html"
    private const val HTML_DATA_PLACEHOLDER = "/*__SBOB_XRAY_COMPARE_JSON__*/"

    fun renderHtml(report: XrayComparisonReport): String = XrayHtmlTemplateSupport.renderInlineJsonHtml(HTML_TEMPLATE_PATH, HTML_DATA_PLACEHOLDER, renderJson(report))

    fun renderText(report: XrayComparisonReport): String =
        buildString {
            appendLine("SBoB X-Ray Comparison (${report.candidates.size} candidates)")
            appendLine("Static comparison only; offline bytecode analysis cannot guarantee absence of dynamic, reflective, native, or non-JVM behavior.")
            appendLine()
            appendLine("CANDIDATES")
            report.candidates.forEachIndexed { idx, candidate ->
                appendTextCandidate(this, idx, candidate)
            }
            appendLine()
            appendLine("CAPABILITY MATRIX (${report.matrix.size} rows)")
            if (report.matrix.isEmpty()) {
                appendLine("  (no OS effects or risk flags detected)")
            } else {
                for (row in report.matrix) {
                    appendTextMatrixRow(this, row, report.candidates)
                }
            }
        }

    fun renderMarkdown(report: XrayComparisonReport): String =
        buildString {
            appendLine("# SBoB X-Ray Comparison")
            appendLine()
            appendLine("> **Static Comparison Note:** Offline bytecode analysis cannot guarantee absence of dynamic, reflective, native, or non-JVM behavior.")
            appendLine()
            appendMarkdownCandidates(this, report.candidates)
            appendLine()
            appendMarkdownMatrix(this, report)
        }

    fun renderJson(report: XrayComparisonReport): String =
        buildJsonObject {
            put("candidates", buildJsonArray { report.candidates.forEach { add(candidateJson(it)) } })
            put("matrix", buildJsonArray { report.matrix.forEach { add(matrixRowJson(it)) } })
        }.toString()

    private fun appendTextCandidate(
        sb: StringBuilder,
        index: Int,
        candidate: XrayComparisonCandidate,
    ) {
        val envSummary = formatEnvSummary(candidate)
        sb.appendLine(
            "  [${index + 1}] ${term(candidate.subjectName)} | " +
                "completeness=${candidate.completeness.name} | " +
                "readiness=${candidate.readinessTier}(${candidate.readinessRank}) | " +
                "effects=${candidate.effects.size} | " +
                "clinit=${candidate.clinitEffects.size} | " +
                "riskFlags=${candidate.riskFlags.size} | " +
                "nativeLibs=${candidate.nativeLibraries.size} | " +
                "env=$envSummary | " +
                "sysProps=${candidate.sysProps.size} | " +
                "gaps=${candidate.guaranteeGapCount}",
        )
    }

    private fun appendTextMatrixRow(
        sb: StringBuilder,
        row: XrayCapabilityMatrixRow,
        candidates: List<XrayComparisonCandidate>,
    ) {
        val statuses =
            row.statusByCandidate
                .mapIndexed { idx, status ->
                    "${idx + 1}:$status"
                }.joinToString(", ")
        val uniqueSuffix =
            row.uniqueToCandidateIndex
                ?.let { idx ->
                    " [unique to ${term(candidates[idx].subjectName)}]"
                }.orEmpty()
        sb.appendLine("  [${row.kind}] ${row.capability}: $statuses$uniqueSuffix")
    }

    private fun appendMarkdownCandidates(
        sb: StringBuilder,
        candidates: List<XrayComparisonCandidate>,
    ) {
        sb.appendLine("## Candidates (${candidates.size})")
        sb.appendLine()
        sb.appendLine("| Candidate | Completeness | Readiness | Effects | `<clinit>` | Risk Flags | Native Libs | Env Reads | SysProps | Gaps |")
        sb.appendLine("|---|---|---|---|---|---|---|---|---|---|")
        for (c in candidates) {
            val envCell = MarkdownSanitizer.sanitizeMd(formatEnvSummary(c))
            sb.appendLine(
                "| ${mdTableCode(c.subjectName)} | `${c.completeness.name}` | `${c.readinessTier}` (${c.readinessRank}) | " +
                    "`${c.effects.size}` | `${c.clinitEffects.size}` | `${c.riskFlags.size}` | `${c.nativeLibraries.size}` | " +
                    "$envCell | `${c.sysProps.size}` | `${c.guaranteeGapCount}` |",
            )
        }
    }

    private fun appendMarkdownMatrix(
        sb: StringBuilder,
        report: XrayComparisonReport,
    ) {
        sb.appendLine("## Capability Matrix")
        sb.appendLine()
        if (report.matrix.isEmpty()) {
            sb.appendLine("_No OS effects or risk flags detected._")
            return
        }
        val candidateHeaders = report.candidates.joinToString(" | ") { mdTableCode(it.subjectName) }
        val separator = List(report.candidates.size) { "---" }.joinToString("|")
        sb.appendLine("| Capability | Kind | $candidateHeaders | Unique To |")
        sb.appendLine("|---|---|$separator|---|")
        for (row in report.matrix) {
            val cells = row.statusByCandidate.joinToString(" | ") { "`$it`" }
            val unique = row.uniqueToCandidateIndex?.let { mdTableCode(report.candidates[it].subjectName) } ?: "—"
            sb.appendLine("| `${row.capability}` | `${row.kind}` | $cells | $unique |")
        }
    }

    private fun formatEnvSummary(candidate: XrayComparisonCandidate): String {
        val dynSuffix = if (candidate.hasDynamicEnv) "(+dyn)" else ""
        return when {
            candidate.readsFullEnv && candidate.envVars.isNotEmpty() -> "${candidate.envVars.size}+<System.getenv()>$dynSuffix"
            candidate.readsFullEnv -> "<System.getenv()>$dynSuffix"
            candidate.hasDynamicEnv && candidate.envVars.isNotEmpty() -> "${candidate.envVars.size}$dynSuffix"
            candidate.hasDynamicEnv -> "dyn"
            else -> candidate.envVars.size.toString()
        }
    }

    private fun candidateJson(candidate: XrayComparisonCandidate): JsonObject =
        buildJsonObject {
            put("subjectName", candidate.subjectName)
            put("completeness", candidate.completeness.name)
            put("readinessTier", candidate.readinessTier)
            put("readinessRank", candidate.readinessRank)
            put("effects", XrayReportRenderer.stringArray(candidate.effects.map { it.name }))
            put("clinitEffects", XrayReportRenderer.stringArray(candidate.clinitEffects.map { it.name }))
            put("riskFlags", XrayReportRenderer.stringArray(candidate.riskFlags.map { it.name }))
            put("nativeLibraries", XrayReportRenderer.stringArray(candidate.nativeLibraries.toList()))
            put("envVars", XrayReportRenderer.stringArray(candidate.envVars.toList()))
            put("readsFullEnv", candidate.readsFullEnv)
            put("hasDynamicEnv", candidate.hasDynamicEnv)
            put("sysProps", XrayReportRenderer.stringArray(candidate.sysProps.toList()))
            put("guaranteeGapCount", candidate.guaranteeGapCount)
        }

    private fun matrixRowJson(row: XrayCapabilityMatrixRow): JsonObject =
        buildJsonObject {
            put("capability", row.capability)
            put("kind", row.kind)
            put("statusByCandidate", XrayReportRenderer.stringArray(row.statusByCandidate))
            if (row.uniqueToCandidateIndex != null) {
                put("uniqueToCandidateIndex", row.uniqueToCandidateIndex)
            } else {
                put("uniqueToCandidateIndex", JsonNull)
            }
        }

    private fun term(raw: String): String = MarkdownSanitizer.sanitizeTerminal(raw)

    private fun mdTableCode(raw: String): String = MarkdownSanitizer.mdCode(raw, inTable = true)
}
