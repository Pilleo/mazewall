package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ControlReadinessStatus
import dev.mazewall.sbob.core.EnforcementControl
import dev.mazewall.sbob.core.XrayControlReadinessDiff
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayEnforcementReadiness
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayReport
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Rendering and diff helper functions for [XrayEnforcementReadiness] and [XrayControlReadinessDiff]. */
internal object XrayReadinessRendererSupport {
    const val RULE_READINESS_REGRESSION = "SBOB_XRAY_READINESS_REGRESSION"
    const val RULE_READINESS_DESCRIPTION =
        "Per-process enforcement readiness regressed to a higher risk rank or non-JVM image content escalated from zero."

    fun diffReadiness(
        baseline: XrayReport,
        candidate: XrayReport,
    ): Pair<List<XrayControlReadinessDiff>, Boolean> {
        val baseReadiness = baseline.enforcementReadiness()
        val candReadiness = candidate.enforcementReadiness()
        val diffs =
            EnforcementControl.entries.map { control ->
                val baseStatus = baseReadiness.statusFor(control)
                val candStatus = candReadiness.statusFor(control)
                val baseBlockers = baseStatus.blockingArtifacts.toSet()
                val candBlockers = candStatus.blockingArtifacts.toSet()
                val isCaveatOnly = isIsolatedCaveatOnly(baseline, candidate, baseStatus, candStatus)
                XrayControlReadinessDiff(
                    control = control,
                    baselineTier = baseStatus.tier,
                    candidateTier = candStatus.tier,
                    addedBlockers = candStatus.blockingArtifacts.filter { it !in baseBlockers },
                    removedBlockers = baseStatus.blockingArtifacts.filter { it !in candBlockers },
                    regressed = candStatus.tier.rank > baseStatus.tier.rank && !isCaveatOnly,
                )
            }
        val nonJvmEscalated = isNonJvmFileCountEscalated(baseline, candidate)
        return diffs to nonJvmEscalated
    }

    private fun isIsolatedCaveatOnly(
        baseline: XrayReport,
        candidate: XrayReport,
        baseStatus: ControlReadinessStatus,
        candStatus: ControlReadinessStatus,
    ): Boolean =
        baseStatus.tier.rank == 0 &&
            candStatus.tier.rank == 1 &&
            baseline.artifacts.size < 2 &&
            candidate.artifacts.size >= 2 &&
            candStatus.blockingArtifacts.isEmpty() &&
            (candStatus.caveats.toSet() - baseStatus.caveats.toSet()) ==
            setOf(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS.name) &&
            candidate.guaranteeGaps.all {
                it.code != XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS || it.subject == "<scan>"
            }

    private fun isNonJvmFileCountEscalated(
        baseline: XrayReport,
        candidate: XrayReport,
    ): Boolean {
        val baseCtx = baseline.imageContext ?: return false
        val candCtx = candidate.imageContext ?: return false
        return baseCtx.nonJvmFileCount == 0 && candCtx.nonJvmFileCount > 0
    }

    fun readinessJson(readiness: XrayEnforcementReadiness): JsonObject =
        buildJsonObject {
            readiness.runsAsRootAdvisory?.let { put("runsAsRootAdvisory", it) }
            put("controls", buildJsonArray { readiness.controls.forEach { add(controlJson(it)) } })
        }

    private fun controlJson(status: ControlReadinessStatus): JsonObject =
        buildJsonObject {
            put("control", status.control.name)
            put("tier", status.tier.name)
            put("rank", status.tier.rank)
            put("blockingArtifacts", strArr(status.blockingArtifacts))
            put("appReachableBlockingArtifacts", strArr(status.appReachableBlockingArtifacts))
            put("jarOnlyBlockingArtifacts", strArr(status.jarOnlyBlockingArtifacts))
            put("clinitBlockerCount", status.clinitBlockerCount)
            put("nonClinitBlockerCount", status.nonClinitBlockerCount)
            put("caveats", strArr(status.caveats))
            put("rationale", status.rationale)
        }

    fun readinessDiffsJson(diffs: List<XrayControlReadinessDiff>): JsonArray =
        buildJsonArray {
            diffs.forEach { d ->
                add(
                    buildJsonObject {
                        put("control", d.control.name)
                        put("baselineTier", d.baselineTier.name)
                        put("baselineRank", d.baselineTier.rank)
                        put("candidateTier", d.candidateTier.name)
                        put("candidateRank", d.candidateTier.rank)
                        put("addedBlockers", strArr(d.addedBlockers))
                        put("removedBlockers", strArr(d.removedBlockers))
                        put("regressed", d.regressed)
                    },
                )
            }
        }

    fun appendTextReadiness(
        sb: StringBuilder,
        readiness: XrayEnforcementReadiness,
    ) {
        val rootSuffix = readiness.runsAsRootAdvisory?.let { " (advisory: runsAsRoot=$it)" }.orEmpty()
        sb.appendLine("ENFORCEMENT READINESS$rootSuffix")
        for (status in readiness.controls) {
            val reachSuffix = formatReachabilityBreakdown(status)
            sb.appendLine(
                "  ${status.control.name}: ${status.tier.name} (rank=${status.tier.rank}) — " +
                    "${MarkdownSanitizer.sanitizeTerminal(status.rationale)}$reachSuffix",
            )
        }
    }

    fun appendMarkdownReadiness(
        sb: StringBuilder,
        readiness: XrayEnforcementReadiness,
    ) {
        sb.appendLine()
        val advisory = readiness.runsAsRootAdvisory?.let { " _(advisory: `runsAsRoot=$it`)_" }.orEmpty()
        sb.appendLine("## Enforcement Readiness$advisory")
        sb.appendLine()
        sb.appendLine("| Control | Tier | Rank | Blockers (`<clinit>`/other) | Rationale |")
        sb.appendLine("|---|---|---|---|---|")
        for (status in readiness.controls) {
            val counts = "${status.blockingArtifacts.size} (${status.clinitBlockerCount}/${status.nonClinitBlockerCount})${formatReachabilityBreakdown(status)}"
            sb.appendLine(
                "| `${status.control.name}` | `${status.tier.name}` | `${status.tier.rank}` | $counts | ${MarkdownSanitizer.sanitizeMd(status.rationale)} |",
            )
        }
    }

    private fun formatReachabilityBreakdown(status: ControlReadinessStatus): String {
        if (status.appReachableBlockingArtifacts.isEmpty() && status.jarOnlyBlockingArtifacts.isEmpty()) return ""
        return " (appReachable=${status.appReachableBlockingArtifacts.size}, jarOnly=${status.jarOnlyBlockingArtifacts.size})"
    }

    fun appendTextReadinessDiffs(
        sb: StringBuilder,
        diff: XrayDiffReport,
    ) {
        val changed = diff.readinessDiffs.filter { it.baselineTier != it.candidateTier || it.addedBlockers.isNotEmpty() || it.removedBlockers.isNotEmpty() }
        if (changed.isEmpty() && !diff.nonJvmFileCountEscalated) return
        sb.appendLine("ENFORCEMENT READINESS CHANGES (regressed=${diff.hasReadinessRegression})")
        if (diff.nonJvmFileCountEscalated) sb.appendLine("  + nonJvmFileCount escalated (0 -> >0)")
        for (d in changed) {
            val tag = if (d.regressed) " (REGRESSED)" else ""
            val blockerSummary = formatBlockerDeltaText(d)
            sb.appendLine("  ${d.control.name}: ${d.baselineTier.name} (${d.baselineTier.rank}) -> ${d.candidateTier.name} (${d.candidateTier.rank})$tag$blockerSummary")
        }
        sb.appendLine()
    }

    fun appendMarkdownReadinessDiffs(
        sb: StringBuilder,
        diff: XrayDiffReport,
    ) {
        val changed = diff.readinessDiffs.filter { it.baselineTier != it.candidateTier || it.addedBlockers.isNotEmpty() || it.removedBlockers.isNotEmpty() }
        if (changed.isEmpty() && !diff.nonJvmFileCountEscalated) return
        sb.appendLine()
        sb.appendLine("## Enforcement Readiness Changes")
        sb.appendLine()
        if (diff.nonJvmFileCountEscalated) {
            sb.appendLine("- **Non-JVM image content escalated** (`0 -> >0`).")
            sb.appendLine()
        }
        if (changed.isNotEmpty()) {
            sb.appendLine("| Control | Baseline | Candidate | Regressed | Blockers |")
            sb.appendLine("|---|---|---|---|---|")
            for (d in changed) {
                val delta = formatBlockerDeltaMd(d)
                sb.appendLine(
                    "| `${d.control.name}` | `${d.baselineTier.name}` (${d.baselineTier.rank}) | `${d.candidateTier.name}` (${d.candidateTier.rank}) | `${d.regressed}` | $delta |",
                )
            }
        }
    }

    private fun formatBlockerDeltaText(d: XrayControlReadinessDiff): String =
        buildList {
            if (d.addedBlockers.isNotEmpty()) {
                add("+blockers: ${d.addedBlockers.joinToString(", ") { MarkdownSanitizer.sanitizeTerminal(it) }}")
            }
            if (d.removedBlockers.isNotEmpty()) {
                add("-blockers: ${d.removedBlockers.joinToString(", ") { MarkdownSanitizer.sanitizeTerminal(it) }}")
            }
        }.takeIf { it.isNotEmpty() }?.joinToString("; ", prefix = " [", postfix = "]").orEmpty()

    private fun formatBlockerDeltaMd(d: XrayControlReadinessDiff): String =
        buildList {
            if (d.addedBlockers.isNotEmpty()) {
                add("+" + d.addedBlockers.joinToString(", ") { MarkdownSanitizer.mdCode(it, inTable = true) })
            }
            if (d.removedBlockers.isNotEmpty()) {
                add("-" + d.removedBlockers.joinToString(", ") { MarkdownSanitizer.mdCode(it, inTable = true) })
            }
        }.joinToString("; ").ifEmpty { "—" }

    data class SarifReadinessFinding(
        val level: String,
        val subject: String,
        val message: String,
    )

    fun collectSarifReadinessMessages(diff: XrayDiffReport): List<SarifReadinessFinding> =
        buildList {
            if (diff.nonJvmFileCountEscalated) {
                add(
                    SarifReadinessFinding(
                        level = "error",
                        subject = "<image>",
                        message = "Non-JVM image file count escalated from 0 to >0, introducing unscanned runtime surface.",
                    ),
                )
            }
            diff.readinessDiffs.filter { it.regressed }.forEach { d ->
                val level = if (d.candidateTier.rank <= 1) "warning" else "error"
                val addedSuffix =
                    if (d.addedBlockers.isNotEmpty()) {
                        " (added blockers: ${d.addedBlockers.joinToString(", ") { MarkdownSanitizer.sanitizeTerminal(it) }})"
                    } else {
                        ""
                    }
                add(
                    SarifReadinessFinding(
                        level = level,
                        subject = "<scan>",
                        message =
                            "${d.control.name} readiness regressed from ${d.baselineTier.name} (${d.baselineTier.rank}) " +
                                "to ${d.candidateTier.name} (${d.candidateTier.rank})$addedSuffix.",
                    ),
                )
            }
        }

    private fun strArr(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }
}
