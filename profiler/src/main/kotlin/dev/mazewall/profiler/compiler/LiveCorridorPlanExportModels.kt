@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorProvenance
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import dev.mazewall.profiler.api.ProfileCollectorKind
import java.nio.file.Path

internal data class LiveCorridorExportOptions(
    val entry: LiveCorridorFrame,
    val pinnedJars: List<PinnedJarSpec>,
    val readRoot: Path? = null,
    val writeRoot: Path? = null,
)

internal data class SkippedCorridorCandidate(
    val syscall: String,
    val topFrame: String?,
    val reason: String,
)

internal data class ExportedFrameReview(
    val frame: LiveCorridorFrame,
    val originLabel: String,
    val isBridge: Boolean,
)

internal data class ExportedCorridorReview(
    val route: LiveCorridorRoute,
    val frames: List<ExportedFrameReview>,
    val access: LiveCorridorAccess = LiveCorridorAccess.READ,
)

internal data class LiveCorridorReviewSummary(
    val collectorKind: ProfileCollectorKind,
    val complete: Boolean,
    val coverageWarnings: List<String>,
    val provenance: LiveCorridorProvenance,
    val entry: LiveCorridorFrame,
    val pinnedArtifacts: List<PinnedPlanArtifact>,
    val corridors: List<ExportedCorridorReview>,
    val skipped: List<SkippedCorridorCandidate>,
    val unmediatedSyscalls: Set<String> = emptySet(),
) {
    fun formatReviewReport(planSha256: String?): String =
        buildString {
            val banner =
                if (collectorKind == ProfileCollectorKind.EBPF) {
                    "UNTRUSTED OBSERVATIONAL SEED — OPERATOR REVIEW REQUIRED"
                } else {
                    "OBSERVATIONAL SEED — OPERATOR REVIEW REQUIRED"
                }
            appendLine("=== $banner ===")
            appendLine("strategy: $collectorKind")
            appendLine("coverage_complete: $complete")
            appendLine("provenance_source: ${provenance.source}")
            appendLine("policy_eligibility_note: ${provenance.policyEligibilityNote}")
            val writeCount = corridors.count { it.access == LiveCorridorAccess.WRITE }
            appendLine("plan_sha256: ${planSha256 ?: "<none>"}")
            appendLine("entry: ${formatFrame(entry)}")
            appendLine("write_corridors: $writeCount")
            appendPinnedArtifacts()
            appendCoverageWarnings()
            appendCorridors()
            appendUnmediated()
            appendSkipped()
        }

    private fun StringBuilder.appendPinnedArtifacts() {
        appendLine("pinned_artifacts (${pinnedArtifacts.size}):")
        for (artifact in pinnedArtifacts) {
            val pathSuffix = artifact.canonicalPath?.let { " path=$it" }.orEmpty()
            appendLine("  - ${artifact.label} sha256=${artifact.sha256}$pathSuffix")
        }
    }

    private fun StringBuilder.appendCoverageWarnings() {
        if (coverageWarnings.isEmpty()) return
        appendLine("coverage_warnings (${coverageWarnings.size}):")
        for (warning in coverageWarnings) {
            appendLine("  - $warning")
        }
    }

    private fun StringBuilder.appendCorridors() {
        appendLine("exported_corridors (${corridors.size}):")
        for ((index, corridor) in corridors.withIndex()) {
            val accessTag = if (corridor.access == LiveCorridorAccess.WRITE) "[WRITE] " else ""
            appendLine("  [${index + 1}] ${accessTag}route=${corridor.route.name}")
            for (frame in corridor.frames) {
                val bridgeTag = if (frame.isBridge) " [bridge]" else ""
                appendLine("      - ${formatFrame(frame.frame)} [${frame.originLabel}]$bridgeTag")
            }
        }
    }

    private fun StringBuilder.appendUnmediated() {
        if (unmediatedSyscalls.isEmpty()) return
        val sorted = unmediatedSyscalls.sorted()
        appendLine("unmediated_by_live_corridor (${sorted.size}):")
        for (syscall in sorted) {
            appendLine("  - $syscall (not mediated by Live Corridor open0/openat0/FIS/FOS/RAF)")
        }
    }

    private fun StringBuilder.appendSkipped() {
        if (skipped.isEmpty()) return
        appendLine("skipped_candidates (${skipped.size}):")
        for (item in skipped) {
            appendLine("  - syscall=${item.syscall} top=${item.topFrame ?: "<none>"} reason=${item.reason}")
        }
    }
}

internal sealed interface LiveCorridorVerifyResult {
    data class Valid(
        val plan: LiveCorridorPlan,
        val documentSha256: String,
    ) : LiveCorridorVerifyResult

    data class Invalid(
        val reason: String,
    ) : LiveCorridorVerifyResult
}

internal sealed interface LiveCorridorExportResult {
    data class Success(
        val plan: LiveCorridorPlan,
        val planJson: String,
        val planSha256: String,
        val review: LiveCorridorReviewSummary,
    ) : LiveCorridorExportResult

    data class NoEligibleCorridors(
        val review: LiveCorridorReviewSummary,
    ) : LiveCorridorExportResult
}

internal fun formatFrame(frame: LiveCorridorFrame): String = "${frame.owner}#${frame.name}${frame.descriptor}"
