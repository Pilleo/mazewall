package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.DependencyXrayOptions
import io.mazewall.sbob.core.XrayCompleteness
import io.mazewall.sbob.core.XrayDiffFormat
import io.mazewall.sbob.core.XrayDiffReport
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayReport
import io.mazewall.sbob.core.XrayReportDiffer
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-xray-diff.md

internal object CliXrayDiffCommand {
    private val candidateFlags = listOf("candidate", "image", "rootfs-dir", "jar", "dir")

    fun execute(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val baselinePath = Path.of(parsed.requiredSingle("baseline"))
        val (mode, candidatePath) = CliXrayOptionsSupport.resolveSingleInput(parsed, candidateFlags)
        val format = parseFormat(parsed.optionalSingle("format"))
        val options = CliXrayOptionsSupport.parseOptions(parsed)
        val (candidateReport, diff) = computeDiff(mode, baselinePath, candidatePath, options)
        parsed.optionalSingle("write-candidate")?.let { dest -> CliXrayOptionsSupport.writeUtf8File(Path.of(dest), candidateReport.toJson(), "candidate X-Ray JSON") }
        val rendered = diff.render(format)
        parsed.optionalSingle("output")?.let { dest -> CliXrayOptionsSupport.writeUtf8File(Path.of(dest), rendered, "X-Ray diff output") }
        out.print(rendered)
        if (!rendered.endsWith("\n")) {
            out.println()
        }
        enforceGates(parsed, diff)
    }

    private fun computeDiff(
        mode: String,
        baselinePath: Path,
        candidatePath: Path,
        options: DependencyXrayOptions,
    ): Pair<XrayReport, XrayDiffReport> =
        when (mode) {
            "candidate" -> {
                val baseline = XrayReport.readJson(baselinePath)
                val candidate = XrayReport.readJson(candidatePath)
                candidate to XrayReportDiffer.diff(baseline, candidate)
            }
            "image" -> XrayReportDiffer.diffAgainstImage(baselinePath, candidatePath, options)
            "rootfs-dir" -> XrayReportDiffer.diffAgainstRootfsDir(baselinePath, candidatePath, options)
            "jar" -> XrayReportDiffer.diffAgainstJar(baselinePath, candidatePath, options)
            else -> XrayReportDiffer.diffAgainstDirectory(baselinePath, candidatePath, options)
        }

    private fun enforceGates(
        parsed: ParsedCliArgs,
        diff: XrayDiffReport,
    ) {
        if (diff.candidateCompleteness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")) {
            val incompleteGaps = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Candidate X-Ray scan '${diff.candidateSubject}' is PARTIAL_UNVERIFIED " +
                    "(${diff.candidateUnanalyzedCount} unanalyzed artifact(s), $incompleteGaps incomplete gap(s)); " +
                    "pass --allow-partial to accept incomplete results",
            )
        }
        if (parsed.hasFlag("fail-on-escalation") && diff.hasEscalation) {
            val unanalyzedIncreased = diff.candidateUnanalyzedCount > diff.baselineUnanalyzedCount
            val postureEscalated = diff.imagePostureDiff?.hasEscalation == true
            val escalatingGlobalGaps = diff.addedGlobalGaps.count { it.severity != XrayGuaranteeGapSeverity.LIMITATION }
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "X-Ray capability escalation detected between '${diff.baselineSubject}' and '${diff.candidateSubject}' " +
                    "(escalatedArtifacts=${diff.escalatedArtifactCount}, completenessRegressed=${diff.completenessRegressed}, " +
                    "unanalyzedIncreased=$unanalyzedIncreased, postureEscalated=$postureEscalated, escalatingGlobalGaps=$escalatingGlobalGaps)",
            )
        }
    }

    private fun parseFormat(raw: String?): XrayDiffFormat {
        val norm = raw?.lowercase(Locale.ROOT) ?: return XrayDiffFormat.TEXT
        return when (norm) {
            "text" -> XrayDiffFormat.TEXT
            "markdown", "md" -> XrayDiffFormat.MARKDOWN
            "json" -> XrayDiffFormat.JSON
            "sarif" -> XrayDiffFormat.SARIF
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported --format '$raw'; expected text | markdown | json | sarif",
                )
        }
    }
}
