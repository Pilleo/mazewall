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
import java.io.IOException
import java.io.PrintWriter
import java.nio.charset.StandardCharsets
import java.nio.file.Files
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
        val provided = candidateFlags.filter { parsed.optionalSingle(it) != null }
        if (provided.size != 1) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Expected exactly one of --candidate, --image, --rootfs-dir, --jar, or --dir (got ${provided.map { "--$it" }})",
            )
        }
        val mode = provided.first()
        val candidatePath = Path.of(parsed.requiredSingle(mode))
        val format = parseFormat(parsed.optionalSingle("format"))
        val maxWitnesses = parseMaxWitnesses(parsed.optionalSingle("max-witnesses"))
        val options =
            DependencyXrayOptions(
                platform = parsed.optionalSingle("platform"),
                imageTag = parsed.optionalSingle("image-tag"),
                maxWitnessesPerCategory = maxWitnesses,
                targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let(Path::of),
            )
        val (candidateReport, diff) = computeDiff(mode, baselinePath, candidatePath, options)
        parsed.optionalSingle("write-candidate")?.let { dest -> writeFile(Path.of(dest), candidateReport.toJson(), "candidate X-Ray JSON") }
        val rendered = diff.render(format)
        parsed.optionalSingle("output")?.let { dest -> writeFile(Path.of(dest), rendered, "X-Ray diff output") }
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

    private fun parseMaxWitnesses(raw: String?): Int {
        if (raw == null) return DependencyXrayOptions.DEFAULT_MAX_WITNESSES
        return raw.toIntOrNull()?.takeIf { it >= 1 }
            ?: throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid --max-witnesses '$raw'; expected positive integer",
            )
    }

    private fun writeFile(
        dest: Path,
        content: String,
        label: String,
    ) {
        try {
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, content, StandardCharsets.UTF_8)
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Failed to write $label to '$dest': ${ex.message.orEmpty()}",
                cause = ex,
            )
        }
    }
}
