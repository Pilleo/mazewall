package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.DependencyXrayOptions
import io.mazewall.sbob.core.XrayCompleteness
import io.mazewall.sbob.core.XrayDiffFormat
import io.mazewall.sbob.core.XrayDiffReport
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayPolicy
import io.mazewall.sbob.core.XrayReport
import io.mazewall.sbob.core.XrayReportDiffer
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-xray-diff.md

internal object CliXrayDiffCommand {
    private val candidateFlags = listOf("candidate", "image", "rootfs-dir", "jar", "dir")
    private val multiOutputSpecs =
        listOf(
            "json-out" to XrayDiffFormat.JSON,
            "markdown-out" to XrayDiffFormat.MARKDOWN,
            "sarif-out" to XrayDiffFormat.SARIF,
            "text-out" to XrayDiffFormat.TEXT,
        )

    private data class OutputRequest(
        val format: XrayDiffFormat,
        val outputPath: Path?,
        val writeCandidatePath: Path?,
        val githubSummaryPath: Path?,
        val multiOutputs: List<Triple<String, XrayDiffFormat, Path>>,
    )

    private data class DiffContext(
        val mode: String,
        val candidatePath: Path,
        val options: DependencyXrayOptions,
        val policy: XrayPolicy?,
        val baselinePath: Path,
        val baselineAbs: Path,
        val outputs: OutputRequest,
    )

    fun execute(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val updateBaseline = parsed.hasFlag("update-baseline")
        val failOnEscalation = parsed.hasFlag("fail-on-escalation")
        if (updateBaseline && failOnEscalation) {
            CliFileIoSupport.failConfig("Conflicting flags: --update-baseline cannot be combined with --fail-on-escalation")
        }
        val baselinePath = Path.of(parsed.requiredSingle("baseline"))
        val (mode, candidatePath) = CliXrayOptionsSupport.resolveSingleInput(parsed, candidateFlags)
        val outputs = parseOutputRequest(parsed)
        val options = CliXrayOptionsSupport.parseOptions(parsed)
        val baselineAbs = CliFileIoSupport.validateAtomicOutputTarget(baselinePath, "X-Ray baseline")
        val resolvedCandidate =
            if (mode == "candidate") {
                CliFileIoSupport.validateReadableNoSymlink(candidatePath, "X-Ray candidate")
            } else {
                candidatePath
            }
        val policyPath =
            parsed.optionalSingle("policy")?.let { raw ->
                CliFileIoSupport.validateReadableNoSymlink(Path.of(raw), "X-Ray policy")
            }
        validateAllOutputs(
            outputs = outputs,
            baselinePath = baselinePath,
            candidateNorm = if (mode == "candidate") resolvedCandidate else null,
            policyNorm = policyPath,
            extraSinksNorms = options.extraSinksPaths,
        )
        val policy = policyPath?.let(XrayPolicy::readYaml)
        val ctx = DiffContext(mode, resolvedCandidate, options, policy, baselinePath, baselineAbs, outputs)
        if (updateBaseline && !Files.exists(baselineAbs, LinkOption.NOFOLLOW_LINKS)) {
            executeBootstrap(parsed, out, ctx)
        } else {
            executeDiffAndMaybeUpdate(parsed, out, ctx, updateBaseline)
        }
    }

    private fun executeBootstrap(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        ctx: DiffContext,
    ) {
        val candidateReport = loadCandidate(ctx.mode, ctx.candidatePath, ctx.options)
        val diff = XrayReportDiffer.diff(candidateReport, candidateReport, policy = ctx.policy)
        val partialRejected =
            candidateReport.completeness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")
        val rendered =
            writeOutputs(
                candidateReport,
                diff,
                ctx.outputs,
                bootstrappedPath = if (partialRejected) null else ctx.baselinePath,
            )
        if (partialRejected) {
            writeWithTrailingNewline(out, rendered)
            val incompleteGaps = candidateReport.guaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Candidate X-Ray scan '${candidateReport.subjectName}' is PARTIAL_UNVERIFIED " +
                    "(${candidateReport.unanalyzedArtifactCount} unanalyzed artifact(s), $incompleteGaps incomplete gap(s)); " +
                    "baseline was not created; pass --allow-partial to accept incomplete results",
            )
        }
        CliXrayOptionsSupport.writeUtf8File(ctx.baselineAbs, candidateReport.toJson(), "X-Ray baseline")
        writeBootstrapStdout(out, ctx.outputs.format, ctx.baselinePath, candidateReport, rendered)
    }

    private fun executeDiffAndMaybeUpdate(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        ctx: DiffContext,
        updateBaseline: Boolean,
    ) {
        val baseline = CliXrayOptionsSupport.readXrayJsonNoSymlink(ctx.baselineAbs, "X-Ray baseline")
        val candidateReport = loadCandidate(ctx.mode, ctx.candidatePath, ctx.options)
        val diff = XrayReportDiffer.diff(baseline, candidateReport, policy = ctx.policy)
        val rendered = writeOutputs(candidateReport, diff, ctx.outputs, bootstrappedPath = null)
        writeWithTrailingNewline(out, rendered)
        if (updateBaseline) {
            if (diff.candidateCompleteness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")) {
                val incompleteGaps = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Candidate X-Ray scan '${diff.candidateSubject}' is PARTIAL_UNVERIFIED " +
                        "(${diff.candidateUnanalyzedCount} unanalyzed artifact(s), $incompleteGaps incomplete gap(s)); " +
                        "baseline was not updated; pass --allow-partial to accept incomplete results",
                )
            }
            CliXrayOptionsSupport.writeUtf8File(ctx.baselineAbs, candidateReport.toJson(), "X-Ray baseline")
            writeUpdateNotice(out, ctx.outputs.format, ctx.baselinePath, candidateReport, diff)
        } else {
            enforceGates(parsed, diff)
        }
    }

    private fun parseOutputRequest(parsed: ParsedCliArgs): OutputRequest =
        OutputRequest(
            format = parseFormat(parsed.optionalSingle("format")),
            outputPath = parsed.optionalSingle("output")?.let(Path::of),
            writeCandidatePath = parsed.optionalSingle("write-candidate")?.let(Path::of),
            githubSummaryPath = parsed.optionalSingle("github-summary")?.let(Path::of),
            multiOutputs = CliXrayOptionsSupport.resolveMultiOutputs(parsed, multiOutputSpecs),
        )

    private fun validateAllOutputs(
        outputs: OutputRequest,
        baselinePath: Path,
        candidateNorm: Path?,
        policyNorm: Path?,
        extraSinksNorms: List<Path>,
    ) {
        val targets =
            buildList {
                add(Triple("baseline", baselinePath, "X-Ray baseline"))
                outputs.writeCandidatePath?.let { add(Triple("write-candidate", it, "candidate X-Ray JSON")) }
                outputs.outputPath?.let { add(Triple("output", it, "X-Ray diff output")) }
                outputs.githubSummaryPath?.let { add(Triple("github-summary", it, "X-Ray diff GitHub summary")) }
                for ((flag, fmt, dest) in outputs.multiOutputs) {
                    add(Triple(flag, dest, "X-Ray diff ${fmt.name.lowercase(Locale.ROOT)} output"))
                }
            }
        CliXrayOptionsSupport.validateOutputTargets(targets)
        val inputs =
            buildList {
                candidateNorm?.let { add("--candidate" to it) }
                policyNorm?.let { add("--policy" to it) }
                extraSinksNorms.forEach { add("--extra-sinks" to it) }
            }
        CliXrayOptionsSupport.rejectInputOutputCollisions(targets, inputs, allowBaselineForFlag = "--candidate")
    }

    private fun writeOutputs(
        candidateReport: XrayReport,
        diff: XrayDiffReport,
        outputs: OutputRequest,
        bootstrappedPath: Path?,
    ): String {
        outputs.writeCandidatePath?.let {
            CliXrayOptionsSupport.writeUtf8File(it, candidateReport.toJson(), "candidate X-Ray JSON")
        }
        val renderedByFormat = mutableMapOf<XrayDiffFormat, String>()
        for ((_, fmt, dest) in outputs.multiOutputs) {
            val content = renderedByFormat.getOrPut(fmt) { diff.render(fmt) }
            CliXrayOptionsSupport.writeUtf8File(dest, content, "X-Ray diff ${fmt.name.lowercase(Locale.ROOT)} output")
        }
        outputs.githubSummaryPath?.let {
            val summary = CliXrayOptionsSupport.formatGitHubSummary(diff, bootstrappedPath)
            CliXrayOptionsSupport.writeUtf8File(it, summary, "X-Ray diff GitHub summary")
        }
        val rendered = renderedByFormat.getOrPut(outputs.format) { diff.render(outputs.format) }
        outputs.outputPath?.let { CliXrayOptionsSupport.writeUtf8File(it, rendered, "X-Ray diff output") }
        return rendered
    }

    private fun writeBootstrapStdout(
        out: PrintWriter,
        format: XrayDiffFormat,
        baselinePath: Path,
        candidateReport: XrayReport,
        rendered: String,
    ) {
        val safeSubject = CliXrayOptionsSupport.sanitizeInline(candidateReport.subjectName)
        val safePath = CliXrayOptionsSupport.sanitizeInline(baselinePath.toString())
        when (format) {
            XrayDiffFormat.TEXT ->
                out.println(
                    "Bootstrapped X-Ray baseline: $safePath (subject=$safeSubject, " +
                        "completeness=${candidateReport.completeness.name}, " +
                        "artifacts=${candidateReport.artifacts.size}, unanalyzed=${candidateReport.unanalyzedArtifactCount})",
                )
            XrayDiffFormat.MARKDOWN ->
                out.println(
                    "# SBoB X-Ray Baseline Bootstrapped\n\n" +
                        "- **Baseline:** ${CliXrayOptionsSupport.mdCode(safePath)}\n" +
                        "- **Subject:** ${CliXrayOptionsSupport.mdCode(safeSubject)}\n" +
                        "- **Completeness:** `${candidateReport.completeness.name}`\n" +
                        "- **Artifacts:** `${candidateReport.artifacts.size}` (`${candidateReport.unanalyzedArtifactCount}` unanalyzed)",
                )
            XrayDiffFormat.JSON, XrayDiffFormat.SARIF -> writeWithTrailingNewline(out, rendered)
        }
    }

    private fun writeUpdateNotice(
        out: PrintWriter,
        format: XrayDiffFormat,
        baselinePath: Path,
        candidateReport: XrayReport,
        diff: XrayDiffReport,
    ) {
        val safePath = CliXrayOptionsSupport.sanitizeInline(baselinePath.toString())
        when (format) {
            XrayDiffFormat.TEXT ->
                out.println(
                    "Updated X-Ray baseline: $safePath (artifacts=${candidateReport.artifacts.size}, " +
                        "completeness=${candidateReport.completeness.name}, escalated=${diff.escalatedArtifactCount})",
                )
            XrayDiffFormat.MARKDOWN ->
                out.println(
                    "\n> **Updated X-Ray baseline:** ${CliXrayOptionsSupport.mdCode(safePath)} " +
                        "(artifacts=`${candidateReport.artifacts.size}`, " +
                        "completeness=`${candidateReport.completeness.name}`, escalated=`${diff.escalatedArtifactCount}`)",
                )
            XrayDiffFormat.JSON, XrayDiffFormat.SARIF -> Unit
        }
    }

    private fun writeWithTrailingNewline(
        out: PrintWriter,
        rendered: String,
    ) {
        out.print(rendered)
        if (!rendered.endsWith("\n")) {
            out.println()
        }
    }

    private fun loadCandidate(
        mode: String,
        candidatePath: Path,
        options: DependencyXrayOptions,
    ): XrayReport =
        if (mode == "candidate") {
            CliXrayOptionsSupport.readXrayJsonNoSymlink(candidatePath, "X-Ray candidate")
        } else {
            CliXrayOptionsSupport.scanTarget(mode, candidatePath, options)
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
