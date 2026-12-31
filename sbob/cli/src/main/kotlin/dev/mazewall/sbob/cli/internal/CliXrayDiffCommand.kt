package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayDiffFormat
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayPolicy
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayReportDiffer
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-xray-diff.md

internal object CliXrayDiffCommand {
    private val candidateFlags = listOf("candidate", "image", "rootfs-dir", "jar", "dir", "gav", "classpath-file", "pom", "gradle-lockfile", "sbom")
    private val multiOutputSpecs =
        listOf(
            "json-out" to XrayDiffFormat.JSON,
            "markdown-out" to XrayDiffFormat.MARKDOWN,
            "sarif-out" to XrayDiffFormat.SARIF,
            "html-out" to XrayDiffFormat.HTML,
            "text-out" to XrayDiffFormat.TEXT,
        )

    private data class OutputRequest(
        val format: XrayDiffFormat,
        val outputPath: Path?,
        val writeCandidatePath: Path?,
        val githubSummaryPath: Path?,
        val multiOutputs: List<Triple<String, XrayDiffFormat, Path>>,
    ) {
        fun htmlSummaryPath(): Path? = outputPath ?: multiOutputs.firstOrNull { (_, fmt, _) -> fmt == XrayDiffFormat.HTML }?.third
    }

    private data class ResolvedBaseline(
        val mode: String,
        val path: Path,
        val validatedAbs: Path?,
    )

    private data class DiffContext(
        val parsed: ParsedCliArgs,
        val mode: String,
        val candidateRaw: String,
        val candidatePath: Path?,
        val classpathFile: CliXrayTargetSupport.ParsedClasspathFile?,
        val options: DependencyXrayOptions,
        val policy: XrayPolicy?,
        val baseline: ResolvedBaseline,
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
        val (baseline, candMode, candRaw) = resolveTargets(parsed, updateBaseline)
        CliXrayTargetSupport.validateGavSupportFlags(
            parsed,
            hasGav =
                CliXrayTargetSupport.supportsMavenResolutionFlags(baseline.mode) ||
                    CliXrayTargetSupport.supportsMavenResolutionFlags(candMode),
        )
        val outputs = parseOutputRequest(parsed)
        val options = CliXrayOptionsSupport.parseOptions(parsed)
        val resolvedCandidatePath = resolveCandidatePath(candMode, candRaw)
        val classpathFile =
            if (candMode == "classpath-file") {
                CliXrayTargetSupport.loadClasspathFile(checkNotNull(resolvedCandidatePath))
            } else {
                null
            }
        val policyPath =
            parsed.optionalSingle("policy")?.let { raw ->
                CliFileIoSupport.validateReadableNoSymlink(Path.of(raw), "X-Ray policy")
            }
        val candidateInputs =
            buildList {
                resolvedCandidatePath?.let { path ->
                    val label = if (candMode == "candidate" || candMode in setOf("pom", "gradle-lockfile", "sbom")) "--$candMode" else candMode
                    add(label to path)
                }
                classpathFile?.entries?.forEach { add("--classpath-file entry" to it) }
            }
        validateAllOutputs(
            outputs = outputs,
            baseline = baseline,
            candidateInputs = candidateInputs,
            policyNorm = policyPath,
            extraSinksNorms = options.extraSinksPaths,
        )
        val policy = policyPath?.let(XrayPolicy::readYaml)
        val ctx = DiffContext(parsed, candMode, candRaw, resolvedCandidatePath, classpathFile, options, policy, baseline, outputs)
        val baselineAbs = baseline.validatedAbs
        if (updateBaseline && baseline.mode == "json" && baselineAbs != null && !Files.exists(baselineAbs, LinkOption.NOFOLLOW_LINKS)) {
            executeBootstrap(parsed, out, ctx, baselineAbs)
        } else {
            executeDiffAndMaybeUpdate(parsed, out, ctx, updateBaseline)
        }
    }

    private fun resolveTargets(
        parsed: ParsedCliArgs,
        updateBaseline: Boolean,
    ): Triple<ResolvedBaseline, String, String> =
        when (parsed.positionals.size) {
            2 -> resolveTwoPositionalTargets(parsed, updateBaseline)
            1 -> resolveOnePositionalTarget(parsed)
            else -> resolveExplicitTargets(parsed)
        }

    private fun resolveTwoPositionalTargets(
        parsed: ParsedCliArgs,
        updateBaseline: Boolean,
    ): Triple<ResolvedBaseline, String, String> {
        CliXrayTargetSupport.rejectMixedPositionalFlags(parsed, listOf("baseline") + candidateFlags)
        val (rawBaseMode, rawBasePath) = CliXrayTargetSupport.classifyPositionalTarget(parsed.positionals[0], allowJsonReport = true)
        val baseMode = rawBaseMode
        if (updateBaseline && baseMode != "json") {
            CliFileIoSupport.failConfig("--update-baseline requires a JSON baseline report (got '${parsed.positionals[0]}')")
        }
        val basePath =
            if (baseMode in setOf("pom", "gradle-lockfile", "sbom")) {
                CliFileIoSupport.validateReadableNoSymlink(rawBasePath, "X-Ray baseline $baseMode manifest")
            } else {
                rawBasePath
            }
        val (rawCandMode, candPath) = CliXrayTargetSupport.classifyPositionalTarget(parsed.positionals[1], allowJsonReport = true)
        val baselineAbs = if (baseMode == "json") CliFileIoSupport.validateAtomicOutputTarget(basePath, "X-Ray baseline") else null
        val candMode = if (rawCandMode == "json") "candidate" else rawCandMode
        return Triple(ResolvedBaseline(baseMode, basePath, baselineAbs), candMode, candPath.toString())
    }

    private fun resolveOnePositionalTarget(parsed: ParsedCliArgs): Triple<ResolvedBaseline, String, String> {
        CliXrayTargetSupport.rejectMixedPositionalFlags(parsed, candidateFlags)
        val baselinePath = Path.of(parsed.requiredSingle("baseline"))
        val baselineAbs = CliFileIoSupport.validateAtomicOutputTarget(baselinePath, "X-Ray baseline")
        val (rawCandMode, candPath) = CliXrayTargetSupport.classifyPositionalTarget(parsed.positionals[0], allowJsonReport = true)
        val candMode = if (rawCandMode == "json") "candidate" else rawCandMode
        return Triple(ResolvedBaseline("json", baselinePath, baselineAbs), candMode, candPath.toString())
    }

    private fun resolveExplicitTargets(parsed: ParsedCliArgs): Triple<ResolvedBaseline, String, String> {
        val baselinePath = Path.of(parsed.requiredSingle("baseline"))
        val baselineAbs = CliFileIoSupport.validateAtomicOutputTarget(baselinePath, "X-Ray baseline")
        val (candMode, candRaw) = CliXrayTargetSupport.resolveSingleRawInput(parsed, candidateFlags)
        return Triple(ResolvedBaseline("json", baselinePath, baselineAbs), candMode, candRaw)
    }

    private fun resolveCandidatePath(
        mode: String,
        candidateRaw: String,
    ): Path? =
        when (mode) {
            "gav" -> null
            "candidate" -> CliFileIoSupport.validateReadableNoSymlink(Path.of(candidateRaw), "X-Ray candidate")
            "classpath-file" -> CliFileIoSupport.validateReadableNoSymlink(Path.of(candidateRaw), "X-Ray classpath file")
            "pom", "gradle-lockfile", "sbom" -> CliFileIoSupport.validateReadableNoSymlink(Path.of(candidateRaw), "X-Ray $mode manifest")
            else -> Path.of(candidateRaw)
        }

    private fun executeBootstrap(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        ctx: DiffContext,
        baselineAbs: Path,
    ) {
        val candidateReport = loadCandidate(ctx)
        val diff = XrayReportDiffer.diff(candidateReport, candidateReport, policy = ctx.policy)
        val partialRejected =
            candidateReport.completeness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")
        val rendered =
            writeOutputs(
                candidateReport,
                diff,
                ctx.outputs,
                bootstrappedPath = if (partialRejected) null else ctx.baseline.path,
            )
        if (partialRejected) {
            writeDiffStdout(out, diff, ctx.outputs, rendered)
            val incompleteGaps = candidateReport.guaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Candidate X-Ray scan '${candidateReport.subjectName}' is PARTIAL_UNVERIFIED " +
                    "(${candidateReport.unanalyzedArtifactCount} unanalyzed artifact(s), $incompleteGaps incomplete gap(s)); " +
                    "baseline was not created; pass --allow-partial to accept incomplete results",
            )
        }
        CliXrayOptionsSupport.writeUtf8File(baselineAbs, candidateReport.toJson(), "X-Ray baseline")
        writeBootstrapStdout(out, ctx.outputs, ctx.baseline.path, candidateReport, diff, rendered)
    }

    private fun executeDiffAndMaybeUpdate(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        ctx: DiffContext,
        updateBaseline: Boolean,
    ) {
        val baselineReport = loadBaseline(ctx)
        val candidateReport = loadCandidate(ctx)
        val diff = XrayReportDiffer.diff(baselineReport, candidateReport, policy = ctx.policy)
        val rendered = writeOutputs(candidateReport, diff, ctx.outputs, bootstrappedPath = null)
        writeDiffStdout(out, diff, ctx.outputs, rendered)
        if (updateBaseline) {
            val baselineAbs = checkNotNull(ctx.baseline.validatedAbs)
            if (diff.candidateCompleteness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")) {
                val incompleteGaps = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Candidate X-Ray scan '${diff.candidateSubject}' is PARTIAL_UNVERIFIED " +
                        "(${diff.candidateUnanalyzedCount} unanalyzed artifact(s), $incompleteGaps incomplete gap(s)); " +
                        "baseline was not updated; pass --allow-partial to accept incomplete results",
                )
            }
            CliXrayOptionsSupport.writeUtf8File(baselineAbs, candidateReport.toJson(), "X-Ray baseline")
            writeUpdateNotice(out, ctx.outputs.format, ctx.baseline.path, candidateReport, diff)
        } else {
            enforceGates(parsed, diff)
        }
    }

    private fun loadBaseline(ctx: DiffContext): XrayReport =
        when (ctx.baseline.mode) {
            "json" -> CliXrayOptionsSupport.readXrayJsonNoSymlink(checkNotNull(ctx.baseline.validatedAbs), "X-Ray baseline")
            "pom" -> CliXrayTargetSupport.scanPom(ctx.baseline.path, ctx.parsed, ctx.options)
            "gradle-lockfile" -> CliXrayTargetSupport.scanGradleLockfile(ctx.baseline.path, ctx.parsed, ctx.options)
            "sbom" -> CliXrayTargetSupport.scanSbom(ctx.baseline.path, ctx.parsed, ctx.options)
            else -> CliXrayOptionsSupport.scanTarget(ctx.baseline.mode, ctx.baseline.path, ctx.options)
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
        baseline: ResolvedBaseline,
        candidateInputs: List<Pair<String, Path>>,
        policyNorm: Path?,
        extraSinksNorms: List<Path>,
    ) {
        val targets =
            buildList {
                if (baseline.mode == "json") {
                    add(Triple("baseline", baseline.path, "X-Ray baseline"))
                }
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
                if (baseline.mode != "json") add("baseline" to baseline.path)
                addAll(candidateInputs)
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

    private fun writeDiffStdout(
        out: PrintWriter,
        diff: XrayDiffReport,
        outputs: OutputRequest,
        rendered: String,
    ) {
        val htmlSummaryPath = outputs.htmlSummaryPath()
        if (outputs.format == XrayDiffFormat.HTML && htmlSummaryPath != null) {
            val safeBase = CliXrayOptionsSupport.sanitizeInline(diff.baselineSubject)
            val safeCand = CliXrayOptionsSupport.sanitizeInline(diff.candidateSubject)
            val safeHtmlPath = CliXrayOptionsSupport.sanitizeInline(htmlSummaryPath.toString())
            out.println(
                "SBoB X-Ray Diff: $safeBase -> $safeCand | completeness=${diff.candidateCompleteness.name} | " +
                    "escalated=${diff.escalatedArtifactCount} | hasEscalation=${diff.hasEscalation} | html=$safeHtmlPath",
            )
        } else {
            writeWithTrailingNewline(out, rendered)
        }
    }

    private fun writeBootstrapStdout(
        out: PrintWriter,
        outputs: OutputRequest,
        baselinePath: Path,
        candidateReport: XrayReport,
        diff: XrayDiffReport,
        rendered: String,
    ) {
        val safeSubject = CliXrayOptionsSupport.sanitizeInline(candidateReport.subjectName)
        val safePath = CliXrayOptionsSupport.sanitizeInline(baselinePath.toString())
        when (outputs.format) {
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
            XrayDiffFormat.HTML -> writeDiffStdout(out, diff, outputs, rendered)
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
            XrayDiffFormat.JSON, XrayDiffFormat.SARIF, XrayDiffFormat.HTML -> Unit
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

    private fun loadCandidate(ctx: DiffContext): XrayReport =
        when (ctx.mode) {
            "gav" -> CliXrayTargetSupport.scanGav(ctx.candidateRaw, ctx.parsed, ctx.options)
            "pom" -> CliXrayTargetSupport.scanPom(checkNotNull(ctx.candidatePath), ctx.parsed, ctx.options)
            "gradle-lockfile" -> CliXrayTargetSupport.scanGradleLockfile(checkNotNull(ctx.candidatePath), ctx.parsed, ctx.options)
            "sbom" -> CliXrayTargetSupport.scanSbom(checkNotNull(ctx.candidatePath), ctx.parsed, ctx.options)
            "classpath-file" -> CliXrayTargetSupport.scanClasspathFile(checkNotNull(ctx.classpathFile), ctx.options)
            "candidate" -> CliXrayOptionsSupport.readXrayJsonNoSymlink(checkNotNull(ctx.candidatePath), "X-Ray candidate")
            else -> CliXrayOptionsSupport.scanTarget(ctx.mode, checkNotNull(ctx.candidatePath), ctx.options)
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
            "html" -> XrayDiffFormat.HTML
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported --format '$raw'; expected text | markdown | json | sarif | html",
                )
        }
    }
}
