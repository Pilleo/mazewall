package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayOutputFormat
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayReportAggregator
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayAggregateCommand {
    private val multiOutputSpecs =
        listOf(
            "json-out" to XrayOutputFormat.JSON,
            "markdown-out" to XrayOutputFormat.MARKDOWN,
            "sarif-out" to XrayOutputFormat.SARIF,
            "html-out" to XrayOutputFormat.HTML,
            "cyclonedx-out" to XrayOutputFormat.CYCLONEDX,
            "text-out" to XrayOutputFormat.TEXT,
        )

    fun execute(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val reportPaths = resolveReportPaths(parsed)
        val subjectName =
            parsed
                .optionalSingle("subject")
                ?.let(CliXrayOptionsSupport::sanitizeInline)
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?: "aggregate"
        val maxWitnesses = CliXrayOptionsSupport.parseMaxWitnesses(parsed.optionalSingle("max-witnesses"))
        val format = CliXrayCommand.parseFormat(parsed.optionalSingle("format"))
        val outputPath = parsed.optionalSingle("output")?.let(Path::of)
        val multiOutputs = CliXrayOptionsSupport.resolveMultiOutputs(parsed, multiOutputSpecs)
        val targets =
            buildList {
                outputPath?.let { add(Triple("output", it, "X-Ray aggregate output")) }
                for ((flag, fmt, dest) in multiOutputs) {
                    add(Triple(flag, dest, "X-Ray aggregate ${fmt.name.lowercase(Locale.ROOT)} output"))
                }
            }
        CliXrayOptionsSupport.validateOutputTargets(targets)
        val collisionInputs = reportPaths.map { path -> "--report" to path }
        CliXrayOptionsSupport.rejectInputOutputCollisions(targets, collisionInputs)

        val merged =
            XrayReportAggregator.aggregateJsonFiles(
                reportFiles = reportPaths,
                subjectName = subjectName,
                maxWitnessesPerCategory = maxWitnesses,
            )
        val renderedByFormat = mutableMapOf<XrayOutputFormat, String>()
        for ((_, fmt, dest) in multiOutputs) {
            val content = renderedByFormat.getOrPut(fmt) { merged.render(fmt) }
            CliXrayOptionsSupport.writeUtf8File(dest, content, "X-Ray aggregate ${fmt.name.lowercase(Locale.ROOT)} output")
        }
        val rendered = renderedByFormat.getOrPut(format) { merged.render(format) }
        outputPath?.let { CliXrayOptionsSupport.writeUtf8File(it, rendered, "X-Ray aggregate output") }
        val htmlSummaryPath = outputPath ?: multiOutputs.firstOrNull { (_, fmt, _) -> fmt == XrayOutputFormat.HTML }?.third
        emitStdout(out, merged, format, htmlSummaryPath, rendered)
        if (merged.completeness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")) {
            val safeSubject = CliXrayOptionsSupport.sanitizeInline(merged.subjectName)
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Aggregated X-Ray scan '$safeSubject' is PARTIAL_UNVERIFIED " +
                    "(${merged.unanalyzedArtifactCount} unanalyzed artifact(s), " +
                    "${merged.guaranteeGaps.size} gap(s)); pass --allow-partial to accept incomplete results",
            )
        }
    }

    private fun resolveReportPaths(parsed: ParsedCliArgs): List<Path> {
        val explicitReports = parsed.multi("report")
        if (parsed.positionals.isNotEmpty() && explicitReports.isNotEmpty()) {
            CliFileIoSupport.failConfig("Cannot mix positional report paths with '--report' in xray-aggregate")
        }
        val rawPaths = parsed.positionals.ifEmpty { explicitReports }
        if (rawPaths.isEmpty()) {
            CliFileIoSupport.failConfig("xray-aggregate requires at least 1 X-Ray JSON report via '--report' or positional argument")
        }
        return rawPaths
            .map { raw -> CliFileIoSupport.validateReadableNoSymlink(Path.of(raw), "X-Ray report") }
            .distinct()
            .sorted()
    }

    private fun emitStdout(
        out: PrintWriter,
        report: XrayReport,
        format: XrayOutputFormat,
        htmlSummaryPath: Path?,
        rendered: String,
    ) {
        if (format == XrayOutputFormat.HTML && htmlSummaryPath != null) {
            val safeSubject = CliXrayOptionsSupport.sanitizeInline(report.subjectName)
            val safeHtmlPath = CliXrayOptionsSupport.sanitizeInline(htmlSummaryPath.toString())
            out.println(
                "SBoB X-Ray Aggregate: $safeSubject | completeness=${report.completeness.name} | " +
                    "artifacts=${report.artifacts.size} analyzed, ${report.unanalyzedArtifactCount} unanalyzed | " +
                    "gaps=${report.guaranteeGaps.size} | html=$safeHtmlPath",
            )
        } else {
            out.print(rendered)
            if (!rendered.endsWith("\n")) {
                out.println()
            }
        }
    }
}
