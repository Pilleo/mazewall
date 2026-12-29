package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.DependencyXrayScanner
import io.mazewall.sbob.core.XrayComparisonReport
import io.mazewall.sbob.core.XrayCompleteness
import io.mazewall.sbob.core.XrayLibraryComparator
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayCompareCommand {
    private const val MIN_INPUTS = 2

    private enum class CompareFormat {
        TEXT,
        MARKDOWN,
        JSON,
    }

    private val multiOutputSpecs =
        listOf(
            "json-out" to CompareFormat.JSON,
            "markdown-out" to CompareFormat.MARKDOWN,
            "text-out" to CompareFormat.TEXT,
        )

    fun execute(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val format = parseFormat(parsed.optionalSingle("format"))
        val jarPaths = parsed.multi("jar").map(Path::of)
        val reportPaths = parsed.multi("report").map(Path::of)
        val totalInputs = jarPaths.size + reportPaths.size
        if (totalInputs < MIN_INPUTS) {
            CliFileIoSupport.failConfig(
                "xray-compare requires at least $MIN_INPUTS total inputs across --jar and --report (got $totalInputs)",
            )
        }
        val options = CliXrayOptionsSupport.parseOptions(parsed)
        val validatedReports = reportPaths.map { CliFileIoSupport.validateReadableNoSymlink(it, "X-Ray report") }
        val outputPath = parsed.optionalSingle("output")?.let(Path::of)
        val multiOutputs = CliXrayOptionsSupport.resolveMultiOutputs(parsed, multiOutputSpecs)
        val outputTargets =
            buildList {
                outputPath?.let { add(Triple("output", it, "X-Ray comparison output")) }
                for ((flag, fmt, dest) in multiOutputs) {
                    add(Triple(flag, dest, "X-Ray comparison ${fmt.name.lowercase(Locale.ROOT)} output"))
                }
            }
        CliXrayOptionsSupport.validateOutputTargets(outputTargets)
        val inputs =
            buildList {
                jarPaths.forEach { add("--jar" to it) }
                validatedReports.forEach { add("--report" to it) }
                options.extraSinksPaths.forEach { add("--extra-sinks" to it) }
            }
        CliXrayOptionsSupport.rejectInputOutputCollisions(outputTargets, inputs)
        val loadedReports = validatedReports.map { CliXrayOptionsSupport.readXrayJsonNoSymlink(it, "X-Ray report") }
        val scannedReports = jarPaths.map { DependencyXrayScanner.scanJar(it, options) }
        val partialScannedJars = scannedReports.filter { it.completeness == XrayCompleteness.PARTIAL_UNVERIFIED }
        val comparison = XrayLibraryComparator.compare(scannedReports + loadedReports)
        val rendered = writeOutputs(comparison, format, outputPath, multiOutputs)
        out.print(rendered)
        if (!rendered.endsWith("\n")) {
            out.println()
        }
        if (partialScannedJars.isNotEmpty() && !parsed.hasFlag("allow-partial")) {
            val subjects =
                partialScannedJars.joinToString(", ") {
                    "'${CliXrayOptionsSupport.sanitizeInline(it.subjectName)}'"
                }
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "X-Ray comparison includes PARTIAL_UNVERIFIED JAR scan(s): $subjects; " +
                    "pass --allow-partial to accept incomplete results",
            )
        }
    }

    private fun writeOutputs(
        comparison: XrayComparisonReport,
        format: CompareFormat,
        outputPath: Path?,
        multiOutputs: List<Triple<String, CompareFormat, Path>>,
    ): String {
        val renderedByFormat = mutableMapOf<CompareFormat, String>()
        for ((_, fmt, dest) in multiOutputs) {
            val content = renderedByFormat.getOrPut(fmt) { render(comparison, fmt) }
            CliXrayOptionsSupport.writeUtf8File(dest, content, "X-Ray comparison ${fmt.name.lowercase(Locale.ROOT)} output")
        }
        val rendered = renderedByFormat.getOrPut(format) { render(comparison, format) }
        outputPath?.let { CliXrayOptionsSupport.writeUtf8File(it, rendered, "X-Ray comparison output") }
        return rendered
    }

    private fun render(
        comparison: XrayComparisonReport,
        format: CompareFormat,
    ): String =
        when (format) {
            CompareFormat.TEXT -> comparison.toText()
            CompareFormat.MARKDOWN -> comparison.toMarkdown()
            CompareFormat.JSON -> comparison.toJson()
        }

    private fun parseFormat(raw: String?): CompareFormat {
        val norm = raw?.lowercase(Locale.ROOT) ?: return CompareFormat.TEXT
        return when (norm) {
            "text" -> CompareFormat.TEXT
            "markdown", "md" -> CompareFormat.MARKDOWN
            "json" -> CompareFormat.JSON
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported --format '$raw'; expected text | markdown | json",
                )
        }
    }
}
