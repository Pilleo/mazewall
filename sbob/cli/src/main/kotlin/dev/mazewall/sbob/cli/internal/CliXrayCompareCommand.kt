package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.XrayComparisonFormat
import dev.mazewall.sbob.core.XrayComparisonReport
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayLibraryComparator
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayCompareCommand {
    private const val MIN_INPUTS = 2

    private val multiOutputSpecs =
        listOf(
            "json-out" to XrayComparisonFormat.JSON,
            "markdown-out" to XrayComparisonFormat.MARKDOWN,
            "html-out" to XrayComparisonFormat.HTML,
            "text-out" to XrayComparisonFormat.TEXT,
        )

    private data class CompareEntry(
        val mode: String,
        val rawValue: String,
        val resolvedPath: Path?,
        val inputFlagLabel: String?,
    )

    fun execute(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        CliXrayTargetSupport.rejectMixedPositionalFlags(parsed, listOf("jar", "gav"))
        val format = parseFormat(parsed.optionalSingle("format"))
        val entries = resolveOrderedEntries(parsed)
        if (entries.size < MIN_INPUTS) {
            CliFileIoSupport.failConfig(
                "xray-compare requires at least $MIN_INPUTS total inputs across positional targets, --jar, --report, and --gav (got ${entries.size})",
            )
        }
        CliXrayTargetSupport.validateGavSupportFlags(parsed, hasGav = entries.any { it.mode == "gav" }, allowManifests = false)
        val options = CliXrayOptionsSupport.parseOptions(parsed)
        val outputPath = parsed.optionalSingle("output")?.let(Path::of)
        val multiOutputs = CliXrayOptionsSupport.resolveMultiOutputs(parsed, multiOutputSpecs)
        validateCompareOutputs(entries, options, outputPath, multiOutputs)
        val (reports, partialLiveScans) = loadAllEntries(entries, parsed, options)
        val comparison = XrayLibraryComparator.compare(reports)
        val rendered = writeOutputs(comparison, format, outputPath, multiOutputs)
        val htmlSummaryPath = outputPath ?: multiOutputs.firstOrNull { (_, fmt, _) -> fmt == XrayComparisonFormat.HTML }?.third
        emitStdout(out, comparison, format, htmlSummaryPath, rendered)
        rejectPartialIfDisallowed(parsed, partialLiveScans)
    }

    private fun validateCompareOutputs(
        entries: List<CompareEntry>,
        options: DependencyXrayOptions,
        outputPath: Path?,
        multiOutputs: List<Triple<String, XrayComparisonFormat, Path>>,
    ) {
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
                for (entry in entries) {
                    val path = entry.resolvedPath ?: continue
                    add((entry.inputFlagLabel ?: entry.mode) to path)
                }
                options.extraSinksPaths.forEach { add("--extra-sinks" to it) }
            }
        CliXrayOptionsSupport.rejectInputOutputCollisions(outputTargets, inputs)
    }

    private fun loadAllEntries(
        entries: List<CompareEntry>,
        parsed: ParsedCliArgs,
        options: DependencyXrayOptions,
    ): Pair<List<XrayReport>, List<XrayReport>> {
        val reports = mutableListOf<XrayReport>()
        val partialLiveScans = mutableListOf<XrayReport>()
        for (entry in entries) {
            val report = loadEntry(entry, parsed, options)
            reports.add(report)
            if (entry.mode != "json" && report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED) {
                partialLiveScans.add(report)
            }
        }
        return reports to partialLiveScans
    }

    private fun emitStdout(
        out: PrintWriter,
        comparison: XrayComparisonReport,
        format: XrayComparisonFormat,
        htmlSummaryPath: Path?,
        rendered: String,
    ) {
        if (format == XrayComparisonFormat.HTML && htmlSummaryPath != null) {
            val safeHtmlPath = CliXrayOptionsSupport.sanitizeInline(htmlSummaryPath.toString())
            out.println(
                "SBoB X-Ray Compare: ${comparison.candidates.size} candidates | " +
                    "matrixRows=${comparison.matrix.size} | html=$safeHtmlPath",
            )
        } else {
            out.print(rendered)
            if (!rendered.endsWith("\n")) {
                out.println()
            }
        }
    }

    private fun rejectPartialIfDisallowed(
        parsed: ParsedCliArgs,
        partialLiveScans: List<XrayReport>,
    ) {
        if (partialLiveScans.isEmpty() || parsed.hasFlag("allow-partial")) return
        val subjects =
            partialLiveScans.joinToString(", ") {
                "'${CliXrayOptionsSupport.sanitizeInline(it.subjectName)}'"
            }
        throw SbobFailureException(
            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
            "X-Ray comparison includes PARTIAL_UNVERIFIED scan(s): $subjects; " +
                "pass --allow-partial to accept incomplete results",
        )
    }

    private fun resolveOrderedEntries(parsed: ParsedCliArgs): List<CompareEntry> = parsed.orderedInputs.map(::toCompareEntry)

    private fun toCompareEntry(item: OrderedCliInput): CompareEntry =
        when (item.kind) {
            "jar" -> CompareEntry("jar", item.value, Path.of(item.value), "--jar")
            "report" ->
                CompareEntry(
                    "json",
                    item.value,
                    CliFileIoSupport.validateReadableNoSymlink(Path.of(item.value), "X-Ray report"),
                    "--report",
                )
            "gav" -> CompareEntry("gav", item.value, null, "--gav")
            else -> {
                val (mode, path) = CliXrayTargetSupport.classifyPositionalTarget(item.value, allowJsonReport = true, allowManifests = false)
                val validated =
                    if (mode == "json") {
                        CliFileIoSupport.validateReadableNoSymlink(path, "X-Ray report")
                    } else {
                        path
                    }
                CompareEntry(mode, item.value, validated, "positional")
            }
        }

    private fun loadEntry(
        entry: CompareEntry,
        parsed: ParsedCliArgs,
        options: DependencyXrayOptions,
    ): XrayReport =
        when (entry.mode) {
            "json" -> CliXrayOptionsSupport.readXrayJsonNoSymlink(checkNotNull(entry.resolvedPath), "X-Ray report")
            "gav" -> CliXrayTargetSupport.scanGav(entry.rawValue, parsed, options)
            else -> CliXrayOptionsSupport.scanTarget(entry.mode, checkNotNull(entry.resolvedPath), options)
        }

    private fun writeOutputs(
        comparison: XrayComparisonReport,
        format: XrayComparisonFormat,
        outputPath: Path?,
        multiOutputs: List<Triple<String, XrayComparisonFormat, Path>>,
    ): String {
        val renderedByFormat = mutableMapOf<XrayComparisonFormat, String>()
        for ((_, fmt, dest) in multiOutputs) {
            val content = renderedByFormat.getOrPut(fmt) { comparison.render(fmt) }
            CliXrayOptionsSupport.writeUtf8File(dest, content, "X-Ray comparison ${fmt.name.lowercase(Locale.ROOT)} output")
        }
        val rendered = renderedByFormat.getOrPut(format) { comparison.render(format) }
        outputPath?.let { CliXrayOptionsSupport.writeUtf8File(it, rendered, "X-Ray comparison output") }
        return rendered
    }

    private fun parseFormat(raw: String?): XrayComparisonFormat {
        val norm = raw?.lowercase(Locale.ROOT) ?: return XrayComparisonFormat.TEXT
        return when (norm) {
            "text" -> XrayComparisonFormat.TEXT
            "markdown", "md" -> XrayComparisonFormat.MARKDOWN
            "json" -> XrayComparisonFormat.JSON
            "html" -> XrayComparisonFormat.HTML
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported --format '$raw'; expected text | markdown | json | html",
                )
        }
    }
}
