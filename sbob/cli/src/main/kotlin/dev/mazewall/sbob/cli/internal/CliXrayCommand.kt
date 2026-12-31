package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayOutputFormat
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayCommand {
    private val inputFlags = listOf("image", "rootfs-dir", "jar", "dir", "gav", "classpath-file", "pom", "gradle-lockfile", "sbom")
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
        val (mode, targetRaw) = resolveTarget(parsed)
        CliXrayTargetSupport.validateGavSupportFlags(parsed, hasGav = CliXrayTargetSupport.supportsMavenResolutionFlags(mode))
        val format = parseFormat(parsed.optionalSingle("format"))
        val options = CliXrayOptionsSupport.parseOptions(parsed)
        val outputPath = parsed.optionalSingle("output")?.let(Path::of)
        val multiOutputs = CliXrayOptionsSupport.resolveMultiOutputs(parsed, multiOutputSpecs)
        val targets =
            buildList {
                outputPath?.let { add(Triple("output", it, "X-Ray output")) }
                for ((flag, fmt, dest) in multiOutputs) {
                    add(Triple(flag, dest, "X-Ray ${fmt.name.lowercase(Locale.ROOT)} output"))
                }
            }
        CliXrayOptionsSupport.validateOutputTargets(targets)
        val classpathFile =
            if (mode == "classpath-file") {
                CliXrayTargetSupport.loadClasspathFile(Path.of(targetRaw))
            } else {
                null
            }
        val manifestPath = resolveManifestPath(mode, targetRaw)
        val collisionInputs = buildCollisionInputs(mode, targetRaw, manifestPath, classpathFile, options)
        CliXrayOptionsSupport.rejectInputOutputCollisions(targets, collisionInputs)
        val report = loadReport(mode, manifestPath?.toString() ?: targetRaw, classpathFile, parsed, options)
        val renderedByFormat = mutableMapOf<XrayOutputFormat, String>()
        for ((_, fmt, dest) in multiOutputs) {
            val content = renderedByFormat.getOrPut(fmt) { report.render(fmt) }
            CliXrayOptionsSupport.writeUtf8File(dest, content, "X-Ray ${fmt.name.lowercase(Locale.ROOT)} output")
        }
        val rendered = renderedByFormat.getOrPut(format) { report.render(format) }
        outputPath?.let { CliXrayOptionsSupport.writeUtf8File(it, rendered, "X-Ray output") }
        val htmlSummaryPath = outputPath ?: multiOutputs.firstOrNull { (_, fmt, _) -> fmt == XrayOutputFormat.HTML }?.third
        emitStdout(out, report, format, htmlSummaryPath, rendered)
        if (report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "X-Ray scan for '${report.subjectName}' is PARTIAL_UNVERIFIED " +
                    "(${report.unanalyzedArtifactCount} unanalyzed artifact(s), " +
                    "${report.guaranteeGaps.size} gap(s)); pass --allow-partial to accept incomplete results",
            )
        }
    }

    private fun resolveManifestPath(
        mode: String,
        targetRaw: String,
    ): Path? =
        if (mode in setOf("pom", "gradle-lockfile", "sbom")) {
            CliFileIoSupport.validateReadableNoSymlink(Path.of(targetRaw), "X-Ray $mode manifest")
        } else {
            null
        }

    private fun buildCollisionInputs(
        mode: String,
        targetRaw: String,
        manifestPath: Path?,
        classpathFile: CliXrayTargetSupport.ParsedClasspathFile?,
        options: dev.mazewall.sbob.core.DependencyXrayOptions,
    ): List<Pair<String, Path>> =
        buildList {
            if (mode != "gav") {
                val label = if (manifestPath != null) "--$mode" else mode
                add(label to (manifestPath ?: Path.of(targetRaw)))
            }
            classpathFile?.entries?.forEach { add("--classpath-file entry" to it) }
            options.extraSinksPaths.forEach { add("--extra-sinks" to it) }
        }

    private fun loadReport(
        mode: String,
        targetRaw: String,
        classpathFile: CliXrayTargetSupport.ParsedClasspathFile?,
        parsed: ParsedCliArgs,
        options: dev.mazewall.sbob.core.DependencyXrayOptions,
    ): dev.mazewall.sbob.core.XrayReport =
        when (mode) {
            "gav" -> CliXrayTargetSupport.scanGav(targetRaw, parsed, options)
            "pom" -> CliXrayTargetSupport.scanPom(Path.of(targetRaw), parsed, options)
            "gradle-lockfile" -> CliXrayTargetSupport.scanGradleLockfile(Path.of(targetRaw), parsed, options)
            "sbom" -> CliXrayTargetSupport.scanSbom(Path.of(targetRaw), parsed, options)
            "classpath-file" -> CliXrayTargetSupport.scanClasspathFile(checkNotNull(classpathFile), options)
            else -> CliXrayOptionsSupport.scanTarget(mode, Path.of(targetRaw), options)
        }

    private fun resolveTarget(parsed: ParsedCliArgs): Pair<String, String> {
        CliXrayTargetSupport.rejectMixedPositionalFlags(parsed, inputFlags)
        return if (parsed.positionals.isNotEmpty()) {
            val (posMode, posPath) =
                CliXrayTargetSupport.classifyPositionalTarget(parsed.positionals.single(), allowJsonReport = false)
            posMode to posPath.toString()
        } else {
            CliXrayTargetSupport.resolveSingleRawInput(parsed, inputFlags)
        }
    }

    private fun emitStdout(
        out: PrintWriter,
        report: dev.mazewall.sbob.core.XrayReport,
        format: XrayOutputFormat,
        htmlSummaryPath: Path?,
        rendered: String,
    ) {
        if (format == XrayOutputFormat.HTML && htmlSummaryPath != null) {
            val safeSubject = CliXrayOptionsSupport.sanitizeInline(report.subjectName)
            val safeHtmlPath = CliXrayOptionsSupport.sanitizeInline(htmlSummaryPath.toString())
            out.println(
                "SBoB X-Ray: $safeSubject | completeness=${report.completeness.name} | " +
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

    internal fun parseFormat(raw: String?): XrayOutputFormat {
        val norm = raw?.lowercase(Locale.ROOT) ?: return XrayOutputFormat.TEXT
        return when (norm) {
            "text" -> XrayOutputFormat.TEXT
            "markdown", "md" -> XrayOutputFormat.MARKDOWN
            "json" -> XrayOutputFormat.JSON
            "sarif" -> XrayOutputFormat.SARIF
            "html" -> XrayOutputFormat.HTML
            "cyclonedx", "cdx" -> XrayOutputFormat.CYCLONEDX
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported --format '$raw'; expected text | markdown | json | sarif | html | cyclonedx",
                )
        }
    }
}
