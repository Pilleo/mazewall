package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.DependencyXrayOptions
import io.mazewall.sbob.core.DependencyXrayScanner
import io.mazewall.sbob.core.XrayCompleteness
import io.mazewall.sbob.core.XrayOutputFormat
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.PrintWriter
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayCommand {
    private val inputFlags = listOf("image", "rootfs-dir", "jar", "dir")

    fun execute(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val provided = inputFlags.filter { parsed.optionalSingle(it) != null }
        if (provided.size != 1) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Expected exactly one of --image, --rootfs-dir, --jar, or --dir (got ${provided.map { "--$it" }})",
            )
        }
        val mode = provided.first()
        val targetPath = Path.of(parsed.requiredSingle(mode))
        val format = parseFormat(parsed.optionalSingle("format"))
        val maxWitnesses = parseMaxWitnesses(parsed.optionalSingle("max-witnesses"))
        val options =
            DependencyXrayOptions(
                platform = parsed.optionalSingle("platform"),
                imageTag = parsed.optionalSingle("image-tag"),
                maxWitnessesPerCategory = maxWitnesses,
                targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let(Path::of),
            )
        val report =
            when (mode) {
                "image" -> DependencyXrayScanner.scanImage(targetPath, options)
                "rootfs-dir" -> DependencyXrayScanner.scanRootfsDir(targetPath, options)
                "jar" -> DependencyXrayScanner.scanJar(targetPath, options)
                else -> DependencyXrayScanner.scanDirectory(targetPath, options)
            }
        val rendered = report.render(format)
        val outputPath = parsed.optionalSingle("output")?.let(Path::of)
        outputPath?.let { writeOutput(it, rendered) }
        if (format == XrayOutputFormat.HTML && outputPath != null) {
            out.println(
                "SBoB X-Ray: ${report.subjectName} | completeness=${report.completeness.name} | " +
                    "artifacts=${report.artifacts.size} analyzed, ${report.unanalyzedArtifactCount} unanalyzed | " +
                    "gaps=${report.guaranteeGaps.size} | html=$outputPath",
            )
        } else {
            out.print(rendered)
            if (!rendered.endsWith("\n")) {
                out.println()
            }
        }
        if (report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED && !parsed.hasFlag("allow-partial")) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "X-Ray scan for '${report.subjectName}' is PARTIAL_UNVERIFIED " +
                    "(${report.unanalyzedArtifactCount} unanalyzed artifact(s), " +
                    "${report.guaranteeGaps.size} gap(s)); pass --allow-partial to accept incomplete results",
            )
        }
    }

    private fun parseFormat(raw: String?): XrayOutputFormat {
        val norm = raw?.lowercase(Locale.ROOT) ?: return XrayOutputFormat.TEXT
        return when (norm) {
            "text" -> XrayOutputFormat.TEXT
            "markdown", "md" -> XrayOutputFormat.MARKDOWN
            "json" -> XrayOutputFormat.JSON
            "html" -> XrayOutputFormat.HTML
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported --format '$raw'; expected text | markdown | json | html",
                )
        }
    }

    private fun writeOutput(
        dest: Path,
        rendered: String,
    ) {
        try {
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, rendered, StandardCharsets.UTF_8)
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Failed to write X-Ray output to '$dest': ${ex.message.orEmpty()}",
                cause = ex,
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
}
