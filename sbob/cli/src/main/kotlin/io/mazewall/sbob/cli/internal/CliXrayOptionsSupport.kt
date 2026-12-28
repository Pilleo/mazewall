package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.DependencyXrayOptions
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayOptionsSupport {
    fun resolveSingleInput(
        parsed: ParsedCliArgs,
        flags: List<String>,
    ): Pair<String, Path> {
        val provided = flags.filter { parsed.optionalSingle(it) != null }
        if (provided.size != 1) {
            val expected = flags.joinToString(", ") { "--$it" }
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Expected exactly one of $expected (got ${provided.map { "--$it" }})",
            )
        }
        val mode = provided.first()
        return mode to Path.of(parsed.requiredSingle(mode))
    }

    fun parseOptions(parsed: ParsedCliArgs): DependencyXrayOptions =
        DependencyXrayOptions(
            platform = parsed.optionalSingle("platform"),
            imageTag = parsed.optionalSingle("image-tag"),
            maxWitnessesPerCategory = parseMaxWitnesses(parsed.optionalSingle("max-witnesses")),
            targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let(Path::of),
        )

    fun writeUtf8File(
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

    private fun parseMaxWitnesses(raw: String?): Int {
        if (raw == null) return DependencyXrayOptions.DEFAULT_MAX_WITNESSES
        return raw.toIntOrNull()?.takeIf { it >= 1 }
            ?: throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid --max-witnesses '$raw'; expected positive integer",
            )
    }
}
