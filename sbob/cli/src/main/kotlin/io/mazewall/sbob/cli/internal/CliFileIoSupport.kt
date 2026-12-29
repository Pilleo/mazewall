package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.DateTimeException
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeParseException
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object CliFileIoSupport {
    const val MAX_CONFIG_BYTES: Long = 64L * 1024L * 1024L
    const val MAX_JAR_BYTES: Long = 256L * 1024L * 1024L
    const val MAX_BUNDLE_BYTES: Long = 1024L * 1024L
    private const val MAX_COVERAGE_PERCENT = 100.0
    private const val MAX_ASCII_CTRL = 0x20
    private const val ASCII_DEL = 0x7F
    private val moduleNameRegex = Regex("^[a-zA-Z0-9._]+$")

    fun readRegularTextFile(
        path: Path,
        label: String,
        maxBytes: Long = MAX_CONFIG_BYTES,
    ): String {
        val bytes = readRegularBytesBounded(path, label, maxBytes, ExitCode.ERR_INVALID_CONFIGURATION)
        return String(bytes, StandardCharsets.UTF_8)
    }

    fun readRegularBytesBounded(
        path: Path,
        label: String,
        maxBytes: Long,
        missingExitCode: ExitCode = ExitCode.ERR_INVALID_INPUT,
    ): ByteArray {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            failWith(missingExitCode, "Missing or non-regular $label: $path")
        }
        val reportedSize = Files.size(path)
        if (reportedSize > maxBytes) {
            failConfig("$label '$path' exceeds size limit ($maxBytes bytes)")
        }
        val readLimit = if (maxBytes >= Int.MAX_VALUE.toLong()) Int.MAX_VALUE else (maxBytes + 1).toInt()
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(readLimit) }
        if (bytes.size.toLong() > maxBytes) {
            failConfig("$label '$path' exceeds size limit ($maxBytes bytes)")
        }
        return bytes
    }

    private fun failWith(
        exitCode: ExitCode,
        message: String,
    ): Nothing = throw SbobFailureException(exitCode, message)

    fun writeTextAtomicallyNoSymlink(
        dest: Path,
        content: String,
        label: String,
    ) {
        try {
            if (Files.isSymbolicLink(dest)) {
                failConfig("Refusing to overwrite symlinked $label: $dest")
            }
            if (Files.isDirectory(dest, LinkOption.NOFOLLOW_LINKS)) {
                failConfig("Failed to write $label to '$dest': target is a directory")
            }
            val parent = dest.toAbsolutePath().normalize().parent ?: failConfig("No parent directory for $label: $dest")
            if (Files.isSymbolicLink(parent)) {
                failConfig("Refusing to write $label inside symlinked directory: $parent")
            }
            Files.createDirectories(parent)
            val tmp = Files.createTempFile(parent, ".sbob-cli-", ".tmp")
            try {
                Files.writeString(tmp, content, StandardCharsets.UTF_8)
                try {
                    Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                } catch (_: AtomicMoveNotSupportedException) {
                    Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING)
                }
            } finally {
                Files.deleteIfExists(tmp)
            }
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Failed to write $label to '$dest': ${ex.message.orEmpty()}",
                cause = ex,
            )
        }
    }

    fun buildJlinkCommand(
        modules: List<String>,
        outputDir: String,
    ): String {
        if (modules.isEmpty()) {
            failConfig("Cannot emit jlink command with empty module list")
        }
        for (module in modules) {
            if (!moduleNameRegex.matches(module)) {
                failConfig("Invalid JDK module name '$module' in sbob-jvm.yaml")
            }
        }
        if (outputDir.isBlank() || outputDir.any { it.code < MAX_ASCII_CTRL || it.code == ASCII_DEL }) {
            failConfig("Invalid --jlink-output '$outputDir'; must be non-blank and free of control characters")
        }
        val quotedOut = "'${outputDir.replace("'", "'\\''")}'"
        return "jlink --add-modules ${modules.joinToString(",")} --strip-debug --no-man-pages --no-header-files --output $quotedOut"
    }

    fun parseMinCoverage(
        raw: String?,
        flagName: String,
    ): Double? {
        if (raw == null) return null
        val value = raw.toDoubleOrNull()
        if (value == null || !value.isFinite() || value < 0.0 || value > MAX_COVERAGE_PERCENT) {
            failConfig("Invalid --$flagName '$raw'; expected finite number in [0, 100]")
        }
        return value
    }

    fun parseReferenceDate(raw: String): LocalDate =
        try {
            LocalDate.parse(raw)
        } catch (ex: DateTimeParseException) {
            failConfig("Invalid --reference-date '$raw'; expected ISO-8601 YYYY-MM-DD", ex)
        }

    fun parseSourceDateEpoch(raw: String?): LocalDate? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val epochSec =
            trimmed.toLongOrNull()
                ?: failConfig("Invalid SOURCE_DATE_EPOCH '$raw'; expected integer Unix epoch seconds")
        return try {
            Instant.ofEpochSecond(epochSec).atOffset(ZoneOffset.UTC).toLocalDate()
        } catch (ex: DateTimeException) {
            failConfig("Out-of-range SOURCE_DATE_EPOCH '$raw': ${ex.message.orEmpty()}", ex)
        }
    }

    fun parseStrictBoolean(
        raw: String?,
        flagName: String,
        defaultValue: Boolean,
    ): Boolean =
        when (raw?.lowercase(Locale.ROOT)) {
            null -> defaultValue
            "true" -> true
            "false" -> false
            else -> failConfig("Invalid boolean value '$raw' for --$flagName; expected true | false")
        }

    fun sanitizeDraftProfileName(rawName: String): String {
        val base =
            rawName
                .removeSuffix(".jar")
                .lowercase(Locale.ROOT)
                .replace(Regex("[^a-z0-9-]"), "-")
                .replace(Regex("-+"), "-")
                .trim('-')
                .ifEmpty { "sbob" }
        return "$base-admission-draft"
    }

    fun requireExclusiveFlag(
        parsed: ParsedCliArgs,
        flags: List<String>,
        description: String,
    ): String {
        val provided = flags.filter { parsed.optionalSingle(it) != null || (it == "classes-dir" && parsed.multi(it).isNotEmpty()) }
        if (provided.size != 1) {
            failConfig("$description (expected exactly one of ${flags.joinToString(", ") { "--$it" }}, got ${provided.map { "--$it" }})")
        }
        return provided.first()
    }

    fun failConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
