package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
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
    private const val STREAM_BUFFER_BYTES = 8192
    private const val MAX_COVERAGE_PERCENT = 100.0
    private const val MAX_ASCII_CTRL = 0x20
    private const val ASCII_DEL = 0x7F
    private val moduleNameRegex = Regex("^[a-zA-Z0-9._]+$")
    private val unsignedEpochRegex = Regex("^[0-9]+$")
    private val filePermissions = PosixFilePermissions.fromString("rw-r--r--")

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
        requireRegularFileWithinLimit(path, label, maxBytes, missingExitCode)
        val readLimit = if (maxBytes >= Int.MAX_VALUE.toLong()) Int.MAX_VALUE else (maxBytes + 1).toInt()
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(readLimit) }
        if (bytes.size.toLong() > maxBytes) {
            failConfig("$label '$path' exceeds size limit ($maxBytes bytes)")
        }
        return bytes
    }

    fun copyRegularFileBoundedTo(
        source: Path,
        dest: Path,
        label: String,
        maxBytes: Long,
        missingExitCode: ExitCode = ExitCode.ERR_INVALID_INPUT,
    ) {
        requireRegularFileWithinLimit(source, label, maxBytes, missingExitCode)
        val buffer = ByteArray(STREAM_BUFFER_BYTES)
        var total = 0L
        Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS).use { input ->
            Files.newOutputStream(dest).use { output ->
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read.toLong()
                    if (total > maxBytes) {
                        failConfig("$label '$source' exceeds size limit ($maxBytes bytes)")
                    }
                    output.write(buffer, 0, read)
                }
            }
        }
    }

    private fun requireRegularFileWithinLimit(
        path: Path,
        label: String,
        maxBytes: Long,
        missingExitCode: ExitCode,
    ) {
        if (Files.isSymbolicLink(path)) {
            failWith(missingExitCode, "Missing or non-regular $label: $path")
        }
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: IOException) {
                failWith(missingExitCode, "Missing or non-regular $label: $path")
            }
        if (!attrs.isRegularFile) {
            failWith(missingExitCode, "Missing or non-regular $label: $path")
        }
        if (attrs.size() > maxBytes) {
            failConfig("$label '$path' exceeds size limit ($maxBytes bytes)")
        }
    }

    fun validateAtomicOutputTarget(
        dest: Path,
        label: String,
    ): Path {
        val abs = dest.toAbsolutePath()
        val outAbs = abs.normalize()
        if (Files.isSymbolicLink(dest) || Files.isSymbolicLink(outAbs)) {
            failConfig("Refusing to overwrite symlinked $label: $dest")
        }
        validateNoSymlinkBeforeDotDot(abs, dest, label)
        if (Files.isDirectory(dest, LinkOption.NOFOLLOW_LINKS) || Files.isDirectory(outAbs, LinkOption.NOFOLLOW_LINKS)) {
            failConfig("Failed to write $label to '$dest': target is a directory")
        }
        val parent = outAbs.parent ?: failConfig("No parent directory for $label: $dest")
        if (Files.isSymbolicLink(parent)) {
            failConfig("Refusing to write $label inside symlinked directory: $parent")
        }
        return outAbs
    }

    fun validateReadableNoSymlink(
        path: Path,
        label: String,
    ): Path {
        val abs = path.toAbsolutePath()
        val norm = abs.normalize()
        if (Files.isSymbolicLink(path) || Files.isSymbolicLink(norm)) {
            failConfig("Refusing to read symlinked $label: $path")
        }
        validateNoSymlinkBeforeDotDot(abs, path, label)
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) || Files.isDirectory(norm, LinkOption.NOFOLLOW_LINKS)) {
            failConfig("Expected regular file for $label, got directory: $path")
        }
        val parent = norm.parent ?: failConfig("No parent directory for $label: $path")
        if (Files.isSymbolicLink(parent)) {
            failConfig("Refusing to read $label inside symlinked directory: $parent")
        }
        return norm
    }

    private fun validateNoSymlinkBeforeDotDot(
        abs: Path,
        displayPath: Path,
        label: String,
    ) {
        val root = abs.root
        val stack = ArrayDeque<Path>()
        for (part in abs) {
            val segment = part.toString()
            when {
                segment == "." -> Unit
                segment == ".." -> {
                    val popped = stack.removeLastOrNull()
                    if (popped != null && Files.isSymbolicLink(popped)) {
                        failConfig("Refusing to traverse symlinked ancestor before '..' for $label: $displayPath")
                    }
                }
                else -> {
                    val next = (stack.lastOrNull() ?: root)?.resolve(part) ?: part
                    stack.addLast(next)
                }
            }
        }
    }

    fun applyDefaultFilePermissions(path: Path) {
        Files.getFileAttributeView(path, PosixFileAttributeView::class.java)?.setPermissions(filePermissions)
    }

    fun moveReplacingAtomically(
        tmp: Path,
        dest: Path,
    ) {
        try {
            Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING)
        }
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
            val outAbs = validateAtomicOutputTarget(dest, label)
            val parent = checkNotNull(outAbs.parent)
            Files.createDirectories(parent)
            val tmp = Files.createTempFile(parent, ".sbob-cli-", ".tmp")
            try {
                Files.writeString(tmp, content, StandardCharsets.UTF_8)
                applyDefaultFilePermissions(tmp)
                moveReplacingAtomically(tmp, outAbs)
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
        if (!unsignedEpochRegex.matches(trimmed)) {
            failConfig("Invalid SOURCE_DATE_EPOCH '$raw'; expected non-negative integer Unix epoch seconds")
        }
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
