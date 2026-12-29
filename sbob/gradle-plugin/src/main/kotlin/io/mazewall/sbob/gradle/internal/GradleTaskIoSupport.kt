package io.mazewall.sbob.gradle.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object GradleTaskIoSupport {
    private const val MAX_CONFIG_BYTES: Long = 64L * 1024L * 1024L
    private const val MAX_ASCII_CTRL = 0x20
    private const val ASCII_DEL = 0x7F
    private val moduleNameRegex = Regex("^[a-zA-Z0-9._]+$")
    private val filePermissions = PosixFilePermissions.fromString("rw-r--r--")

    fun validateModuleSpec(module: String) {
        if (module.isBlank() || '|' in module || ',' in module || containsControlChar(module)) {
            failConfig(
                "Invalid library capability module '$module'; must be non-blank and omit '|', ',', and control characters",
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
        if (outputDir.isBlank() || containsControlChar(outputDir)) {
            failConfig("Invalid jlink output directory '$outputDir'; must be non-blank and free of control characters")
        }
        val quotedOutput = posixSingleQuote(outputDir)
        return "jlink --add-modules ${modules.joinToString(",")} --strip-debug --no-man-pages --no-header-files --output $quotedOutput"
    }

    fun readRegularTextFile(
        path: Path,
        label: String,
        maxBytes: Long = MAX_CONFIG_BYTES,
    ): String {
        if (Files.isSymbolicLink(path)) {
            failConfig("Missing $label: $path")
        }
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: java.io.IOException) {
                failConfig("Missing $label: $path")
            }
        if (!attrs.isRegularFile) {
            failConfig("Missing $label: $path")
        }
        if (attrs.size() > maxBytes) {
            failConfig("$label '$path' exceeds size limit ($maxBytes bytes)")
        }
        val readLimit = if (maxBytes >= Int.MAX_VALUE.toLong()) Int.MAX_VALUE else (maxBytes + 1).toInt()
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(readLimit) }
        if (bytes.size.toLong() > maxBytes) {
            failConfig("$label '$path' exceeds size limit ($maxBytes bytes)")
        }
        return String(bytes, StandardCharsets.UTF_8)
    }

    fun writeTextAtomicallyNoSymlink(
        dest: Path,
        content: String,
    ) {
        val outAbs = validateOutputTarget(dest)
        val parent = checkNotNull(outAbs.parent)
        Files.createDirectories(parent)
        val tmp = Files.createTempFile(parent, ".sbob-out-", ".tmp")
        try {
            Files.writeString(tmp, content, StandardCharsets.UTF_8)
            Files.getFileAttributeView(tmp, PosixFileAttributeView::class.java)?.setPermissions(filePermissions)
            try {
                Files.move(tmp, outAbs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp, outAbs, StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            Files.deleteIfExists(tmp)
        }
    }

    private fun validateOutputTarget(dest: Path): Path {
        val abs = dest.toAbsolutePath()
        val outAbs = abs.normalize()
        if (Files.isSymbolicLink(dest) || Files.isSymbolicLink(outAbs)) {
            failConfig("Refusing to overwrite symlinked output file: $dest")
        }
        validateNoSymlinkBeforeDotDot(abs, dest)
        if (Files.isDirectory(dest, LinkOption.NOFOLLOW_LINKS) || Files.isDirectory(outAbs, LinkOption.NOFOLLOW_LINKS)) {
            failConfig("Refusing to overwrite directory with output file: $dest")
        }
        val parent = outAbs.parent ?: failConfig("Output path has no parent directory: $dest")
        if (Files.isSymbolicLink(parent)) {
            failConfig("Refusing to write output inside symlinked directory: $parent")
        }
        return outAbs
    }

    private fun validateNoSymlinkBeforeDotDot(
        abs: Path,
        dest: Path,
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
                        failConfig("Refusing to traverse symlinked ancestor before '..' for output file: $dest")
                    }
                }
                else -> {
                    val next = (stack.lastOrNull() ?: root)?.resolve(part) ?: part
                    stack.addLast(next)
                }
            }
        }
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

    private fun posixSingleQuote(value: String): String = "'${value.replace("'", "'\\''")}'"

    private fun containsControlChar(value: String): Boolean = value.any { it.code < MAX_ASCII_CTRL || it.code == ASCII_DEL }

    private fun failConfig(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
}
