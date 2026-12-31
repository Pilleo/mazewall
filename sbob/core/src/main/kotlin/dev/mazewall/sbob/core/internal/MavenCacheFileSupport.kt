package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Symlink-hardened, bounded filesystem helpers for [MavenGavResolver] local repositories and cache.
 */
internal object MavenCacheFileSupport {
    const val MAX_DIGEST_FILE_BYTES: Int = 8 * 1024

    fun readSidecarText(path: Path): String =
        try {
            val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { stream -> stream.readNBytes(MAX_DIGEST_FILE_BYTES + 1) }
            if (bytes.size > MAX_DIGEST_FILE_BYTES) {
                throwInputError("Checksum sidecar '$path' exceeds $MAX_DIGEST_FILE_BYTES bytes")
            }
            String(bytes, StandardCharsets.UTF_8)
        } catch (ex: IOException) {
            throwInputError("Failed reading checksum sidecar '$path': ${ex.message.orEmpty()}", ex)
        }

    fun writeSha256Sidecar(
        target: Path,
        sha256Hex: String,
    ) {
        val sidecar = target.resolveSibling("${target.fileName}.sha256")
        val _ = writeFileAtomically(sidecar, ".sbob-sha-") { temp -> Files.writeString(temp, "$sha256Hex\n", StandardCharsets.UTF_8) }
    }

    fun <T> writeFileAtomically(
        target: Path,
        tempPrefix: String,
        writer: (Path) -> T?,
    ): T? {
        val tempFile =
            try {
                Files.createTempFile(target.parent, tempPrefix, ".tmp")
            } catch (ex: IOException) {
                throwInputError("Failed creating temp file in '${target.parent}': ${ex.message.orEmpty()}", ex)
            }
        var moved = false
        try {
            val result = writer(tempFile) ?: return null
            try {
                Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING)
            }
            moved = true
            return result
        } catch (ex: IOException) {
            throwInputError("Failed writing artifact '$target': ${ex.message.orEmpty()}", ex)
        } finally {
            if (!moved) {
                try {
                    Files.deleteIfExists(tempFile)
                } catch (_: IOException) {
                    // Best-effort cleanup of uncommitted temp file; preserve primary failure.
                }
            }
        }
    }

    fun confinedPath(
        root: Path,
        relativePath: String,
    ): Path {
        val normalizedRoot = root.toAbsolutePath().normalize()
        val target = normalizedRoot.resolve(relativePath).normalize()
        if (!target.startsWith(normalizedRoot) || target == normalizedRoot) {
            throwConfigError("Maven path escapes root directory '$normalizedRoot': '$relativePath'")
        }
        return target
    }

    fun verifyNoSymlinksBelowRoot(
        root: Path,
        target: Path,
    ) {
        val normalizedRoot = root.toAbsolutePath().normalize()
        var cursor = normalizedRoot
        for (segment in normalizedRoot.relativize(target.toAbsolutePath().normalize())) {
            cursor = cursor.resolve(segment)
            if (Files.isSymbolicLink(cursor)) {
                throwConfigError("Refusing symlink inside Maven repository/cache path: '$cursor'")
            }
        }
    }

    fun ensureParentDirsNoSymlinks(
        cacheRoot: Path,
        target: Path,
    ) {
        val normalizedRoot = cacheRoot.toAbsolutePath().normalize()
        val parent = target.parent ?: throwConfigError("Target cache path has no parent: '$target'")
        try {
            var cursor = normalizedRoot
            if (!Files.exists(cursor, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(cursor)
            for (segment in normalizedRoot.relativize(parent.toAbsolutePath().normalize())) {
                cursor = cursor.resolve(segment)
                if (Files.isSymbolicLink(cursor)) {
                    throwConfigError("Refusing symlink directory inside Maven cache: '$cursor'")
                }
                if (!Files.exists(cursor, LinkOption.NOFOLLOW_LINKS)) Files.createDirectory(cursor)
            }
        } catch (ex: IOException) {
            throwInputError("Failed creating Maven cache directory for '$target': ${ex.message.orEmpty()}", ex)
        }
    }

    private fun throwConfigError(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)

    private fun throwInputError(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, message, cause = cause)
}
