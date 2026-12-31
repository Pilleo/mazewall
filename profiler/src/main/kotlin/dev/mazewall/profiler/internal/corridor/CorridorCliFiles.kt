@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.profiler.internal.corridor

import dev.mazewall.platform.socket.StrictUtf8
import java.io.IOException
import java.nio.charset.CharacterCodingException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/** Shared strict UTF-8 and symlink-safe file helpers for corridor CLI commands. */
internal object CorridorCliFiles {
    fun decodeStrictUtf8(
        bytes: ByteArray,
        description: String,
    ): String =
        try {
            StrictUtf8.decode(bytes)
        } catch (malformed: CharacterCodingException) {
            throw IllegalArgumentException("$description is not valid UTF-8", malformed)
        }

    fun decodeStrictUtf8(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        description: String,
    ): String =
        try {
            StrictUtf8.decode(bytes, offset, length)
        } catch (malformed: CharacterCodingException) {
            throw IllegalArgumentException("$description is not valid UTF-8", malformed)
        }

    fun readBoundedRegularFile(
        path: Path,
        maxBytes: Int,
        description: String,
    ): ByteArray {
        require(path.isAbsolute && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            "$description must be an existing absolute regular file: $path"
        }
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(maxBytes + 1) }
        require(bytes.size <= maxBytes) {
            "$description exceeds $maxBytes bytes: $path"
        }
        return bytes
    }

    fun requireAbsentOutput(
        output: Path,
        description: String,
    ): Path {
        require(output.isAbsolute) { "$description path must be absolute: $output" }
        require(!Files.exists(output, LinkOption.NOFOLLOW_LINKS)) { "$description already exists: $output" }
        val parent = requireNotNull(output.parent) { "$description must have a parent directory: $output" }
        require(Files.isDirectory(parent)) { "$description directory must exist: $parent" }
        return parent
    }

    fun writeNewFileAtomic(
        output: Path,
        content: String,
        tempPrefix: String,
        tempSuffix: String,
        description: String,
    ) {
        val parent = requireAbsentOutput(output, description)
        val temporary = Files.createTempFile(parent, tempPrefix, tempSuffix)
        try {
            Files.writeString(temporary, content)
            try {
                // Use link(2) rather than rename(2) so an existing file or dangling symlink is never overwritten.
                Files.createLink(output, temporary)
            } catch (exists: FileAlreadyExistsException) {
                throw IllegalArgumentException("$description already exists: $output", exists)
            } catch (cause: UnsupportedOperationException) {
                throw IOException("Target filesystem does not support atomic hard-link creation for '$output'", cause)
            }
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    fun writeSpecAtomicReplace(
        output: Path,
        specText: String,
    ) {
        val parent = requireNotNull(output.parent) { "spec.conf output must have a parent directory: $output" }
        val temporary = Files.createTempFile(parent, ".spec-", ".conf")
        var moved = false
        try {
            Files.writeString(temporary, specText)
            Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            moved = true
        } finally {
            if (!moved) Files.deleteIfExists(temporary)
        }
    }
}
