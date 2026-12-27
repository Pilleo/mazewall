package io.mazewall.platform.subprocess

import io.mazewall.platform.lifecycle.MazewallInternal
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path

/**
 * Deletes a directory tree without following symbolic links.
 *
 * Symlinks encountered during traversal are unlinked directly without descending
 * into their targets.
 */
@MazewallInternal
public object NoFollowTreeDelete {
    public fun deleteRecursively(root: Path) {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return
        if (Files.isSymbolicLink(root) || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            deleteLeafIfExists(root)
            return
        }
        val children =
            try {
                Files.list(root).use { stream -> stream.toList() }
            } catch (_: NoSuchFileException) {
                return
            }
        var firstFailure = deleteChildren(children)
        firstFailure = recordIoFailure(firstFailure) { deleteLeafIfExists(root) }
        if (firstFailure != null) throw firstFailure
    }

    private fun deleteChildren(children: List<Path>): IOException? {
        var firstFailure: IOException? = null
        for (child in children) {
            firstFailure = recordIoFailure(firstFailure) { deleteRecursively(child) }
        }
        return firstFailure
    }

    private inline fun recordIoFailure(
        existing: IOException?,
        action: () -> Unit,
    ): IOException? =
        try {
            action()
            existing
        } catch (failure: IOException) {
            if (existing == null) failure else existing.also { it.addSuppressed(failure) }
        }

    private fun deleteLeafIfExists(path: Path) {
        try {
            Files.deleteIfExists(path)
        } catch (_: NoSuchFileException) {
            // Already removed concurrently.
        }
    }
}
