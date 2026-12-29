package io.mazewall.sbob.runtime

import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Stages verified native library bytes once per digest into a private `0700`/`0500` directory. */
internal class NativeLibraryStager(
    private val stagingRootParent: Path?,
) {
    private val stagingLock = Any()
    private val stagingDirRef = AtomicReference<Path?>(null)
    private val stagedByDigest = ConcurrentHashMap<String, Path>()

    fun stageIfAbsent(
        sourcePath: Path,
        sha: String,
        bytes: ByteArray,
    ): Path {
        val fileName = safeStagedFileName(sourcePath, sha)
        stagedByDigest[sha]?.let { existing ->
            if (Files.isRegularFile(existing)) {
                return existing
            }
        }
        val staged = stageVerifiedBytes(sha, fileName, bytes)
        return stagedByDigest.putIfAbsent(sha, staged) ?: staged
    }

    private fun safeStagedFileName(
        sourcePath: Path,
        sha: String,
    ): String {
        val candidate = sourcePath.fileName?.toString()
        return if (candidate != null && !candidate.contains("..") && SAFE_STAGED_FILENAME_REGEX.matches(candidate)) {
            candidate
        } else {
            "lib-$sha.so"
        }
    }

    private fun stageVerifiedBytes(
        sha: String,
        fileName: String,
        bytes: ByteArray,
    ): Path {
        val digestDir = createDigestStagingDir(sha)
        val target = digestDir.resolve(fileName)
        val tmp =
            try {
                Files.createTempFile(digestDir, "stage-", ".tmp")
            } catch (ioe: IOException) {
                throw SecurityException("Failed to stage verified native library '$sha': ${ioe.message.orEmpty()}", ioe)
            }
        try {
            Files.write(tmp, bytes)
            applyPosixPermissions(tmp, STAGED_FILE_PERMS)
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (ioe: IOException) {
            Files.deleteIfExists(tmp)
            throw SecurityException("Failed to stage verified native library '$sha': ${ioe.message.orEmpty()}", ioe)
        }
        target.toFile().deleteOnExit()
        return target
    }

    private fun createDigestStagingDir(sha: String): Path {
        val digestDir = getOrCreateStagingDir().resolve("lib-$sha")
        try {
            Files.createDirectories(digestDir)
            applyPosixPermissions(digestDir, STAGING_DIR_PERMS)
            digestDir.toFile().deleteOnExit()
        } catch (ioe: IOException) {
            throw SecurityException("Failed to create staging directory for '$sha': ${ioe.message.orEmpty()}", ioe)
        }
        return digestDir
    }

    private fun getOrCreateStagingDir(): Path {
        stagingDirRef.get()?.let { return it }
        synchronized(stagingLock) {
            stagingDirRef.get()?.let { return it }
            val parent = stagingRootParent
            val created =
                if (parent != null) {
                    Files.createDirectories(parent)
                    createPrivateTempDirectory(parent, "sbob-native-stage-")
                } else {
                    createPrivateTempDirectory(null, "sbob-native-stage-")
                }
            created.toFile().deleteOnExit()
            stagingDirRef.set(created)
            return created
        }
    }

    private fun createPrivateTempDirectory(
        parent: Path?,
        prefix: String,
    ): Path {
        val dir =
            if (isPosixFileSystem()) {
                val attr = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(STAGING_DIR_PERMS))
                if (parent != null) {
                    Files.createTempDirectory(parent, prefix, attr)
                } else {
                    Files.createTempDirectory(prefix, attr)
                }
            } else if (parent != null) {
                Files.createTempDirectory(parent, prefix)
            } else {
                Files.createTempDirectory(prefix)
            }
        applyPosixPermissions(dir, STAGING_DIR_PERMS)
        return dir
    }

    private fun applyPosixPermissions(
        path: Path,
        permissions: String,
    ) {
        if (isPosixFileSystem()) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions))
        }
    }

    private fun isPosixFileSystem(): Boolean = FileSystems.getDefault().supportedFileAttributeViews().contains("posix")

    private companion object {
        const val STAGING_DIR_PERMS: String = "rwx------"
        const val STAGED_FILE_PERMS: String = "r-x------"
        val SAFE_STAGED_FILENAME_REGEX: Regex = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
    }
}
