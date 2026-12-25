package io.mazewall.portal.internal

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.portal.PortalScratchPolicy
import io.mazewall.portal.spi.PosixPathTrust
import io.mazewall.portal.spi.VerifiedWorkerCache
import java.io.IOException
import java.nio.file.FileVisitOption
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.util.EnumSet

/** Owns creation and `NOFOLLOW_LINKS` recursive wipe of per-worker ephemeral scratch directories. */
internal object PortalScratchDirectory {
    private const val SCRATCH_DIR_PREFIX = "mazewall-scratch-"

    fun create(
        policy: PortalScratchPolicy.EphemeralDir,
        endpoint: PrivateUnixEndpoint,
        onCreated: (Path) -> Unit,
    ): Path {
        val parent = (policy.parentDirectory ?: Path.of(System.getProperty("java.io.tmpdir"))).toAbsolutePath()
        require(parent.normalize() == parent) {
            "portal scratch parentDirectory must not contain relative traversal segments: $parent"
        }
        require(VerifiedWorkerCache.isTrustedAncestorChain(parent, PosixPathTrust.currentUid())) {
            "portal scratch parentDirectory has an untrusted ancestor chain: $parent"
        }
        val created = Files.createTempDirectory(parent, SCRATCH_DIR_PREFIX, PosixPathTrust.privateDirectoryAttributes())
        val realDir =
            ResourceRetirement.runWithFailureRollback(
                action = {
                    val resolved = created.toRealPath(LinkOption.NOFOLLOW_LINKS)
                    require(resolved != resolved.root) { "portal scratch directory must not be filesystem root" }
                    resolved
                },
                rollback = { attempt { deleteNoFollow(created) } },
            )
        onCreated(realDir)
        require(!endpoint.dir.toRealPath(LinkOption.NOFOLLOW_LINKS).startsWith(realDir)) {
            "portal scratch directory must not enclose the broker endpoint directory"
        }
        return realDir
    }

    /** Recursively removes [root] without ever following symbolic links. */
    fun deleteNoFollow(root: Path) {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return
        if (Files.isSymbolicLink(root) || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            val _ = Files.deleteIfExists(root)
            return
        }
        Files.walkFileTree(
            root,
            EnumSet.noneOf(FileVisitOption::class.java),
            Int.MAX_VALUE,
            object : SimpleFileVisitor<Path>() {
                override fun visitFile(
                    file: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    val _ = Files.deleteIfExists(file)
                    return FileVisitResult.CONTINUE
                }

                override fun postVisitDirectory(
                    dir: Path,
                    exc: IOException?,
                ): FileVisitResult {
                    if (exc != null) throw exc
                    val _ = Files.deleteIfExists(dir)
                    return FileVisitResult.CONTINUE
                }
            },
        )
    }
}
