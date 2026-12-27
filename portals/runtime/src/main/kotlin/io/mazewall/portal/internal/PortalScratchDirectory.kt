package io.mazewall.portal.internal

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.subprocess.NoFollowTreeDelete
import io.mazewall.portal.PortalScratchPolicy
import io.mazewall.portal.spi.PosixPathTrust
import io.mazewall.portal.spi.VerifiedWorkerCache
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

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
        NoFollowTreeDelete.deleteRecursively(root)
    }
}
