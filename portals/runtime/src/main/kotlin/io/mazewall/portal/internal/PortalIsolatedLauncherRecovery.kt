@file:OptIn(MazewallInternal::class)

package io.mazewall.portal.internal
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.spi.CleanupCollector
import io.mazewall.portal.spi.PosixPathTrust
import java.net.ConnectException
import java.net.UnixDomainSocketAddress
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

/** Process-lifetime exclusion for the operator launcher; the inode persists across crashes. */
internal class PortalIsolatedLauncherLock private constructor(
    private val channel: FileChannel,
    private val lock: FileLock,
) : Retireable {
    override fun retire() {
        val cleanup = CleanupCollector()
        cleanup.attempt("isolated launcher lock") { lock.close() }
        cleanup.attempt("isolated launcher lock channel") { channel.close() }
        cleanup.outcome().failureOrNull()?.let { throw it }
    }

    companion object {
        fun acquire(
            socketPath: Path,
            expectedOwnerUid: Long,
        ): PortalIsolatedLauncherLock {
            val lockPath = socketPath.resolveSibling("${socketPath.fileName}.lock")
            val channel =
                FileChannel.open(
                    lockPath,
                    setOf(
                        StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE,
                        NOFOLLOW_LINKS,
                    ),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
                )
            return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    require(!Files.isSymbolicLink(lockPath) && Files.isRegularFile(lockPath, NOFOLLOW_LINKS)) {
                        "isolated launcher lock is not a real regular file"
                    }
                    require(PosixPathTrust.unixId(lockPath, "unix:uid") == expectedOwnerUid) {
                        "isolated launcher lock has an unexpected owner"
                    }
                    require(Files.getPosixFilePermissions(lockPath, NOFOLLOW_LINKS).none { it in PosixPathTrust.WRITABLE_BY_OTHERS }) {
                        "isolated launcher lock is writable by another identity"
                    }
                    val lock =
                        try {
                            channel.tryLock()
                        } catch (_: OverlappingFileLockException) {
                            null
                        }
                    PortalIsolatedLauncherLock(
                        channel,
                        checkNotNull(lock) { "another isolated launcher owns the service lock" },
                    )
                },
                rollback = { channel.close() },
            )
        }
    }
}

internal object PortalIsolatedLauncherSocket {
    fun reconcile(
        socketPath: Path,
        expectedOwnerUid: Long,
        expectedGroupGid: Long,
    ) {
        if (!Files.exists(socketPath, NOFOLLOW_LINKS)) return
        require(!Files.isSymbolicLink(socketPath)) { "isolated launcher endpoint is a symbolic link" }
        val mode = (Files.getAttribute(socketPath, "unix:mode", NOFOLLOW_LINKS) as Number).toInt()
        require(mode and PosixPathTrust.FILE_TYPE_MASK == PosixPathTrust.SOCKET_TYPE) { "isolated launcher endpoint is not a Unix socket" }
        require(
            PosixPathTrust.unixId(socketPath, "unix:uid") == expectedOwnerUid &&
                PosixPathTrust.unixId(socketPath, "unix:gid") == expectedGroupGid,
        ) {
            "isolated launcher endpoint has unexpected ownership"
        }
        require(mode and PosixPathTrust.PERMISSION_MASK == SOCKET_PERMISSIONS) {
            "isolated launcher endpoint has unexpected permissions"
        }
        val live =
            try {
                SocketChannel.open(UnixDomainSocketAddress.of(socketPath)).use { }
                true
            } catch (_: ConnectException) {
                false
            }
        check(!live) { "another isolated launcher is accepting connections" }
        Files.delete(socketPath)
    }

    private const val SOCKET_PERMISSIONS = 0x1B0 // 0660
}

/** Removes only empty, structurally verified state left by an abruptly killed launcher. */
internal object PortalIsolatedLauncherRecovery {
    fun reconcile(registry: PortalIsolatedLauncherRegistry) {
        reconcileWithPolicy(
            registry = registry,
            expectedOwnerUid = ROOT_UID,
            identityAvailable = PortalIsolatedHostIdentityCatalog::isAvailable,
        )
    }

    internal fun reconcileWithPolicy(
        registry: PortalIsolatedLauncherRegistry,
        expectedOwnerUid: Long,
        identityAvailable: (Long, Long) -> Boolean = PortalIsolatedHostIdentityCatalog::isAvailable,
        deleteCgroup: (Path) -> Unit = Files::delete,
    ) {
        reconcileCgroups(requireNotNull(registry.cgroupRoot), expectedOwnerUid, deleteCgroup)
        repeat(registry.credentialCount) { offset ->
            val uid = registry.workerUidStart + offset
            val gid = registry.workerGidStart + offset
            require(identityAvailable(uid, gid)) {
                "isolated launcher recovery found a live reserved worker identity"
            }
        }
        reconcileWorkerEndpoints(registry.socketPath.parent.resolve("workers"), registry, expectedOwnerUid)
    }

    private fun reconcileCgroups(
        root: Path,
        expectedOwnerUid: Long,
        deleteCgroup: (Path) -> Unit,
    ) {
        Files.newDirectoryStream(root).use { entries ->
            entries.filter { Files.isDirectory(it, NOFOLLOW_LINKS) }.toList().forEach { directory ->
                requireTrustedDirectory(directory, expectedOwnerUid)
                require(directory.fileName.toString().matches(CGROUP_NAME)) {
                    "isolated launcher cgroup root contains an unrecognized child"
                }
                require(Files.readString(directory.resolve("cgroup.procs")).isBlank()) {
                    "isolated launcher recovery found a live worker cgroup"
                }
                deleteCgroup(directory)
            }
        }
    }

    private fun reconcileWorkerEndpoints(
        root: Path,
        registry: PortalIsolatedLauncherRegistry,
        expectedOwnerUid: Long,
    ) {
        Files.newDirectoryStream(root).use { entries ->
            entries.toList().forEach { directory ->
                requireTrustedDirectory(directory, expectedOwnerUid)
                require(directory.fileName.toString().matches(ENDPOINT_NAME)) {
                    "isolated launcher worker root contains an unrecognized entry"
                }
                val children = Files.newDirectoryStream(directory).use { it.toList() }
                require(children.all { it.fileName.toString() == WORKER_SOCKET_NAME } && children.size <= 1) {
                    "isolated launcher worker endpoint contains an unrecognized entry"
                }
                children.singleOrNull()?.let { socket -> removeStaleWorkerSocket(socket, registry) }
                Files.delete(directory)
            }
        }
    }

    private fun removeStaleWorkerSocket(
        socket: Path,
        registry: PortalIsolatedLauncherRegistry,
    ) {
        require(!Files.isSymbolicLink(socket)) { "isolated worker endpoint is a symbolic link" }
        val mode = (Files.getAttribute(socket, "unix:mode", NOFOLLOW_LINKS) as Number).toInt()
        require(
            mode and PosixPathTrust.FILE_TYPE_MASK == PosixPathTrust.SOCKET_TYPE &&
                mode and PosixPathTrust.PERMISSION_MASK == WORKER_SOCKET_PERMISSIONS,
        ) {
            "isolated worker endpoint has an unexpected type or mode"
        }
        val uid = PosixPathTrust.unixId(socket, "unix:uid")
        val gid = PosixPathTrust.unixId(socket, "unix:gid")
        require(uid in registry.workerUidStart..registry.workerUidEndInclusive) {
            "isolated worker endpoint has an unexpected owner"
        }
        require(gid == registry.workerGidStart + (uid - registry.workerUidStart)) {
            "isolated worker endpoint has an unexpected group"
        }
        Files.delete(socket)
    }

    private fun requireTrustedDirectory(
        path: Path,
        ownerUid: Long,
    ) {
        require(!Files.isSymbolicLink(path) && Files.isDirectory(path, NOFOLLOW_LINKS)) {
            "isolated launcher recovery entry is not a real directory"
        }
        require(PosixPathTrust.unixId(path, "unix:uid") == ownerUid) {
            "isolated launcher recovery directory has an unexpected owner"
        }
        require(Files.getPosixFilePermissions(path, NOFOLLOW_LINKS).none { it in PosixPathTrust.WRITABLE_BY_OTHERS }) {
            "isolated launcher recovery directory is writable by another identity"
        }
    }

    private const val ROOT_UID = 0L
    private const val WORKER_SOCKET_PERMISSIONS = 0x180 // 0600
    private const val WORKER_SOCKET_NAME = "worker.sock"
    private val CGROUP_NAME = Regex("portal-[1-9][0-9]*-[1-9][0-9]*")
    private val ENDPOINT_NAME = Regex("launch-[A-Za-z0-9._-]+")
}
