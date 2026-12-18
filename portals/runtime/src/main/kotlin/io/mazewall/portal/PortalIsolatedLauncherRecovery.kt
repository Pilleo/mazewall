package io.mazewall.portal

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
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

/** Process-lifetime exclusion for the operator launcher; the inode persists across crashes. */
internal class PortalIsolatedLauncherLock private constructor(
    private val channel: FileChannel,
    private val lock: FileLock,
) : AutoCloseable {
    @Suppress("TooGenericExceptionCaught") // File lock and channel are independent native owners.
    override fun close() {
        var failure: Throwable? = null
        try {
            lock.close()
        } catch (cleanup: Throwable) {
            failure = cleanup
        }
        try {
            channel.close()
        } catch (cleanup: Throwable) {
            failure?.addSuppressed(cleanup) ?: run { failure = cleanup }
        }
        failure?.let { throw it }
    }

    companion object {
        @Suppress("TooGenericExceptionCaught") // A failed validation must still close the newly opened channel.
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
            try {
                require(!Files.isSymbolicLink(lockPath) && Files.isRegularFile(lockPath, NOFOLLOW_LINKS)) {
                    "isolated launcher lock is not a real regular file"
                }
                require(identity(lockPath, "unix:uid") == expectedOwnerUid) {
                    "isolated launcher lock has an unexpected owner"
                }
                require(Files.getPosixFilePermissions(lockPath, NOFOLLOW_LINKS).none { it in WRITABLE_BY_OTHERS }) {
                    "isolated launcher lock is writable by another identity"
                }
                val lock =
                    try {
                        channel.tryLock()
                    } catch (_: OverlappingFileLockException) {
                        null
                    }
                return PortalIsolatedLauncherLock(
                    channel,
                    checkNotNull(lock) { "another isolated launcher owns the service lock" },
                )
            } catch (failure: Throwable) {
                val retirement = io.mazewall.platform.fd
                    .ResourceRetirement()
                retirement.record(failure)
                retirement.attempt { channel.close() }
                retirement.finish()
                throw failure
            }
        }

        private val WRITABLE_BY_OTHERS =
            setOf(
                PosixFilePermission.GROUP_WRITE,
                PosixFilePermission.OTHERS_WRITE,
            )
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
        require(mode and FILE_TYPE_MASK == SOCKET_TYPE) { "isolated launcher endpoint is not a Unix socket" }
        require(identity(socketPath, "unix:uid") == expectedOwnerUid && identity(socketPath, "unix:gid") == expectedGroupGid) {
            "isolated launcher endpoint has unexpected ownership"
        }
        require(mode and PERMISSION_MASK == SOCKET_PERMISSIONS) {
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

    private const val FILE_TYPE_MASK = 0xF000
    private const val SOCKET_TYPE = 0xC000
    private const val PERMISSION_MASK = 0x1FF
    private const val SOCKET_PERMISSIONS = 0x1B0 // 0660
}

/** Removes only empty, structurally verified state left by an abruptly killed launcher. */
internal object PortalIsolatedLauncherRecovery {
    fun reconcile(registry: PortalIsolatedLauncherRegistry) {
        reconcileCgroups(requireNotNull(registry.cgroupRoot))
        repeat(registry.credentialCount) { offset ->
            val uid = registry.workerUidStart + offset
            val gid = registry.workerGidStart + offset
            require(PortalIsolatedHostIdentityCatalog.isAvailable(uid, gid)) {
                "isolated launcher recovery found a live reserved worker identity"
            }
        }
        reconcileWorkerEndpoints(registry.socketPath.parent.resolve("workers"), registry)
    }

    private fun reconcileCgroups(root: Path) {
        Files.newDirectoryStream(root).use { entries ->
            entries.filter { Files.isDirectory(it, NOFOLLOW_LINKS) }.toList().forEach { directory ->
                requireTrustedDirectory(directory, ROOT_UID)
                require(directory.fileName.toString().matches(CGROUP_NAME)) {
                    "isolated launcher cgroup root contains an unrecognized child"
                }
                require(Files.readString(directory.resolve("cgroup.procs")).isBlank()) {
                    "isolated launcher recovery found a live worker cgroup"
                }
                Files.delete(directory)
            }
        }
    }

    private fun reconcileWorkerEndpoints(
        root: Path,
        registry: PortalIsolatedLauncherRegistry,
    ) {
        Files.newDirectoryStream(root).use { entries ->
            entries.toList().forEach { directory ->
                requireTrustedDirectory(directory, ROOT_UID)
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
        require(mode and FILE_TYPE_MASK == SOCKET_TYPE && mode and PERMISSION_MASK == WORKER_SOCKET_PERMISSIONS) {
            "isolated worker endpoint has an unexpected type or mode"
        }
        val uid = identity(socket, "unix:uid")
        val gid = identity(socket, "unix:gid")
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
        require(identity(path, "unix:uid") == ownerUid) {
            "isolated launcher recovery directory has an unexpected owner"
        }
        require(Files.getPosixFilePermissions(path, NOFOLLOW_LINKS).none { it in WRITABLE_BY_OTHERS }) {
            "isolated launcher recovery directory is writable by another identity"
        }
    }

    private const val ROOT_UID = 0L
    private const val FILE_TYPE_MASK = 0xF000
    private const val SOCKET_TYPE = 0xC000
    private const val PERMISSION_MASK = 0x1FF
    private const val WORKER_SOCKET_PERMISSIONS = 0x180 // 0600
    private const val WORKER_SOCKET_NAME = "worker.sock"
    private val CGROUP_NAME = Regex("portal-[1-9][0-9]*-[1-9][0-9]*")
    private val ENDPOINT_NAME = Regex("launch-[A-Za-z0-9._-]+")
    private val WRITABLE_BY_OTHERS =
        setOf(
            PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.OTHERS_WRITE,
        )
}

private fun identity(
    path: Path,
    attribute: String,
): Long = (Files.getAttribute(path, attribute, NOFOLLOW_LINKS) as Number).toLong()
