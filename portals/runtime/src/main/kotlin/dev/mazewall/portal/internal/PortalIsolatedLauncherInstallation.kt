@file:OptIn(MazewallInternal::class)

package dev.mazewall.portal.internal
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.spi.PosixPathTrust
import java.io.BufferedInputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.security.DigestInputStream
import java.security.MessageDigest

/** Validates the root-owned immutable installation consumed by the privileged launcher. */
internal object PortalIsolatedLauncherInstallation {
    fun load(path: Path): PortalIsolatedLauncherRegistry {
        require(PosixPathTrust.currentUid() == ROOT_UID) { "isolated launcher must run as root" }
        return loadWithPolicy(path, expectedOwnerUid = ROOT_UID)
    }

    internal fun loadWithPolicy(
        path: Path,
        expectedOwnerUid: Long,
        expectedCgroupFsType: String = "cgroup2",
        parentStopRoot: Path? = null,
    ): PortalIsolatedLauncherRegistry {
        val registry = readRegistry(path, expectedOwnerUid)
        validateParentChain(path, expectedOwnerUid, parentStopRoot)
        val cgroupRoot = requireNotNull(registry.cgroupRoot) { "isolated launcher requires an owned cgroup v2 root" }
        validateDirectory(registry.socketPath.parent, expectedOwnerUid, parentStopRoot = parentStopRoot)
        validateDirectory(cgroupRoot, expectedOwnerUid, parentStopRoot = parentStopRoot)
        require(Files.getFileStore(cgroupRoot).type() == expectedCgroupFsType) {
            "isolated launcher cgroup root is not cgroup v2"
        }
        validateFile(registry.javaPath, executable = true, expectedOwnerUid = expectedOwnerUid, parentStopRoot = parentStopRoot)
        validateFile(registry.unsharePath, executable = true, expectedOwnerUid = expectedOwnerUid, parentStopRoot = parentStopRoot)
        validateFile(registry.setprivPath, executable = true, expectedOwnerUid = expectedOwnerUid, parentStopRoot = parentStopRoot)
        registry.entries.forEach { entry ->
            entry.classpath.forEach {
                validateFile(it, executable = false, expectedOwnerUid = expectedOwnerUid, parentStopRoot = parentStopRoot)
            }
            validateFile(entry.workerBundle, executable = false, expectedOwnerUid = expectedOwnerUid, parentStopRoot = parentStopRoot)
            require(sha256(entry.workerBundle) == entry.workerArtifact) {
                "isolated launcher worker bundle digest does not match its registry selector"
            }
        }
        val workerRoot = registry.socketPath.parent.resolve("workers")
        if (!Files.exists(workerRoot, NOFOLLOW_LINKS)) {
            Files.createDirectory(
                workerRoot,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx--x--x")),
            )
        }
        validateDirectory(
            workerRoot,
            expectedOwnerUid,
            requiredPermissions = PosixFilePermissions.fromString("rwx--x--x"),
            parentStopRoot = parentStopRoot,
        )
        return registry
    }

    internal fun readRegistry(
        path: Path,
        expectedOwnerUid: Long,
    ): PortalIsolatedLauncherRegistry {
        require(path.isAbsolute && path.normalize() == path) { "isolated launcher registry path must be absolute and normalized" }
        require(!Files.isSymbolicLink(path) && Files.isRegularFile(path, NOFOLLOW_LINKS)) {
            "isolated launcher registry must be a real regular file"
        }
        require(PosixPathTrust.unixId(path, "unix:uid") == expectedOwnerUid) { "isolated launcher registry has an unexpected owner" }
        val permissions = Files.getPosixFilePermissions(path, NOFOLLOW_LINKS)
        require(permissions.none { it in PosixPathTrust.WRITABLE_BY_OTHERS }) {
            "isolated launcher registry must not be writable by group or others"
        }
        return PortalIsolatedLauncherRegistry.decode(Files.readAllBytes(path))
    }

    private fun validateFile(
        path: Path,
        executable: Boolean,
        expectedOwnerUid: Long,
        parentStopRoot: Path?,
    ) {
        validatePath(path, expectedOwnerUid, parentStopRoot)
        require(Files.isRegularFile(path, NOFOLLOW_LINKS)) { "isolated launcher file is not regular: $path" }
        require(PosixPathTrust.unixId(path, "unix:uid") == expectedOwnerUid) { "isolated launcher file is not root-owned: $path" }
        require(Files.getPosixFilePermissions(path, NOFOLLOW_LINKS).none { it in PosixPathTrust.WRITABLE_BY_OTHERS }) {
            "isolated launcher file is writable by another identity: $path"
        }
        require(Files.isReadable(path) && (!executable || Files.isExecutable(path))) {
            "isolated launcher file lacks required access: $path"
        }
    }

    private fun validateDirectory(
        path: Path,
        expectedOwnerUid: Long,
        requiredPermissions: Set<PosixFilePermission>? = null,
        parentStopRoot: Path? = null,
    ) {
        validatePath(path, expectedOwnerUid, parentStopRoot)
        require(Files.isDirectory(path, NOFOLLOW_LINKS)) { "isolated launcher directory is absent: $path" }
        require(PosixPathTrust.unixId(path, "unix:uid") == expectedOwnerUid) { "isolated launcher directory has an unexpected owner: $path" }
        val permissions = Files.getPosixFilePermissions(path, NOFOLLOW_LINKS)
        require(permissions.none { it in PosixPathTrust.WRITABLE_BY_OTHERS }) { "isolated launcher directory is writable by another identity: $path" }
        requiredPermissions?.let { require(permissions == it) { "isolated launcher directory permissions differ from the required mode: $path" } }
    }

    private fun validatePath(
        path: Path,
        expectedOwnerUid: Long,
        parentStopRoot: Path?,
    ) {
        require(path.isAbsolute && path.normalize() == path) { "isolated launcher path must be absolute and normalized: $path" }
        require(!Files.isSymbolicLink(path)) { "isolated launcher path is a symbolic link: $path" }
        validateParentChain(path, expectedOwnerUid, parentStopRoot)
    }

    private fun validateParentChain(
        path: Path,
        expectedOwnerUid: Long,
        parentStopRoot: Path?,
    ) {
        var current: Path? = path.parent
        while (current != null && current != parentStopRoot) {
            require(!Files.isSymbolicLink(current)) { "isolated launcher path contains a symbolic link: $current" }
            require(Files.isDirectory(current, NOFOLLOW_LINKS)) { "isolated launcher path parent is not a directory: $current" }
            require(PosixPathTrust.unixId(current, "unix:uid") == expectedOwnerUid) { "isolated launcher path parent is not root-owned: $current" }
            require(Files.getPosixFilePermissions(current, NOFOLLOW_LINKS).none { it in PosixPathTrust.WRITABLE_BY_OTHERS }) {
                "isolated launcher path parent is writable by another identity: $current"
            }
            current = current.parent
        }
    }

    private fun sha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        DigestInputStream(BufferedInputStream(Files.newInputStream(path)), digest).use { input ->
            val buffer = ByteArray(8192)
            while (input.read(buffer) >= 0) {
                // DigestInputStream updates the digest.
            }
        }
        return java.util.HexFormat
            .of()
            .formatHex(digest.digest())
    }

    private const val ROOT_UID = 0L
}
