package io.mazewall.portal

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
        require(currentUid() == ROOT_UID) { "isolated launcher must run as root" }
        val registry = readRegistry(path, ROOT_UID)
        validateParentChain(path)
        val cgroupRoot = requireNotNull(registry.cgroupRoot) { "isolated launcher requires an owned cgroup v2 root" }
        validateDirectory(registry.socketPath.parent, ROOT_UID)
        validateDirectory(cgroupRoot, ROOT_UID)
        require(Files.getFileStore(cgroupRoot).type() == "cgroup2") {
            "isolated launcher cgroup root is not cgroup v2"
        }
        validateFile(registry.javaPath, executable = true)
        validateFile(registry.unsharePath, executable = true)
        validateFile(registry.setprivPath, executable = true)
        registry.entries.forEach { entry ->
            entry.classpath.forEach { validateFile(it, executable = false) }
            validateFile(entry.workerBundle, executable = false)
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
        validateDirectory(workerRoot, ROOT_UID, requiredPermissions = PosixFilePermissions.fromString("rwx--x--x"))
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
        require(unixId(path, "unix:uid") == expectedOwnerUid) { "isolated launcher registry has an unexpected owner" }
        val permissions = Files.getPosixFilePermissions(path, NOFOLLOW_LINKS)
        require(permissions.none { it in WRITABLE_BY_OTHERS }) {
            "isolated launcher registry must not be writable by group or others"
        }
        return PortalIsolatedLauncherRegistry.decode(Files.readAllBytes(path))
    }

    private fun validateFile(
        path: Path,
        executable: Boolean,
    ) {
        validatePath(path)
        require(Files.isRegularFile(path, NOFOLLOW_LINKS)) { "isolated launcher file is not regular: $path" }
        require(unixId(path, "unix:uid") == ROOT_UID) { "isolated launcher file is not root-owned: $path" }
        require(Files.getPosixFilePermissions(path, NOFOLLOW_LINKS).none { it in WRITABLE_BY_OTHERS }) {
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
    ) {
        validatePath(path)
        require(Files.isDirectory(path, NOFOLLOW_LINKS)) { "isolated launcher directory is absent: $path" }
        require(unixId(path, "unix:uid") == expectedOwnerUid) { "isolated launcher directory has an unexpected owner: $path" }
        val permissions = Files.getPosixFilePermissions(path, NOFOLLOW_LINKS)
        require(permissions.none { it in WRITABLE_BY_OTHERS }) { "isolated launcher directory is writable by another identity: $path" }
        requiredPermissions?.let { require(permissions == it) { "isolated launcher directory permissions differ from the required mode: $path" } }
    }

    private fun validatePath(path: Path) {
        require(path.isAbsolute && path.normalize() == path) { "isolated launcher path must be absolute and normalized: $path" }
        require(!Files.isSymbolicLink(path)) { "isolated launcher path is a symbolic link: $path" }
        validateParentChain(path)
    }

    private fun validateParentChain(path: Path) {
        var current: Path? = path.parent
        while (current != null) {
            require(!Files.isSymbolicLink(current)) { "isolated launcher path contains a symbolic link: $current" }
            require(Files.isDirectory(current, NOFOLLOW_LINKS)) { "isolated launcher path parent is not a directory: $current" }
            require(unixId(current, "unix:uid") == ROOT_UID) { "isolated launcher path parent is not root-owned: $current" }
            require(Files.getPosixFilePermissions(current, NOFOLLOW_LINKS).none { it in WRITABLE_BY_OTHERS }) {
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

    private fun currentUid(): Long = unixId(Path.of("/proc/self"), "unix:uid")

    private fun unixId(
        path: Path,
        attribute: String,
    ): Long = (Files.getAttribute(path, attribute, NOFOLLOW_LINKS) as Number).toLong()

    private const val ROOT_UID = 0L
    private val WRITABLE_BY_OTHERS =
        setOf(
            PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.OTHERS_WRITE,
        )
}
