package io.mazewall.portal.spi
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/** One cache-root validation path shared by resource copying and ZIP extraction. */
internal object VerifiedWorkerCache {
    fun directory(configured: Path): Path {
        val path = configured.toAbsolutePath().normalize()
        PortalWorkerBundleFormat.requireClasspathEntry(path)
        val currentUid = PosixPathTrust.currentUid()
        validateExistingChain(path, currentUid)
        Files.createDirectories(path, PosixPathTrust.privateDirectoryAttributes())
        validateExistingChain(path, currentUid)
        require(Files.isDirectory(path, NOFOLLOW_LINKS)) { "worker cache root is not a real directory: $path" }
        return path
    }

    internal fun isTrustedAncestorChain(
        start: Path?,
        currentUid: Long,
    ): Boolean {
        var component: Path? = start
        while (component != null) {
            if (!isTrustedAncestor(component, currentUid)) return false
            component = component.parent
        }
        return true
    }

    private fun isTrustedAncestor(
        component: Path,
        currentUid: Long,
    ): Boolean {
        val snapshot = PosixPathTrust.readSnapshot(component) ?: return false
        val isStickyParent =
            snapshot.uid == PosixPathTrust.ROOT_UID && (snapshot.mode and PosixPathTrust.STICKY_BIT) != 0
        return !snapshot.isSymbolicLink &&
            snapshot.isDirectory &&
            ownershipError(snapshot.uid, currentUid, snapshot.mode, isStickyParent, isAncestor = true, component) == null
    }

    internal fun validateOwnership(
        uid: Long,
        currentUid: Long,
        mode: Int,
        isStickyParent: Boolean,
        isAncestor: Boolean = isStickyParent,
        path: Path? = null,
    ) {
        val error = ownershipError(uid, currentUid, mode, isStickyParent, isAncestor, path)
        require(error == null) { error.orEmpty() }
    }

    private fun ownershipError(
        uid: Long,
        currentUid: Long,
        mode: Int,
        isStickyParent: Boolean,
        isAncestor: Boolean,
        path: Path?,
    ): String? {
        val location = path?.toString() ?: "directory"
        val permissions = mode and PosixPathTrust.PERMISSION_MASK
        val hasStickyBit = (mode and PosixPathTrust.STICKY_BIT) != 0
        val writableByGroupOrOthers =
            (permissions and (PosixPathTrust.GROUP_WRITE_BIT or PosixPathTrust.OTHERS_WRITE_BIT)) != 0
        val fullPermissions = mode and PosixPathTrust.FULL_MODE_MASK
        return when {
            isAncestor && uid == PosixPathTrust.ROOT_UID ->
                if (writableByGroupOrOthers && !(isStickyParent && hasStickyBit)) {
                    "worker cache ancestor is writable by group or others without sticky bit: $location"
                } else {
                    null
                }
            uid != currentUid ->
                "worker cache path is owned by unexpected uid $uid (expected $currentUid): $location"
            writableByGroupOrOthers ->
                "worker cache path is writable by group or others: $location"
            !isAncestor && fullPermissions != PosixPathTrust.PRIVATE_DIR_MODE ->
                "worker cache directory must have exact mode 0700 (got ${fullPermissions.toString(OCTAL_RADIX).padStart(MODE_OCTAL_WIDTH, '0')}): $location"
            else -> null
        }
    }

    private const val OCTAL_RADIX = 8
    private const val MODE_OCTAL_WIDTH = 4

    private fun validateExistingChain(
        path: Path,
        currentUid: Long,
    ) {
        var component: Path? = path
        while (component != null) {
            val snapshot = PosixPathTrust.readSnapshot(component)
            if (snapshot != null) {
                require(!snapshot.isSymbolicLink) { "worker cache contains a symbolic link: $component" }
                require(snapshot.isDirectory) {
                    "worker cache path component is not a real directory: $component"
                }
                val isAncestor = component != path
                val isStickyParent =
                    isAncestor &&
                        snapshot.uid == PosixPathTrust.ROOT_UID &&
                        (snapshot.mode and PosixPathTrust.STICKY_BIT) != 0
                validateOwnership(snapshot.uid, currentUid, snapshot.mode, isStickyParent, isAncestor, component)
            }
            component = component.parent
        }
    }
}
