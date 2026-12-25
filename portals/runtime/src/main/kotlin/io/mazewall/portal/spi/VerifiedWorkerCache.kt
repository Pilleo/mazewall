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
        val isRealDir =
            !Files.isSymbolicLink(component) &&
                Files.exists(component, NOFOLLOW_LINKS) &&
                Files.isDirectory(component, NOFOLLOW_LINKS)
        if (!isRealDir) return false
        val uid = PosixPathTrust.unixId(component, "unix:uid")
        val mode = PosixPathTrust.unixMode(component)
        val isStickyParent = uid == PosixPathTrust.ROOT_UID && (mode and PosixPathTrust.STICKY_BIT) != 0
        return ownershipError(uid, currentUid, mode, isStickyParent, isAncestor = true, component) == null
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
        if (isAncestor && uid == PosixPathTrust.ROOT_UID) {
            return if (writableByGroupOrOthers && !(isStickyParent && hasStickyBit)) {
                "worker cache ancestor is writable by group or others without sticky bit: $location"
            } else {
                null
            }
        }
        if (uid != currentUid) {
            return "worker cache path is owned by unexpected uid $uid (expected $currentUid): $location"
        }
        return if (writableByGroupOrOthers) {
            "worker cache path is writable by group or others: $location"
        } else {
            null
        }
    }

    private fun validateExistingChain(
        path: Path,
        currentUid: Long,
    ) {
        var component: Path? = path
        while (component != null) {
            require(!Files.isSymbolicLink(component)) { "worker cache contains a symbolic link: $component" }
            if (Files.exists(component, NOFOLLOW_LINKS)) {
                require(Files.isDirectory(component, NOFOLLOW_LINKS)) {
                    "worker cache path component is not a real directory: $component"
                }
                val uid = PosixPathTrust.unixId(component, "unix:uid")
                val mode = PosixPathTrust.unixMode(component)
                val isAncestor = component != path
                val isStickyParent =
                    isAncestor && uid == PosixPathTrust.ROOT_UID && (mode and PosixPathTrust.STICKY_BIT) != 0
                validateOwnership(uid, currentUid, mode, isStickyParent, isAncestor, component)
            }
            component = component.parent
        }
    }
}
