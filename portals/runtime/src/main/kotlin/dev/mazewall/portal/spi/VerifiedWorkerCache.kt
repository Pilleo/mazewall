package dev.mazewall.portal.spi
import java.io.IOException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/** One cache-root validation path shared by resource copying and ZIP extraction. */
internal object VerifiedWorkerCache {
    fun directory(
        configured: Path,
        strictMode: Boolean = true,
    ): Path {
        if (!strictMode) {
            return devDirectory(configured)
        }
        val path = configured.toAbsolutePath().normalize()
        PortalWorkerBundleFormat.requireClasspathEntry(path)
        val currentUid = PosixPathTrust.currentUid()
        validateExistingChain(path, currentUid)
        Files.createDirectories(path, PosixPathTrust.privateDirectoryAttributes())
        validateExistingChain(path, currentUid)
        require(Files.isDirectory(path, NOFOLLOW_LINKS)) { "worker cache root is not a real directory: $path" }
        return path
    }

    private fun devDirectory(configured: Path): Path {
        PortalWorkerBundleFormat.requireClasspathEntry(configured.toAbsolutePath())
        val canonical = canonicalizeExistingPrefix(configured)
        val supportsPosix =
            FileSystems
                .getDefault()
                .supportedFileAttributeViews()
                .contains("posix")
        if (supportsPosix) {
            Files.createDirectories(canonical, PosixPathTrust.privateDirectoryAttributes())
        } else {
            Files.createDirectories(canonical)
        }
        val real = canonical.toRealPath()
        require(Files.isDirectory(real, NOFOLLOW_LINKS)) { "worker cache root is not a real directory: $real" }
        if (supportsPosix) {
            validateDevExistingChain(real)
        }
        return real
    }

    internal fun canonicalizeExistingPrefix(configured: Path): Path {
        val raw = configured.toAbsolutePath()
        val missingTail = ArrayDeque<Path>()
        var probe: Path? = raw
        while (probe != null && !Files.exists(probe)) {
            require(!Files.isSymbolicLink(probe)) { "worker cache contains a dangling symbolic link: $probe" }
            val fileName = probe.fileName
            if (fileName != null) missingTail.addFirst(fileName)
            probe = probe.parent
        }
        val existingRoot = requireNotNull(probe) { "worker cache root has no existing filesystem ancestor: $raw" }
        var resolved =
            try {
                existingRoot.toRealPath()
            } catch (io: IOException) {
                throw IllegalArgumentException("cannot resolve worker cache path: $raw", io)
            }
        for (segment in missingTail) {
            resolved = resolved.resolve(segment)
        }
        return resolved.normalize()
    }

    private fun validateDevExistingChain(path: Path) {
        val currentUid = currentUidOrNull()
        var component: Path? = path
        while (component != null) {
            val snapshot = PosixPathTrust.readSnapshot(component)
            if (snapshot != null) {
                require(snapshot.isDirectory) {
                    "worker cache path component is not a real directory: $component"
                }
                val isAncestor = component != path
                val permissions = snapshot.mode and PosixPathTrust.PERMISSION_MASK
                val hasOthersWrite = (permissions and PosixPathTrust.OTHERS_WRITE_BIT) != 0
                val hasStickyBit = (snapshot.mode and PosixPathTrust.STICKY_BIT) != 0
                if (isAncestor && snapshot.uid == PosixPathTrust.ROOT_UID) {
                    require(!hasOthersWrite || hasStickyBit) {
                        "worker cache ancestor is world-writable without sticky bit: $component"
                    }
                } else if (currentUid != null) {
                    require(snapshot.uid == currentUid) {
                        "worker cache path is owned by unexpected uid ${snapshot.uid} (expected $currentUid): $component"
                    }
                    require(!hasOthersWrite) {
                        "worker cache path is world-writable: $component"
                    }
                }
            }
            component = component.parent
        }
    }

    private fun currentUidOrNull(): Long? =
        try {
            PosixPathTrust.currentUid()
        } catch (_: IOException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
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
                    "worker cache ancestor is writable by group or others without sticky bit: $location ($CACHE_DIR_HINT)"
                } else {
                    null
                }
            uid != currentUid ->
                "worker cache path is owned by unexpected uid $uid (expected $currentUid): $location ($CACHE_DIR_HINT)"
            writableByGroupOrOthers ->
                "worker cache path is writable by group or others: $location (hint: run 'chmod 0700 $location' or $CACHE_DIR_FALLBACK_HINT)"
            !isAncestor && fullPermissions != PosixPathTrust.PRIVATE_DIR_MODE ->
                "worker cache directory must have exact mode 0700 (got ${fullPermissions.toString(OCTAL_RADIX).padStart(MODE_OCTAL_WIDTH, '0')}): " +
                    "$location (hint: run 'chmod 0700 $location' or $CACHE_DIR_FALLBACK_HINT)"
            else -> null
        }
    }

    private const val OCTAL_RADIX = 8
    private const val MODE_OCTAL_WIDTH = 4
    private const val CACHE_DIR_FALLBACK_HINT = "use a 0700 directory under \$XDG_RUNTIME_DIR or /tmp via -Ddev.mazewall.portal.cacheDir"
    private const val CACHE_DIR_HINT = "hint: $CACHE_DIR_FALLBACK_HINT"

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
