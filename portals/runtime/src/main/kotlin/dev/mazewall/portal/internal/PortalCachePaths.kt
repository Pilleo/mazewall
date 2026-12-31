// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.internal

import dev.mazewall.portal.spi.PortalClasspathSnapshots
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import dev.mazewall.portal.spi.VerifiedWorkerCache
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/**
 * Unified default cache and staging directory resolution shared by [dev.mazewall.portal.PortalRuntimeConfig],
 * [dev.mazewall.portal.PortalClasspath], and [PortalNativeLibraryBundle].
 */
internal object PortalCachePaths {
    const val CACHE_DIR_PROPERTY: String = "dev.mazewall.portal.cacheDir"
    private const val MAZEWALL_DIR = "mazewall"
    private const val WORKERS_DIR = "portal-workers"
    private const val CLASSPATH_DIR = "portal-classpath"
    private const val NATIVE_DIR = "portal-native"

    fun defaultWorkerBundleCache(): Path =
        resolveWorkerBundleCache(
            configuredProperty = System.getProperty(CACHE_DIR_PROPERTY),
            xdgRuntimeDir = System.getenv("XDG_RUNTIME_DIR"),
            tmpDir = "/tmp",
            currentUid = PosixPathTrust.currentUid(),
        )

    fun resolveWorkerBundleCache(
        configuredProperty: String? = null,
        xdgRuntimeDir: String?,
        tmpDir: String = "/tmp",
        currentUid: Long,
    ): Path {
        val configured = configuredProperty?.takeIf(String::isNotBlank)?.let(Path::of)
        if (configured != null) {
            return VerifiedWorkerCache.directory(configured.resolve(WORKERS_DIR))
        }
        val trustedRuntimeDir = trustedPrivateRuntimeDir(xdgRuntimeDir, currentUid)
        val base =
            if (trustedRuntimeDir != null) {
                trustedRuntimeDir.resolve(MAZEWALL_DIR).resolve(WORKERS_DIR)
            } else {
                Path.of(tmpDir, "mazewall-portal-$currentUid", WORKERS_DIR)
            }
        return VerifiedWorkerCache.directory(base)
    }

    fun defaultClasspathCache(strictMode: Boolean = true): Path =
        resolveClasspathCache(
            configuredProperty = System.getProperty(CACHE_DIR_PROPERTY),
            xdgCacheHome = System.getenv("XDG_CACHE_HOME"),
            userHome = System.getProperty("user.home"),
            tmpDir = System.getProperty("java.io.tmpdir"),
            uid = if (strictMode) PosixPathTrust.currentUid() else currentUidOrZero(),
            strictMode = strictMode,
        )

    fun resolveClasspathCache(
        configuredProperty: String?,
        xdgCacheHome: String?,
        userHome: String?,
        tmpDir: String?,
        uid: Long,
        strictMode: Boolean = true,
    ): Path {
        val configured = configuredProperty?.takeIf(String::isNotBlank)?.let(Path::of)
        if (configured != null) return configured
        if (!strictMode) {
            return resolveDevClasspathCache(xdgCacheHome, userHome, tmpDir, uid)
        }
        val xdg =
            xdgCacheHome
                ?.takeIf(String::isNotBlank)
                ?.let(Path::of)
                ?.takeIf(Path::isAbsolute)
                ?.resolve(MAZEWALL_DIR)
                ?.resolve(CLASSPATH_DIR)
                ?.takeIf { hasTrustedExistingAncestor(it, uid) }
        val home =
            userHome
                ?.takeIf(String::isNotBlank)
                ?.let(Path::of)
                ?.takeIf(Path::isAbsolute)
                ?.resolve(".cache")
                ?.resolve(MAZEWALL_DIR)
                ?.resolve(CLASSPATH_DIR)
                ?.takeIf { hasTrustedExistingAncestor(it, uid) }
        return xdg ?: home ?: resolveTrustedTmpFallback(
            tmpDir = tmpDir,
            leafName = "mazewall-portal-classpath-$uid",
            uid = uid,
            tmpLabel = "portalClasspathTmpDir",
            fallbackLabel = "portal classpath fallback cache directory",
            createIfMissing = false,
        )
    }

    private fun resolveDevClasspathCache(
        xdgCacheHome: String?,
        userHome: String?,
        tmpDir: String?,
        uid: Long,
    ): Path {
        val xdg =
            xdgCacheHome
                ?.takeIf(String::isNotBlank)
                ?.let(Path::of)
                ?.takeIf(Path::isAbsolute)
                ?.resolve(MAZEWALL_DIR)
                ?.resolve(CLASSPATH_DIR)
        if (xdg != null) return VerifiedWorkerCache.canonicalizeExistingPrefix(xdg)
        val home =
            userHome
                ?.takeIf(String::isNotBlank)
                ?.let(Path::of)
                ?.takeIf(Path::isAbsolute)
                ?.resolve(".cache")
                ?.resolve(MAZEWALL_DIR)
                ?.resolve(CLASSPATH_DIR)
        if (home != null) return VerifiedWorkerCache.canonicalizeExistingPrefix(home)
        require(!tmpDir.isNullOrBlank()) {
            "java.io.tmpdir must be configured for portal classpath fallback cache directory"
        }
        return VerifiedWorkerCache.canonicalizeExistingPrefix(Path.of(tmpDir)).resolve("mazewall-portal-classpath-$uid")
    }

    private fun currentUidOrZero(): Long =
        try {
            PosixPathTrust.currentUid()
        } catch (_: java.io.IOException) {
            0L
        } catch (_: UnsupportedOperationException) {
            0L
        }

    fun defaultNativeStagingParent(
        configured: Path?,
        expectedUid: Long,
    ): Path =
        resolveNativeStagingParent(
            configured = configured,
            configuredProperty = System.getProperty(CACHE_DIR_PROPERTY),
            xdgRuntimeDir = System.getenv("XDG_RUNTIME_DIR"),
            tmpDir = Path.of(System.getProperty("java.io.tmpdir")),
            expectedUid = expectedUid,
        )

    fun resolveNativeStagingParent(
        configured: Path?,
        configuredProperty: String? = null,
        xdgRuntimeDir: String? = null,
        tmpDir: Path = Path.of(System.getProperty("java.io.tmpdir")),
        expectedUid: Long,
    ): Path {
        val configuredProp = configuredProperty?.takeIf(String::isNotBlank)?.let(Path::of)
        val trustedRuntimeDir = if (configured == null && configuredProp == null) trustedPrivateRuntimeDir(xdgRuntimeDir, expectedUid) else null
        return when {
            configured != null -> validateExplicitStagingParent(configured, expectedUid)
            configuredProp != null ->
                prepareOwnedRootSubdirectory(
                    root = configuredProp.toAbsolutePath(),
                    subDir = NATIVE_DIR,
                    expectedUid = expectedUid,
                    label = "Native library staging cache directory",
                )
            trustedRuntimeDir != null -> {
                val mazewallDir = trustedRuntimeDir.resolve(MAZEWALL_DIR)
                if (!Files.exists(mazewallDir, NOFOLLOW_LINKS)) {
                    Files.createDirectories(mazewallDir, PosixPathTrust.privateDirectoryAttributes())
                }
                prepareOwnedSubdirectory(
                    base = mazewallDir.resolve(NATIVE_DIR),
                    expectedUid = expectedUid,
                    label = "Native library staging runtime directory",
                )
            }
            else ->
                resolveTrustedTmpFallback(
                    tmpDir = tmpDir.toString(),
                    leafName = "mazewall-portal-native-$expectedUid",
                    uid = expectedUid,
                    tmpLabel = "nativeLibraryStagingParent",
                    fallbackLabel = "Native library staging fallback directory",
                    createIfMissing = true,
                )
        }
    }

    private fun validateExplicitStagingParent(
        configured: Path,
        expectedUid: Long,
    ): Path {
        val base = configured.toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(base, "nativeLibraryStagingParent")
        require(base.normalize() == base) {
            "Native library stagingParentDirectory must not contain relative traversal segments: $base"
        }
        val parent =
            requireNotNull(base.parent) {
                "Native library stagingParentDirectory must not be filesystem root: $base"
            }
        require(VerifiedWorkerCache.isTrustedAncestorChain(parent, expectedUid)) {
            "Native library stagingParentDirectory parent has an untrusted ancestor chain: $parent"
        }
        require(VerifiedWorkerCache.isTrustedAncestorChain(base, expectedUid)) {
            "Native library stagingParentDirectory has an untrusted ancestor chain: $base"
        }
        return base
    }

    private fun prepareOwnedRootSubdirectory(
        root: Path,
        subDir: String,
        expectedUid: Long,
        label: String,
    ): Path {
        RawPortalClasspathValidation.requireNoSymlinkChain(root, "nativeLibraryStagingParent")
        require(root.normalize() == root) {
            "$label must not contain relative traversal segments: $root"
        }
        require(hasTrustedExistingAncestor(root, expectedUid)) {
            "$label root has an untrusted ancestor chain: $root"
        }
        if (!Files.exists(root, NOFOLLOW_LINKS)) {
            Files.createDirectories(root, PosixPathTrust.privateDirectoryAttributes())
        }
        return prepareOwnedSubdirectory(root.resolve(subDir), expectedUid, label)
    }

    private fun prepareOwnedSubdirectory(
        base: Path,
        expectedUid: Long,
        label: String,
    ): Path {
        RawPortalClasspathValidation.requireNoSymlinkChain(base, "nativeLibraryStagingParent")
        require(base.normalize() == base) {
            "$label must not contain relative traversal segments: $base"
        }
        val parent =
            requireNotNull(base.parent) {
                "$label must not be filesystem root: $base"
            }
        require(VerifiedWorkerCache.isTrustedAncestorChain(parent, expectedUid)) {
            "$label parent has an untrusted ancestor chain: $parent"
        }
        if (!Files.exists(base, NOFOLLOW_LINKS)) {
            Files.createDirectories(base, PosixPathTrust.privateDirectoryAttributes())
        }
        PortalClasspathSnapshots.verifyPrivateOwnerDirectory(base, expectedUid, label)
        require(VerifiedWorkerCache.isTrustedAncestorChain(base, expectedUid)) {
            "$label has an untrusted ancestor chain: $base"
        }
        return base
    }

    private fun resolveTrustedTmpFallback(
        tmpDir: String?,
        leafName: String,
        uid: Long,
        tmpLabel: String,
        fallbackLabel: String,
        createIfMissing: Boolean,
    ): Path {
        require(!tmpDir.isNullOrBlank()) {
            "java.io.tmpdir must be configured for $fallbackLabel"
        }
        val tmpPath = Path.of(tmpDir).toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(tmpPath, tmpLabel)
        val normalizedTmp = tmpPath.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalizedTmp, tmpLabel)
        require(VerifiedWorkerCache.isTrustedAncestorChain(normalizedTmp, uid)) {
            "$fallbackLabel parent has an untrusted ancestor chain: $normalizedTmp"
        }
        val fallback = normalizedTmp.resolve(leafName)
        if (createIfMissing && !Files.exists(fallback, NOFOLLOW_LINKS)) {
            Files.createDirectories(fallback, PosixPathTrust.privateDirectoryAttributes())
        }
        if (createIfMissing || Files.exists(fallback, NOFOLLOW_LINKS)) {
            PortalClasspathSnapshots.verifyPrivateOwnerDirectory(fallback, uid, fallbackLabel)
        }
        if (createIfMissing) {
            require(VerifiedWorkerCache.isTrustedAncestorChain(fallback, uid)) {
                "$fallbackLabel has an untrusted ancestor chain: $fallback"
            }
        }
        return fallback
    }

    private fun trustedPrivateRuntimeDir(
        xdgRuntimeDir: String?,
        currentUid: Long,
    ): Path? =
        xdgRuntimeDir
            ?.takeIf(String::isNotEmpty)
            ?.let(Path::of)
            ?.takeIf { isTrustedRuntimeDirectory(it, currentUid) }

    private fun isTrustedRuntimeDirectory(
        candidate: Path,
        currentUid: Long,
    ): Boolean {
        if (!candidate.isAbsolute || candidate.normalize() != candidate) return false
        val snapshot = PosixPathTrust.readSnapshot(candidate) ?: return false
        return !snapshot.isSymbolicLink &&
            snapshot.isDirectory &&
            snapshot.uid == currentUid &&
            (snapshot.mode and PosixPathTrust.PERMISSION_MASK) == PosixPathTrust.PRIVATE_DIR_MODE &&
            VerifiedWorkerCache.isTrustedAncestorChain(candidate.parent, currentUid)
    }

    private fun hasTrustedExistingAncestor(
        candidate: Path,
        uid: Long,
    ): Boolean {
        var existing: Path? = candidate.toAbsolutePath().normalize()
        while (existing != null && !Files.exists(existing, NOFOLLOW_LINKS)) {
            existing = existing.parent
        }
        return existing != null && VerifiedWorkerCache.isTrustedAncestorChain(existing, uid)
    }
}
