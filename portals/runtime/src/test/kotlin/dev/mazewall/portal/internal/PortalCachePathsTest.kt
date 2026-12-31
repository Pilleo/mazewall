package dev.mazewall.portal.internal

import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

internal class PortalCachePathsTest {
    @Test
    fun `cacheDir property unifies worker bundle, classpath, and native staging resolution`(
        @TempDir tempDir: Path,
    ) {
        val uid = PosixPathTrust.currentUid()
        val configuredRoot = Files.createDirectory(tempDir.resolve("custom-cache"), PosixPathTrust.privateDirectoryAttributes())

        val workers =
            PortalCachePaths.resolveWorkerBundleCache(
                configuredProperty = configuredRoot.toString(),
                xdgRuntimeDir = null,
                currentUid = uid,
            )
        assertEquals(configuredRoot.resolve("portal-workers"), workers)
        assertTrue(Files.isDirectory(workers, NOFOLLOW_LINKS))

        val classpath =
            PortalCachePaths.resolveClasspathCache(
                configuredProperty = configuredRoot.toString(),
                xdgCacheHome = null,
                userHome = null,
                tmpDir = null,
                uid = uid,
            )
        assertEquals(configuredRoot, classpath)

        val nativeStaging =
            PortalCachePaths.resolveNativeStagingParent(
                configured = null,
                configuredProperty = configuredRoot.toString(),
                xdgRuntimeDir = null,
                tmpDir = tempDir,
                expectedUid = uid,
            )
        assertEquals(configuredRoot.resolve("portal-native"), nativeStaging)
        assertEquals(PosixPathTrust.PRIVATE_DIR_MODE, PosixPathTrust.unixMode(nativeStaging) and PosixPathTrust.FULL_MODE_MASK)
    }

    @Test
    fun `native staging prefers private XDG_RUNTIME_DIR and rejects untrusted fallback`(
        @TempDir tempDir: Path,
    ) {
        val uid = PosixPathTrust.currentUid()
        val privateXdg = Files.createDirectory(tempDir.resolve("xdg-runtime"), PosixPathTrust.privateDirectoryAttributes())
        val fromXdg =
            PortalCachePaths.resolveNativeStagingParent(
                configured = null,
                configuredProperty = null,
                xdgRuntimeDir = privateXdg.toString(),
                tmpDir = tempDir,
                expectedUid = uid,
            )
        assertEquals(privateXdg.resolve("mazewall").resolve("portal-native"), fromXdg)
        assertEquals(PosixPathTrust.PRIVATE_DIR_MODE, PosixPathTrust.unixMode(fromXdg) and PosixPathTrust.FULL_MODE_MASK)

        val looseXdg = Files.createDirectory(tempDir.resolve("xdg-loose"))
        Files.setPosixFilePermissions(looseXdg, PosixFilePermissions.fromString("rwxr-xr-x"))
        val trustedTmp = Files.createDirectory(tempDir.resolve("trusted-tmp"), PosixPathTrust.privateDirectoryAttributes())
        val fromFallback =
            PortalCachePaths.resolveNativeStagingParent(
                configured = null,
                configuredProperty = null,
                xdgRuntimeDir = looseXdg.toString(),
                tmpDir = trustedTmp,
                expectedUid = uid,
            )
        assertEquals(trustedTmp.resolve("mazewall-portal-native-$uid"), fromFallback)

        val untrustedTmp = Files.createDirectory(tempDir.resolve("untrusted-tmp"))
        Files.setPosixFilePermissions(untrustedTmp, PosixFilePermissions.fromString("rwxrwx---"))
        assertFailsWith<IllegalArgumentException> {
            PortalCachePaths.resolveNativeStagingParent(
                configured = null,
                configuredProperty = null,
                xdgRuntimeDir = null,
                tmpDir = untrustedTmp,
                expectedUid = uid,
            )
        }
    }
}
