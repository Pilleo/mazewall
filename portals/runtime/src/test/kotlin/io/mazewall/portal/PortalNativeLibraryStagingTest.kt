@file:OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)

package io.mazewall.portal

import io.mazewall.portal.internal.PortalNativeLibraryBundle
import io.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class PortalNativeLibraryStagingTest {
    private val validSha = "a".repeat(64)

    @Test
    fun `resolveStagingParent checks trusted ancestor before creating fallback dir and verifies 0700 non-symlink`(
        @TempDir tempDir: Path,
    ) {
        val uid = PosixPathTrust.currentUid()
        val spec =
            PortalNativeLibrarySpec
                .builder("com.example.adapter", tempDir.resolve("adapter.jar"), validSha)
                .addLibrary(PortalNativeLibraryArtifact("libdemo.so", tempDir.resolve("libdemo.so"), validSha))
                .build()

        // Untrusted group-writable tmpDir must fail BEFORE creating mazewall-portal-native-$uid.
        val untrustedTmp = Files.createDirectory(tempDir.resolve("untrusted-tmp"))
        Files.setPosixFilePermissions(untrustedTmp, PosixFilePermissions.fromString("rwxrwx---"))
        val expectedUntrustedChild = untrustedTmp.resolve("mazewall-portal-native-$uid")
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = untrustedTmp)
        }
        assertFalse(
            Files.exists(expectedUntrustedChild, NOFOLLOW_LINKS),
            "fallback directory must not be created under an untrusted parent",
        )

        // Trusted tmpDir creates mazewall-portal-native-$uid with exact mode 0700.
        val trustedTmp = Files.createDirectory(tempDir.resolve("trusted-tmp"), PosixPathTrust.privateDirectoryAttributes())
        val created = PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp)
        assertEquals(trustedTmp.resolve("mazewall-portal-native-$uid"), created)
        assertTrue(Files.isDirectory(created, NOFOLLOW_LINKS))
        assertEquals(PosixPathTrust.PRIVATE_DIR_MODE, PosixPathTrust.unixMode(created) and PosixPathTrust.FULL_MODE_MASK)

        // Reuse of existing 0700 owner directory succeeds.
        assertEquals(created, PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp))

        // Relaxed 0755 mode on existing fallback dir fails closed.
        Files.setPosixFilePermissions(created, PosixFilePermissions.fromString("rwxr-xr-x"))
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp)
        }

        // Pre-existing symlink fallback fails closed.
        Files.delete(created)
        val decoy = Files.createDirectory(tempDir.resolve("decoy"), PosixPathTrust.privateDirectoryAttributes())
        Files.createSymbolicLink(created, decoy)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp)
        }
    }
}
