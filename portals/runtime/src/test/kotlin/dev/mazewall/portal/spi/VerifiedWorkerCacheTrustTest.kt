package dev.mazewall.portal.spi

import dev.mazewall.portal.PortalRuntimeConfig
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class VerifiedWorkerCacheTrustTest {
    @Test
    fun rejectsWorldWritableNonStickyCacheAncestor(
        @TempDir tempDir: Path,
    ) {
        val parent = Files.createDirectory(tempDir.resolve("world-writable"))
        Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwxrwxrwx"))
        assertFailsWith<IllegalArgumentException> {
            VerifiedWorkerCache.directory(parent.resolve("portal-workers"))
        }
    }

    @Test
    fun rejectsCacheDirectoryOwnedByDifferentUidWhenSimulated() {
        assertFailsWith<IllegalArgumentException> {
            VerifiedWorkerCache.validateOwnership(
                uid = 9999L,
                currentUid = 1000L,
                mode = 0b111_000_000,
                isStickyParent = false,
            )
        }
    }

    @Test
    fun allowsRootStickyAndRootReadOnlyAncestorsWhileRejectingWritableOrUnownedPaths() {
        VerifiedWorkerCache.validateOwnership(
            uid = 0L,
            currentUid = 1000L,
            mode = 0b1_111_111_111,
            isStickyParent = true,
        )
        VerifiedWorkerCache.validateOwnership(
            uid = 0L,
            currentUid = 0L,
            mode = 0b1_111_111_111,
            isStickyParent = true,
        )
        VerifiedWorkerCache.validateOwnership(
            uid = 0L,
            currentUid = 1000L,
            mode = 0b111_101_101,
            isStickyParent = false,
            isAncestor = true,
        )
        VerifiedWorkerCache.validateOwnership(
            uid = 1000L,
            currentUid = 1000L,
            mode = 0b111_000_000,
            isStickyParent = false,
        )

        assertFailsWith<IllegalArgumentException> {
            VerifiedWorkerCache.validateOwnership(
                uid = 0L,
                currentUid = 1000L,
                mode = 0b111_111_111,
                isStickyParent = true,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerifiedWorkerCache.validateOwnership(
                uid = 0L,
                currentUid = 1000L,
                mode = 0b111_101_101,
                isStickyParent = false,
                isAncestor = false,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerifiedWorkerCache.validateOwnership(
                uid = 1000L,
                currentUid = 1000L,
                mode = 0b1_111_111_111,
                isStickyParent = true,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerifiedWorkerCache.validateOwnership(
                uid = 1000L,
                currentUid = 1000L,
                mode = 0b111_110_101,
                isStickyParent = false,
            )
        }
    }

    @Test
    fun defaultCacheDirectoryPrefersPrivateXdgRuntimeDirAndFallsBackToPrivateTmp(
        @TempDir tempDir: Path,
    ) {
        val uid = PosixPathTrust.currentUid()
        val privateXdg = Files.createDirectory(tempDir.resolve("xdg-private"))
        Files.setPosixFilePermissions(privateXdg, PosixFilePermissions.fromString("rwx------"))
        val resolvedFromXdg = PortalRuntimeConfig.resolveDefaultCacheDirectory(privateXdg.toString(), uid)
        assertEquals(privateXdg.resolve("mazewall").resolve("portal-workers"), resolvedFromXdg)
        assertEquals(
            PosixFilePermissions.fromString("rwx------"),
            Files.getPosixFilePermissions(resolvedFromXdg),
        )

        val broadXdg = Files.createDirectory(tempDir.resolve("xdg-broad"))
        Files.setPosixFilePermissions(broadXdg, PosixFilePermissions.fromString("rwxr-xr-x"))
        val expectedFallback = Path.of("/tmp", "mazewall-portal-$uid", "portal-workers")
        val symlinkXdg = Files.createSymbolicLink(tempDir.resolve("xdg-link"), privateXdg)

        for (candidate in listOf(null, "", "relative/xdg", broadXdg.toString(), symlinkXdg.toString())) {
            val fallback = PortalRuntimeConfig.resolveDefaultCacheDirectory(candidate, uid)
            assertEquals(expectedFallback, fallback)
            assertTrue(Files.isDirectory(fallback))
            assertEquals(
                PosixFilePermissions.fromString("rwx------"),
                Files.getPosixFilePermissions(fallback),
            )
            assertEquals(
                PosixFilePermissions.fromString("rwx------"),
                Files.getPosixFilePermissions(fallback.parent),
            )
        }
    }

    @Test
    fun readSnapshotReturnsAtomicMetadataForDirectorySymlinkAndNullForMissing(
        @TempDir tempDir: Path,
    ) {
        val dir = Files.createDirectory(tempDir.resolve("dir"))
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
        val dirSnap = assertNotNull(PosixPathTrust.readSnapshot(dir))
        assertEquals(PosixPathTrust.currentUid(), dirSnap.uid)
        assertEquals(PosixPathTrust.PRIVATE_DIR_MODE, dirSnap.mode and PosixPathTrust.PERMISSION_MASK)
        assertTrue(dirSnap.isDirectory)
        assertFalse(dirSnap.isSymbolicLink)

        val link = Files.createSymbolicLink(tempDir.resolve("dangling"), tempDir.resolve("does-not-exist"))
        val linkSnap = assertNotNull(PosixPathTrust.readSnapshot(link))
        assertTrue(linkSnap.isSymbolicLink)
        assertFalse(linkSnap.isDirectory)

        assertNull(PosixPathTrust.readSnapshot(tempDir.resolve("absent")))
    }

    @Test
    fun rejectsPreExistingCacheDirectoryWithoutExact0700Mode(
        @TempDir tempDir: Path,
    ) {
        for (badMode in listOf("rwxr-xr-x", "rwxr-x---", "rwx---r-x")) {
            val cache = Files.createDirectory(tempDir.resolve("cache-$badMode"))
            Files.setPosixFilePermissions(cache, PosixFilePermissions.fromString(badMode))
            assertFailsWith<IllegalArgumentException>(badMode) {
                VerifiedWorkerCache.directory(cache)
            }
        }
        val stickyCache = Files.createDirectory(tempDir.resolve("cache-sticky"))
        Files.setAttribute(stickyCache, "unix:mode", 0b1_111_000_000)
        assertFailsWith<IllegalArgumentException>("sticky 1700") {
            VerifiedWorkerCache.directory(stickyCache)
        }

        val ancestor0755 = Files.createDirectory(tempDir.resolve("ancestor-0755"))
        Files.setPosixFilePermissions(ancestor0755, PosixFilePermissions.fromString("rwxr-xr-x"))
        val exact0700 = Files.createDirectory(ancestor0755.resolve("cache-0700"))
        Files.setPosixFilePermissions(exact0700, PosixFilePermissions.fromString("rwx------"))
        assertEquals(exact0700.toRealPath(), VerifiedWorkerCache.directory(exact0700))
    }
}
