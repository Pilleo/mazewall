package dev.mazewall.platform.subprocess

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SecureDirectoryStream
import java.nio.file.attribute.BasicFileAttributeView
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileAttributeView
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFilePermission
import java.util.EnumSet
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class NoFollowTreeDeleteTest {
    @Test
    fun `deletes 2000-level deep directory chain without stack overflow or FD exhaustion`(
        @TempDir tempDir: Path,
    ) {
        val root = Files.createDirectory(tempDir.resolve("deep-root"))
        val depth = 2_000
        buildDeepDirectoryChain(root, depth = depth, segmentPrefix = "dir-segment-")

        val fdsBefore = countOpenFdsOrNull()
        NoFollowTreeDelete.deleteRecursively(root)
        val fdsAfter = countOpenFdsOrNull()

        assertFalse(Files.exists(root), "Deep root directory must be deleted completely")
        if (fdsBefore != null && fdsAfter != null) {
            assertTrue(fdsAfter <= fdsBefore + 4, "Open FD count leaked across cleanup: before=$fdsBefore after=$fdsAfter")
        }
    }

    @Test
    fun `restores 0700 and deletes nested 0000 directories including root and deep hoisted subtrees`(
        @TempDir tempDir: Path,
    ) {
        val root = Files.createDirectory(tempDir.resolve("locked-root"))
        val lockedChild = Files.createDirectory(root.resolve("locked-child"))
        val lockedGrandChild = Files.createDirectory(lockedChild.resolve("locked-grandchild"))
        val secretFile = lockedGrandChild.resolve("payload.txt")
        Files.writeString(secretFile, "hostile-scratch")

        // Also build a chain deeper than MAX_OPEN_DEPTH whose hoisted boundary and leaf dirs are 0000.
        val deepLockedRoot = Files.createDirectory(root.resolve("deep-locked"))
        buildDeepDirectoryChain(deepLockedRoot, depth = 80, segmentPrefix = "d", lockBottomDir = true)

        val noPerms = EnumSet.noneOf(PosixFilePermission::class.java)
        Files.setPosixFilePermissions(lockedGrandChild, noPerms)
        Files.setPosixFilePermissions(lockedChild, noPerms)
        Files.setPosixFilePermissions(deepLockedRoot, noPerms)
        Files.setPosixFilePermissions(root, noPerms)

        NoFollowTreeDelete.deleteRecursively(root)

        assertFalse(Files.exists(root), "Locked 0000 tree must be removed cleanly")
    }

    @Test
    fun `unlinks symlinks to outside directories without following or touching target`(
        @TempDir tempDir: Path,
    ) {
        val outsideDir = Files.createDirectory(tempDir.resolve("outside-secret"))
        val outsideSentinel = outsideDir.resolve("keep.txt")
        Files.writeString(outsideSentinel, "do-not-delete")

        val root = Files.createDirectory(tempDir.resolve("scratch-root"))
        val nestedDir = Files.createDirectory(root.resolve("nested"))
        Files.createSymbolicLink(root.resolve("link-top"), outsideDir)
        Files.createSymbolicLink(nestedDir.resolve("link-nested"), outsideDir)
        Files.createSymbolicLink(nestedDir.resolve("link-file"), outsideSentinel)
        Files.writeString(nestedDir.resolve("local.txt"), "delete-me")

        NoFollowTreeDelete.deleteRecursively(root)

        assertFalse(Files.exists(root), "Scratch root must be deleted")
        assertTrue(Files.exists(outsideDir), "Outside target directory must remain intact")
        assertTrue(Files.exists(outsideSentinel), "Outside sentinel file must remain intact")
        assertEquals("do-not-delete", Files.readString(outsideSentinel))

        // Top-level symlink root itself must be unlinked without following into target.
        val rootLink = tempDir.resolve("root-symlink")
        Files.createSymbolicLink(rootLink, outsideDir)
        NoFollowTreeDelete.deleteRecursively(rootLink)
        assertFalse(Files.exists(rootLink))
        assertTrue(Files.exists(outsideSentinel))
    }

    @Test
    fun `handles hostile pre-existing hoist name collisions safely`(
        @TempDir tempDir: Path,
    ) {
        val root = Files.createDirectory(tempDir.resolve("hoist-collision-root"))
        // Pre-create .mz-hoist-0 (non-empty dir) and .mz-hoist-1 (regular file) to force collision handling.
        val colliderDir = Files.createDirectory(root.resolve(".mz-hoist-0"))
        Files.writeString(colliderDir.resolve("blocker.txt"), "collision")
        Files.writeString(root.resolve(".mz-hoist-1"), "file-collision")
        buildDeepDirectoryChain(root, depth = 150, segmentPrefix = "x")

        NoFollowTreeDelete.deleteRecursively(root)

        assertFalse(Files.exists(root), "Root with hostile hoist name collisions must be deleted completely")
    }

    @Test
    fun `iterative fallback path walk deletes nested 0000 dirs and skips symlink targets`(
        @TempDir tempDir: Path,
    ) {
        val outside = Files.createDirectory(tempDir.resolve("outside-fallback"))
        val outsideFile = outside.resolve("safe.txt")
        Files.writeString(outsideFile, "untouched")

        val root = Files.createDirectory(tempDir.resolve("fallback-root"))
        val sub = Files.createDirectory(root.resolve("sub"))
        Files.writeString(sub.resolve("data.bin"), "abc")
        Files.createSymbolicLink(sub.resolve("escape"), outside)
        Files.setPosixFilePermissions(sub, EnumSet.noneOf(PosixFilePermission::class.java))

        NoFollowTreeDelete.deleteRecursivelyFallback(root)

        assertFalse(Files.exists(root))
        assertTrue(Files.exists(outsideFile))
        assertEquals("untouched", Files.readString(outsideFile))
    }

    @Test
    fun `hoist probe fails closed on non-NoSuchFileException IOException instead of looping`(
        @TempDir tempDir: Path,
    ) {
        val root = Files.createDirectory(tempDir.resolve("hoist-eio-root"))
        buildDeepDirectoryChain(root, depth = NoFollowTreeDelete.MAX_OPEN_DEPTH + 10, segmentPrefix = "e")
        var probeCalls = 0
        val failure =
            Files.newDirectoryStream(root).use { raw ->
                val secure = raw as SecureDirectoryStream<Path>
                val failingRootStream =
                    object : SecureDirectoryStream<Path> by secure {
                        override fun <V : FileAttributeView?> getFileAttributeView(
                            path: Path?,
                            type: Class<V>?,
                            vararg options: LinkOption?,
                        ): V {
                            if (path != null && path.fileName.toString().startsWith(".mz-hoist-") && type == BasicFileAttributeView::class.java) {
                                probeCalls++
                                val failingView =
                                    object : BasicFileAttributeView {
                                        override fun name(): String = "basic"

                                        override fun readAttributes(): BasicFileAttributes = throw IOException("simulated EIO on hoist probe")

                                        override fun setTimes(
                                            lastModifiedTime: FileTime?,
                                            lastAccessTime: FileTime?,
                                            createTime: FileTime?,
                                        ) = Unit
                                    }
                                return type.cast(failingView)
                            }
                            return secure.getFileAttributeView(path, type, *options)
                        }
                    }
                NoFollowTreeDelete.deleteWithSecureStream(root, failingRootStream)
            }
        assertNotNull(failure, "Expected IOException from failing hoist probe")
        assertTrue(failure.message.orEmpty().contains("simulated EIO on hoist probe"), failure.message)
        assertEquals(1, probeCalls, "Hoist must fail closed immediately instead of retrying non-NoSuchFileException IOException")
        // Clean up the remaining directory tree cleanly with the real stream.
        NoFollowTreeDelete.deleteRecursively(root)
        assertFalse(Files.exists(root))
    }

    /**
     * Constructs an arbitrarily deep directory chain in O(depth / chunk) moves so the tree
     * exceeds both JVM stack depth and Linux `PATH_MAX` without exceeding `PATH_MAX` during setup.
     */
    private fun buildDeepDirectoryChain(
        root: Path,
        depth: Int,
        segmentPrefix: String,
        lockBottomDir: Boolean = false,
    ) {
        val chunkSize = 20
        var built = 0
        var chainHead: Path? = null
        var chunkIdx = 0
        while (built < depth) {
            val step = minOf(chunkSize, depth - built)
            val chunkRoot = Files.createDirectory(root.resolve("tmp-chunk-$chunkIdx"))
            chunkIdx++
            var cur = chunkRoot
            for (i in 0 until step) {
                cur = Files.createDirectory(cur.resolve("$segmentPrefix$i"))
            }
            if (chainHead == null) {
                if (lockBottomDir) {
                    val lockedBottom = Files.createDirectory(cur.resolve("locked-bottom"))
                    Files.writeString(lockedBottom.resolve("leaf.txt"), "bottom")
                    Files.setPosixFilePermissions(lockedBottom, EnumSet.noneOf(PosixFilePermission::class.java))
                } else {
                    Files.writeString(cur.resolve("leaf.txt"), "bottom")
                }
            } else {
                Files.move(chainHead, cur.resolve("next"))
            }
            chainHead = chunkRoot
            built += step
        }
    }

    private fun countOpenFdsOrNull(): Int? {
        val fdDir = Path.of("/proc/self/fd")
        if (!Files.isDirectory(fdDir)) return null
        return Files.list(fdDir).use { stream -> stream.count().toInt() }
    }
}
