package dev.mazewall.platform.lifecycle

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class PathNormalizerSymlinkTest {
    @Test
    fun `test pruning does NOT occur if parent is a symlink to prevent production crashes`(
        @TempDir tempDir: Path,
    ) {
        val realParent = tempDir.resolve("real_parent")
        Files.createDirectories(realParent)
        val fileInRealParent = realParent.resolve("file.txt")
        Files.writeString(fileInRealParent, "hello")

        val symlinkParent = tempDir.resolve("symlink_parent")
        Files.createSymbolicLink(symlinkParent, realParent)

        val paths = setOf(
            symlinkParent.toString(),
            symlinkParent.resolve("file.txt").toString(),
        )

        // Pruning should NOT occur because symlinkParent has a symbolic link component.
        // In Landlock, the symlink will be rejected (O_NOFOLLOW), so we must preserve the nested path
        // so it can be added to the ruleset and accessed successfully.
        val result = PathNormalizer.normalizeAndPrune(paths, null)

        val expectedParent = realParent.toRealPath().toString()
        val expectedFile = fileInRealParent.toRealPath().toString()
        assertEquals(setOf(expectedParent, expectedFile), result)
    }

    @Test
    fun `test pruning works for real directories`(
        @TempDir tempDir: Path,
    ) {
        val realParent = tempDir.resolve("real_parent")
        Files.createDirectories(realParent)
        val fileInRealParent = realParent.resolve("file.txt")
        Files.writeString(fileInRealParent, "hello")

        val paths = setOf(
            realParent.toString(),
            fileInRealParent.toString(),
        )

        // Pruning SHOULD occur because realParent is a directory.
        val result = PathNormalizer.normalizeAndPrune(paths, null)

        assertEquals(setOf(realParent.toRealPath().toString()), result)
    }

    @Test
    fun `test symlink with dot dot non existent`(
        @TempDir tempDir: Path,
    ) {
        val subDir = tempDir.resolve("sub")
        val dir = subDir.resolve("dir")
        Files.createDirectories(dir)

        val symlink = tempDir.resolve("sym_link")
        Files.createSymbolicLink(symlink, dir)

        // Path: tempDir/sym_link/../other_file
        // Physically: tempDir/sub/dir/../other_file -> tempDir/sub/other_file
        // Syntactically: tempDir/other_file
        val pathStr = symlink.resolve("../other_file").toString()

        val result = PathNormalizer.normalizeAndPrune(setOf(pathStr), null)

        val expectedPhysical = subDir
            .resolve("other_file")
            .toAbsolutePath()
            .normalize()
            .toString()
        assertEquals(setOf(expectedPhysical), result)
    }

    @Test
    fun `symlink with dot dot detects symlink before syntactic collapse`(
        @TempDir tempDir: Path,
    ) {
        val realDir = tempDir.resolve("real").resolve("nested")
        Files.createDirectories(realDir)
        val symlink = tempDir.resolve("link")
        Files.createSymbolicLink(symlink, realDir)
        val realSibling = tempDir.resolve("real")
        val target = realSibling.resolve("secret.txt")
        Files.writeString(target, "secret")

        val traversed = symlink.resolve("../secret.txt").toString()
        val result = PathNormalizer.normalizeAndPrune(setOf(realSibling.toString(), traversed), null)

        // Because `traversed` traverses a symlink component before collapsing `..`,
        // it must NOT be pruned under `realSibling`.
        assertEquals(setOf(realSibling.toRealPath().toString(), target.toRealPath().toString()), result)
    }

    @Test
    fun `symlink loop fails closed instead of falling back to syntactic path`(
        @TempDir tempDir: Path,
    ) {
        val a = tempDir.resolve("a")
        val b = tempDir.resolve("b")
        Files.createSymbolicLink(a, b)
        Files.createSymbolicLink(b, a)

        org.junit.jupiter.api.Assertions.assertThrows(java.io.IOException::class.java) {
            PathNormalizer.normalizeAndPrune(setOf(a.toString()), null)
        }
    }
}
