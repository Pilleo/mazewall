package io.mazewall.profiler.tierE.tools

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files

class TierEBenchmarkBundleFingerprintTest {
    @Test
    fun `tracked source changes and native marker setting change the bundle identity`() {
        val repository = Files.createTempDirectory("tier-e-bundle-fingerprint-")
        try {
            val source = Files.createDirectories(repository.resolve("profiler")).resolve("source.kt")
            Files.writeString(source, "v1")
            check(ProcessBuilder("git", "init", "-q", repository.toString()).start().waitFor() == 0)
            check(ProcessBuilder("git", "-C", repository.toString(), "add", "profiler/source.kt").start().waitFor() == 0)
            val first = TierEBenchmarkBundleFingerprint.read(repository, false, "Release")
            assertTrue(first.matches(Regex("[a-f0-9]{64}")))
            assertEquals(first, TierEBenchmarkBundleFingerprint.read(repository, false, "Release"))
            source.toFile().setExecutable(true)
            assertNotEquals(first, TierEBenchmarkBundleFingerprint.read(repository, false, "Release"))
            source.toFile().setExecutable(false)
            Files.writeString(source, "v2")
            assertNotEquals(first, TierEBenchmarkBundleFingerprint.read(repository, false, "Release"))
            Files.delete(source)
            assertNotEquals(first, TierEBenchmarkBundleFingerprint.read(repository, false, "Release"))
            assertNotEquals(
                TierEBenchmarkBundleFingerprint.read(repository, false, "Release"),
                TierEBenchmarkBundleFingerprint.read(repository, true, "Release"),
            )
        } finally {
            repository.toFile().deleteRecursively()
        }
    }

    @Test
    fun `staged workspace without git metadata matches git checkout fingerprint and rejects invalid paths`() {
        val gitCheckout = Files.createTempDirectory("tier-e-fingerprint-git-")
        val stagedTree = Files.createTempDirectory("tier-e-fingerprint-staged-")
        val manifest = Files.createTempFile("tier-e-source-paths-", ".nul")
        try {
            val active = Files.createDirectories(gitCheckout.resolve("profiler")).resolve("active.kt")
            val gradlew = gitCheckout.resolve("gradlew.bat")
            val deleted = gitCheckout.resolve("profiler/deleted.kt")
            Files.writeString(active, "content")
            Files.writeString(gradlew, "@echo off\n")
            Files.writeString(deleted, "to-delete")
            check(ProcessBuilder("git", "init", "-q", gitCheckout.toString()).start().waitFor() == 0)
            check(ProcessBuilder("git", "-C", gitCheckout.toString(), "add", "profiler/active.kt", "gradlew.bat", "profiler/deleted.kt").start().waitFor() == 0)
            Files.delete(deleted)

            val scopedPaths = TierEBenchmarkBundleFingerprint.listScopedPaths(gitCheckout)
            val tar = Files.createTempFile("tier-e-fingerprint-", ".tar")
            try {
                TierERootfulSourceTransfer.archive(gitCheckout, tar)
                check(ProcessBuilder("tar", "-C", stagedTree.toString(), "-xf", tar.toString()).start().waitFor() == 0)
            } finally {
                Files.deleteIfExists(tar)
            }
            Files.writeString(manifest, scopedPaths.joinToString("\u0000", postfix = "\u0000"))

            val expected = TierEBenchmarkBundleFingerprint.read(gitCheckout, false, "Release")
            val loaded = TierEBenchmarkBundleFingerprint.loadScopedPathsFile(manifest)
            val actual = TierEBenchmarkBundleFingerprint.readWithPaths(stagedTree, loaded, false, "Release")
            assertEquals(expected, actual)

            Files.writeString(manifest, "../escape\u0000")
            assertThrows(IllegalArgumentException::class.java) {
                TierEBenchmarkBundleFingerprint.loadScopedPathsFile(manifest)
            }
            Files.writeString(manifest, "profiler/./active.kt\u0000")
            assertThrows(IllegalArgumentException::class.java) {
                TierEBenchmarkBundleFingerprint.loadScopedPathsFile(manifest)
            }
            Files.writeString(manifest, "demos/outside.kt\u0000")
            assertThrows(IllegalArgumentException::class.java) {
                TierEBenchmarkBundleFingerprint.loadScopedPathsFile(manifest)
            }
        } finally {
            Files.deleteIfExists(manifest)
            gitCheckout.toFile().deleteRecursively()
            stagedTree.toFile().deleteRecursively()
        }
    }
}
