package io.mazewall.profiler.jvmtiebpf.tools

import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Locale

class TierESourceFingerprintTest {
    private fun runIsolatedGit(
        repo: Path,
        vararg args: String,
        hostileEnv: Map<String, String> = emptyMap(),
    ): String {
        val builder = ProcessBuilder(listOf("git", "-C", repo.toString()) + args.toList())
            .redirectErrorStream(true)
        builder.environment().putAll(hostileEnv)
        TierESourceFingerprint.configureIsolatedGitEnvironment(builder.environment(), repo)
        val process = builder.start()
        val output = process.inputStream.bufferedReader().readText()
        assertEquals(0, process.waitFor(), output)
        return output
    }

    @Test
    fun `tracked source drift is detectable without touching the operator repository`() {
        val repo = Files.createTempDirectory("tier-e-source-state-")
        try {
            fun git(vararg args: String) {
                runIsolatedGit(repo, *args)
            }
            git("init", "-q")
            Files.writeString(repo.resolve("build.gradle.kts"), "// frozen source\n")
            git("add", "build.gradle.kts")
            git(
                "-c",
                "user.name=Tier E Fixture",
                "-c",
                "user.email=tier-e-test@example.invalid",
                "commit",
                "-q",
                "-m",
                "source baseline",
            )

            val frozen = TierESourceFingerprint.read(repo)
            assertEquals(
                0,
                frozen
                .getValue("input_dirty_count")
                .jsonPrimitive.content
                .toInt(),
            )
            val before = frozen.getValue("source_digest").jsonPrimitive.content
            assertEquals(64, before.length)
            val fileDigest = MessageDigest
                .getInstance("SHA-256")
                .digest("// frozen source\n".toByteArray(StandardCharsets.UTF_8))
                .joinToString("") { "%02x".format(Locale.ROOT, it) }
            val expectedAggregate = MessageDigest
                .getInstance("SHA-256")
                .digest("build.gradle.kts\u0000regular\u0000$fileDigest\n".toByteArray(StandardCharsets.UTF_8))
                .joinToString("") { "%02x".format(Locale.ROOT, it) }
            assertEquals(expectedAggregate, before)
            assertEquals(
                "regular",
                frozen
                    .getValue("files")
                    .jsonObject
                    .getValue("build.gradle.kts")
                .jsonObject
                    .getValue("kind")
                    .jsonPrimitive.content,
            )

            Files.writeString(repo.resolve("build.gradle.kts"), "// changed source\n")
            val changed = TierESourceFingerprint.read(repo, frozen)
            assertTrue(changed.getValue("unchanged").jsonPrimitive.content == "false")
            assertFalse(changed.getValue("source_digest").jsonPrimitive.content == before)
            assertEquals(
                1,
                changed
                .getValue("input_dirty_count")
                .jsonPrimitive.content
                .toInt(),
            )
        } finally {
            repo.toFile().deleteRecursively()
        }
    }

    @Test
    fun `hostile GIT_DIR does not redirect writes or identity reads to decoy repo`() {
        val repo = Files.createTempDirectory("tier-e-isolated-repo-")
        val decoy = Files.createTempDirectory("tier-e-decoy-repo-")
        try {
            runIsolatedGit(decoy, "init", "-q")
            val decoyConfigBefore = Files.readString(decoy.resolve(".git/config"))

            val hostileEnv =
                mapOf(
                    "GIT_DIR" to decoy.resolve(".git").toString(),
                    "GIT_WORK_TREE" to decoy.toString(),
                    "GIT_CONFIG_GLOBAL" to "/tmp/nonexistent-gitconfig",
                )
            runIsolatedGit(repo, "init", "-q", hostileEnv = hostileEnv)
            Files.writeString(repo.resolve("build.gradle.kts"), "// isolated\n")
            runIsolatedGit(repo, "add", "build.gradle.kts", hostileEnv = hostileEnv)
            runIsolatedGit(
                repo,
                "-c",
                "user.name=Tier E Fixture",
                "-c",
                "user.email=tier-e-test@example.invalid",
                "commit",
                "-q",
                "-m",
                "isolated commit",
                hostileEnv = hostileEnv,
            )

            val resolvedGitDir = runIsolatedGit(repo, "rev-parse", "--absolute-git-dir", hostileEnv = hostileEnv).trim()
            assertEquals(repo.toRealPath().resolve(".git").toString(), resolvedGitDir)
            assertEquals(decoyConfigBefore, Files.readString(decoy.resolve(".git/config")))
            assertFalse(Files.readString(repo.resolve(".git/config")).contains("Tier E Fixture"))
        } finally {
            repo.toFile().deleteRecursively()
            decoy.toFile().deleteRecursively()
        }
    }
}
