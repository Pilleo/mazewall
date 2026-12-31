package dev.mazewall.build

import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class ConfinedLaneFingerprintTaskTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `writes deterministic 64-char sha256 sensitive to classpath dir jar lane input missing entries and kernel env`() {
        val repoRoot = Files.createDirectories(tempDir.resolve("repo"))
        val cpDir = Files.createDirectories(repoRoot.resolve("cp-dir/pkg"))
        val cpClass = cpDir.resolve("Test.class").also { Files.writeString(it, "v1") }
        val cpJar = repoRoot.resolve("lib.jar").also { Files.writeString(it, "jar-v1") }
        val cpMissing = repoRoot.resolve("absent.jar")
        val laneScript = repoRoot.resolve("scripts/run.sh").also {
            Files.createDirectories(it.parent)
            Files.writeString(it, "echo v1\n")
        }
        val missingLaneInput = repoRoot.resolve("scripts/missing.sh")
        val fpOut = repoRoot.resolve("build/fp.txt")

        fun compute(kernelEnv: String = "kernel-1"): String {
            val project = ProjectBuilder.builder().withProjectDir(repoRoot.toFile()).build()
            val task =
                project.tasks.register("fp", ConfinedLaneFingerprintTask::class.java).get().apply {
                    testRuntimeClasspath.from(cpDir.toFile(), cpJar.toFile(), cpMissing.toFile())
                    laneInputs.from(laneScript.toFile(), missingLaneInput.toFile())
                    kernelEnvironment.set(kernelEnv)
                    rootDirectory.set(repoRoot.toFile())
                    fingerprintFile.set(fpOut.toFile())
                }
            task.writeFingerprint()
            return Files.readString(fpOut).trim()
        }

        val baseline = compute()
        assertTrue(baseline.matches(Regex("[0-9a-f]{64}")), "Unexpected fingerprint: $baseline")
        assertEquals(baseline, compute())

        Files.writeString(cpClass, "v2")
        val afterClassChange = compute()
        assertNotEquals(baseline, afterClassChange)

        Files.writeString(cpJar, "jar-v2")
        val afterJarChange = compute()
        assertNotEquals(afterClassChange, afterJarChange)

        Files.writeString(laneScript, "echo v2\n")
        val afterLaneInputChange = compute()
        assertNotEquals(afterJarChange, afterLaneInputChange)

        val afterEnvChange = compute("kernel-2")
        assertNotEquals(afterLaneInputChange, afterEnvChange)
    }
}
