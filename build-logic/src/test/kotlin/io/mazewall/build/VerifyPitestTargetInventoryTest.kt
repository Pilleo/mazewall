package io.mazewall.build

import org.gradle.api.GradleException
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class VerifyPitestTargetInventoryTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `matches directory and jar classes across globs regex exclusions and plus-escaped inner classes`() {
        val work = Files.createDirectories(tempDir.resolve("happy"))
        val mainDir = Files.createDirectories(work.resolve("main-classes/io/mazewall/enforcer"))
        Files.writeString(mainDir.resolve("Policy.class"), "")
        Files.writeString(mainDir.resolve("Policy\$Companion.class"), "")
        Files.writeString(mainDir.resolve("ExcludedTarget.class"), "")

        val testJar = work.resolve("tests.jar")
        ZipOutputStream(Files.newOutputStream(testJar)).use { zip ->
            for (entry in listOf("io/mazewall/enforcer/PolicyTest.class", "io/mazewall/enforcer/SkippedTest.class")) {
                zip.putNextEntry(ZipEntry(entry))
                zip.closeEntry()
            }
        }

        val task = createTask(work, mainDir.parent.parent.parent, testJar)
        task.targetClasses.set(
            setOf(
                "io.mazewall.**.Policy,io.mazewall.enforcer.Policy$*",
                "~io\\.mazewall\\.enforcer\\.Poli.*",
            ),
        )
        task.excludedClasses.set(setOf("io.mazewall.enforcer.ExcludedTarget"))
        task.targetTests.set(setOf("io.mazewall.enforcer.?olicyTest"))
        task.excludedTestClasses.set(setOf("io.mazewall.enforcer.Skipped*"))

        task.verifyInventory()
        assertEquals(
            "ok\n",
            Files.readString(
                task.stampFile.asFile
            .get()
            .toPath(),
            ),
        )
    }

    @Test
    fun `fails closed on empty selectors unmatched exclusion selector emptied by exclusion and invalid regex`() {
        val work = Files.createDirectories(tempDir.resolve("errors"))
        val mainDir = Files.createDirectories(work.resolve("main/io/mazewall/example"))
        Files.writeString(mainDir.resolve("Target.class"), "")
        val testDir = Files.createDirectories(work.resolve("test/io/mazewall/example"))
        Files.writeString(testDir.resolve("TargetTest.class"), "")

        val classesRoot = work.resolve("main")
        val testRoot = work.resolve("test")

        // Empty targetClasses
        val emptyTarget = createTask(work.resolve("t1"), classesRoot, testRoot)
        emptyTarget.targetClasses.set(emptySet())
        emptyTarget.targetTests.set(setOf("io.mazewall.example.TargetTest"))
        assertThrows(GradleException::class.java) { emptyTarget.verifyInventory() }

        // Unmatched exclusion
        val unmatchedExclusion = createTask(work.resolve("t2"), classesRoot, testRoot)
        unmatchedExclusion.targetClasses.set(setOf("io.mazewall.example.Target"))
        unmatchedExclusion.excludedClasses.set(setOf("io.mazewall.example.DoesNotExist"))
        unmatchedExclusion.targetTests.set(setOf("io.mazewall.example.TargetTest"))
        val unmatchedErr = assertThrows(GradleException::class.java) { unmatchedExclusion.verifyInventory() }
        assertTrue(unmatchedErr.message.orEmpty().contains("no compiled match"))

        // Selector emptied by exclusion
        val emptied = createTask(work.resolve("t3"), classesRoot, testRoot)
        emptied.targetClasses.set(setOf("io.mazewall.example.Target"))
        emptied.excludedClasses.set(setOf("io.mazewall.example.Target"))
        emptied.targetTests.set(setOf("io.mazewall.example.TargetTest"))
        val emptiedErr = assertThrows(GradleException::class.java) { emptied.verifyInventory() }
        assertTrue(emptiedErr.message.orEmpty().contains("after exclusions"))

        // Invalid regex selector
        val badRegex = createTask(work.resolve("t4"), classesRoot, testRoot)
        badRegex.targetClasses.set(setOf("~[unclosed"))
        badRegex.targetTests.set(setOf("io.mazewall.example.TargetTest"))
        val regexErr = assertThrows(GradleException::class.java) { badRegex.verifyInventory() }
        assertTrue(regexErr.message.orEmpty().contains("Invalid PIT selector"))
    }

    private fun createTask(
        root: Path,
        mainRoot: Path,
        testRoot: Path,
    ): VerifyPitestTargetInventory {
        Files.createDirectories(root)
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        return project.tasks.register("verifyPitest", VerifyPitestTargetInventory::class.java).get().apply {
            mainClasses.from(mainRoot.toFile())
            testClasses.from(testRoot.toFile())
            excludedClasses.set(emptySet())
            excludedTestClasses.set(emptySet())
            stampFile.set(root.resolve("pitest.stamp").toFile())
        }
    }
}
