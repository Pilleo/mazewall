package io.mazewall.portal.codegen

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile
import kotlin.io.path.createDirectories
import kotlin.io.path.readText
import kotlin.io.path.writeText

class PortalWorkerBundleCacheFunctionalTest {
    @TempDir
    lateinit var root: Path

    @Test
    fun `renaming a JAR invalidates the bundle and preserves its bytes under the new name`() {
        val project = fixture("original")
        val original = input(project, "original.jar")
        writeJar(original, FIRST_TIMESTAMP)
        bundle(project, TaskOutcome.SUCCESS)
        val before = digest(project)

        val renamed = Files.move(original, input(project, "renamed.jar"))
        bundle(project, TaskOutcome.SUCCESS)

        assertNotEquals(before, digest(project))
        assertBundledJar(project, renamed)
    }

    @Test
    fun `repacking a JAR invalidates the bundle and relocation restores exact outputs from cache`() {
        val project = fixture("original")
        val jar = input(project, "dependency.jar")
        writeJar(jar, FIRST_TIMESTAMP)
        bundle(project, TaskOutcome.SUCCESS)
        val before = digest(project)

        writeJar(jar, SECOND_TIMESTAMP)
        bundle(project, TaskOutcome.SUCCESS)
        assertNotEquals(before, digest(project))
        assertBundledJar(project, jar)

        val relocated = fixture("relocated")
        Files.copy(jar, input(relocated, jar.fileName.toString()))
        bundle(relocated, TaskOutcome.FROM_CACHE)
        assertEquals(digest(project), digest(relocated))
        assertArrayEquals(Files.readAllBytes(archive(project)), Files.readAllBytes(archive(relocated)))
    }

    private fun fixture(name: String): Path {
        val project = root.resolve(name).createDirectories()
        project.resolve("inputs").createDirectories()
        project.resolve("settings.gradle.kts").writeText(
            """
            rootProject.name = "worker-bundle-cache-fixture"
            buildCache { local { directory = file("../cache") } }
            """.trimIndent(),
        )
        project.resolve("build.gradle.kts").writeText(
            """
            import io.mazewall.portal.codegen.PortalWorkerBundleTask

            plugins { id("io.mazewall.portal.codegen") }

            tasks.register<PortalWorkerBundleTask>("workerBundle") {
                workerJars.from(fileTree("inputs") { include("*.jar") })
                archiveFile.set(layout.buildDirectory.file("worker.zip"))
                digestFile.set(layout.buildDirectory.file("worker.zip.sha256"))
            }
            """.trimIndent(),
        )
        return project
    }

    private fun bundle(
        project: Path,
        expected: TaskOutcome,
    ) {
        val result =
            GradleRunner
                .create()
                .withProjectDir(project.toFile())
                .withPluginClasspath()
                .withArguments("workerBundle", "--build-cache", "--offline", "--max-workers=1")
                .build()
        assertEquals(expected, result.task(":workerBundle")?.outcome, result.output)
    }

    private fun assertBundledJar(
        project: Path,
        jar: Path,
    ) {
        ZipFile(archive(project).toFile()).use { zip ->
            val entry = zip.entries().asSequence().single()
            assertEquals(jar.fileName.toString(), entry.name.substringAfter('-'))
            assertArrayEquals(Files.readAllBytes(jar), zip.getInputStream(entry).use { it.readAllBytes() })
        }
    }

    private fun input(
        project: Path,
        name: String,
    ): Path = project.resolve("inputs").resolve(name)

    private fun archive(project: Path): Path = project.resolve("build/worker.zip")

    private fun digest(project: Path): String = project.resolve("build/worker.zip.sha256").readText()

    private fun writeJar(
        path: Path,
        timestamp: Long,
    ) {
        JarOutputStream(Files.newOutputStream(path)).use { zip ->
            val entry = JarEntry("fixture.properties")
            entry.time = timestamp
            zip.putNextEntry(entry)
            zip.write("value=stable\n".encodeToByteArray())
            zip.closeEntry()
        }
    }

    private companion object {
        const val FIRST_TIMESTAMP = 1_600_000_000_000L
        const val SECOND_TIMESTAMP = 1_700_000_000_000L
    }
}
