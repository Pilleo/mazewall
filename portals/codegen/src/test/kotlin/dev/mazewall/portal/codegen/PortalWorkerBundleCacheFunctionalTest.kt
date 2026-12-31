package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.spi.PortalWorkerArtifactCatalog
import org.gradle.testfixtures.ProjectBuilder
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.net.URLClassLoader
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
    fun `invalid digest output preserves the previously published archive`() {
        val archive = root.resolve("worker.zip")
        val digest = root.resolve("digest-directory").createDirectories()
        val priorArchive = byteArrayOf(1, 2, 3)
        Files.write(archive, priorArchive)
        digest.resolve("keep").writeText("old digest output")
        val task = bundleTask(archive, digest)

        assertThrows(IllegalArgumentException::class.java) { task.bundle() }

        assertArrayEquals(priorArchive, Files.readAllBytes(archive))
        assertEquals("old digest output", digest.resolve("keep").readText())
    }

    @Test
    fun `failure moving the staged digest restores both prior bundle outputs`() {
        val archive = root.resolve("worker.zip")
        val digest = root.resolve("worker.zip.sha256")
        val task = bundleTask(archive, digest)
        task.bundle()
        val originalArchive = Files.readAllBytes(archive)
        val originalDigest = Files.readAllBytes(digest)
        writeJar(root.resolve("input.jar"), SECOND_TIMESTAMP)

        val failure = assertThrows(IOException::class.java) {
            task.bundle { outputs ->
                val stagedDigest = outputs.last().first
                GeneratedOutputPublisher.publish(outputs, moveDirectory = { from, to ->
                    if (from == stagedDigest) throw IOException("digest publication refused")
                    Files.move(from, to)
                })
            }
        }

        assertEquals("digest publication refused", failure.message)
        assertArrayEquals(originalArchive, Files.readAllBytes(archive))
        assertArrayEquals(originalDigest, Files.readAllBytes(digest))
    }

    @Test
    fun `bundle refuses a JAR that changes between hashing and copying`() {
        val archive = root.resolve("worker.zip")
        val digest = root.resolve("worker.zip.sha256")
        val task = bundleTask(archive, digest)
        task.bundle()
        val priorArchive = Files.readAllBytes(archive)
        val priorDigest = Files.readAllBytes(digest)
        val jar = Files.readAllBytes(root.resolve("input.jar"))
        for (replacement in listOf(jar.copyOf().apply { this[0] = 0 }, jar + 0.toByte(), jar.copyOf(jar.size - 1))) {
            var opens = 0
            val failure = assertThrows(IllegalArgumentException::class.java) {
                task.bundle(openJar = { (if (++opens == 1) jar else replacement).inputStream() }) {
                    error("Changed JAR inputs must be rejected before publication")
                }
            }
            assertTrue(failure.message.orEmpty().contains("input.jar"), failure.message)
            assertArrayEquals(priorArchive, Files.readAllBytes(archive))
            assertArrayEquals(priorDigest, Files.readAllBytes(digest))
        }
    }

    @Test
    fun `worker metadata refuses a stale digest and retains the previously published resources`() {
        val archive = root.resolve("worker.zip")
        val digest = root.resolve("worker.zip.sha256")
        bundleTask(archive, digest).bundle()
        val expectedDigest = digest.readText().trim()
        val output = root.resolve("resources")
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        val registration = PortalServiceRegistration(
            "service",
            "fixture.Service",
            "fixture.Implementation",
            "group",
            PortalInstanceMode.STATELESS,
            "profile",
            "artifact",
        )
        val task = project.tasks.register("workerMetadata", PublishPortalWorkerArtifactMetadataTask::class.java).get().apply {
            registrations.set(listOf(registration))
            archiveFile.set(archive.toFile())
            digestFile.set(digest.toFile())
            outputDirectory.set(output.toFile())
        }
        task.publish()

        digest.writeText("${"0".repeat(64)}\n")
        val failure = assertThrows(IllegalArgumentException::class.java) { task.publish() }
        assertTrue(failure.message.orEmpty().contains("digest"))

        URLClassLoader(arrayOf(output.toUri().toURL()), null).use { loader ->
            val artifact = PortalWorkerArtifactCatalog.load(loader, root.resolve("cache")).getValue("artifact")
            assertEquals(expectedDigest, artifact.sha256)
            assertArrayEquals(Files.readAllBytes(archive), Files.readAllBytes(artifact.path))
        }
    }

    @Test
    fun `worker metadata and portal check bound and validate the same digest sidecar`() {
        val archive = root.resolve("worker.zip")
        val digest = root.resolve("worker.zip.sha256")
        bundleTask(archive, digest).bundle()
        val expectedDigest = digest.readText().trim()
        val output = root.resolve("resources")
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        val registration = PortalServiceRegistration(
            "service",
            "fixture.Service",
            "fixture.Implementation",
            "group",
            PortalInstanceMode.STATELESS,
            "profile",
            "artifact",
        )
        val task = project.tasks.register("workerMetadata", PublishPortalWorkerArtifactMetadataTask::class.java).get().apply {
            registrations.set(listOf(registration))
            archiveFile.set(archive.toFile())
            digestFile.set(digest.toFile())
            outputDirectory.set(output.toFile())
        }
        task.publish()

        val check = project.tasks.register("portalCheck", PortalCheckTask::class.java).get().apply {
            serviceIds.set(listOf("service"))
            workerArchive.set(archive.toFile())
            workerDigest.set(digest.toFile())
        }

        digest.writeText(" \t" + expectedDigest.uppercase(java.util.Locale.ROOT) + "\r\n" + " ".repeat(4096 - 68))
        task.publish()
        val index = output.resolve("META-INF/mazewall/portal/worker-artifacts.index")
        val prior = Files.readAllBytes(index)

        for ((contents, diagnostic) in listOf(
            expectedDigest + " ".repeat(4096 - 63) to "exceeds 4096 bytes",
            "x" + expectedDigest.drop(1) to "64 hexadecimal characters",
            "\u00A0$expectedDigest" to "64 hexadecimal characters",
        )) {
            digest.writeText(contents)
            for (validate in listOf(task::publish, check::verify)) {
                val failure = assertThrows(IllegalArgumentException::class.java) { validate() }
                assertTrue(failure.message.orEmpty().contains(diagnostic), failure.message)
                assertTrue(failure.message.orEmpty().contains("worker.zip.sha256"), failure.message)
            }
            assertArrayEquals(prior, Files.readAllBytes(index))
        }

        URLClassLoader(arrayOf(output.toUri().toURL()), null).use { loader ->
            val artifact = PortalWorkerArtifactCatalog.load(loader, root.resolve("cache")).getValue("artifact")
            assertEquals(expectedDigest, artifact.sha256)
            assertArrayEquals(Files.readAllBytes(archive), Files.readAllBytes(artifact.path))
        }
    }

    private fun bundleTask(
        archive: Path,
        digest: Path,
    ): PortalWorkerBundleTask {
        val jar = root.resolve("input.jar")
        writeJar(jar, FIRST_TIMESTAMP)
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        return project.tasks.register("workerBundle", PortalWorkerBundleTask::class.java).get().apply {
            workerJars.from(jar.toFile())
            archiveFile.set(archive.toFile())
            digestFile.set(digest.toFile())
        }
    }

    @Test
    fun `bundle producer refuses incompatible entry names`() {
        val archive = root.resolve("worker.zip")
        val digest = root.resolve("worker.zip.sha256")
        val task = bundleTask(archive, digest)
        for ((index, name) in listOf("worker:extra.jar", "worker\\extra.jar").withIndex()) {
            val inputs = root.resolve("invalid-$index").createDirectories()
            val jar = inputs.resolve(name)
            writeJar(jar, FIRST_TIMESTAMP)
            task.workerJars.setFrom(task.project.fileTree(inputs.toFile()))
            val failure = assertThrows(IllegalArgumentException::class.java, { task.bundle() }, name)

            assertTrue(failure.message.orEmpty().contains("worker bundle library name"), failure.message)
            assertTrue(Files.notExists(archive))
            assertTrue(Files.notExists(digest))
        }
    }

    @Tag("portal-testkit")
    @Test
    fun `renaming a JAR invalidates the bundle and preserves its bytes under the new name`() {
        val project = fixture("original")
        val original = input(project, "original.jar")
        writeJar(original, FIRST_TIMESTAMP)
        bundle(project, TaskOutcome.SUCCESS)
        val before = digest(project)

        val renamed = Files.move(original, input(project, "renamed with spaces.jar"))
        bundle(project, TaskOutcome.SUCCESS)

        assertNotEquals(before, digest(project))
        assertBundledJar(project, renamed)
    }

    @Tag("portal-testkit")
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
            import dev.mazewall.portal.codegen.PortalWorkerBundleTask

            plugins { id("dev.mazewall.portal.codegen") }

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
