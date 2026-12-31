package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.codegen.testapi.SampleGreeter
import dev.mazewall.portal.spi.PortalServiceManifestCatalog
import dev.mazewall.portal.spi.PortalWorkerArtifactCatalog
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.ZipOutputStream

class PortalCatalogGenerationTest {
    @TempDir
    lateinit var root: Path

    @Test
    fun `portal check reports duplicate service ids before bundle lookup`() {
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        val task = project.tasks.register("portalCheck", PortalCheckTask::class.java).get()
        task.serviceIds.set(listOf("b", "a", "b", "a"))
        val duplicate = assertThrows(IllegalArgumentException::class.java) { task.verify() }
        assertEquals("portalCheck has duplicate service IDs: a, b", duplicate.message)

        task.serviceIds.set(listOf("a", "b"))
        val missing = assertThrows(IllegalStateException::class.java) { task.verify() }
        assertTrue(missing.message.orEmpty().contains("workerArchive"), missing.message)
        task.serviceIds.set(emptyList())
        task.verify()
    }

    @Test
    fun `portal check names missing bundle properties before inspecting inputs`() {
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        val task = project.tasks.register("portalCheck", PortalCheckTask::class.java).get()
        task.verify()
        task.serviceIds.set(listOf("service"))

        fun checkMissing(vararg properties: String) {
            val failure = assertThrows(IllegalStateException::class.java) { task.verify() }
            properties.forEach { property ->
                assertTrue(property in failure.message.orEmpty(), failure.message)
            }
        }

        checkMissing("workerArchive", "workerDigest")
        task.workerArchive.set(root.resolve("worker.zip").toFile())
        checkMissing("workerDigest")
        task.workerArchive.unset()
        task.workerDigest.set(root.resolve("worker.zip.sha256").toFile())
        checkMissing("workerArchive")
    }

    @Test
    fun `service manifests are bounded by encoded bytes before generation is published`() {
        val task = generator()
        val initial = registration("service").copy(isolationGroup = "a")
        task.registrations.set(listOf(initial))
        task.generate()
        val file = root.resolve("manifests/META-INF/mazewall/portal/services/service")
        val remaining = 4096 - Files.size(file).toInt()
        val group = "a".repeat(1 + remaining % 2) + "é".repeat(remaining / 2)
        task.registrations.set(listOf(initial.copy(isolationGroup = group)))
        task.generate()
        val prior = Files.readAllBytes(file)
        assertEquals(4096, prior.size)
        loadFrom("manifests") { assertEquals(group, PortalServiceManifestCatalog.load(it).single().isolationGroup) }

        task.registrations.set(listOf(initial.copy(isolationGroup = group + "a")))
        val failure = assertThrows(IllegalArgumentException::class.java) { task.generate() }
        assertTrue(failure.message.orEmpty().contains("service manifest"), failure.message)
        assertArrayEquals(prior, Files.readAllBytes(file))
    }

    @Test
    fun `service catalog encoding rejects unpaired surrogates and retains supplementary Unicode`() {
        val task = generator()
        val registration = registration("service").copy(isolationGroup = "group-\uD83D\uDE00")
        task.registrations.set(listOf(registration))
        task.generate()
        val file = root.resolve("manifests/META-INF/mazewall/portal/services/service")
        val prior = Files.readAllBytes(file)
        loadFrom("manifests") {
            assertEquals(registration.isolationGroup, PortalServiceManifestCatalog.load(it).single().isolationGroup)
        }

        for (invalid in listOf("\uD800", "\uDC00")) {
            task.registrations.set(listOf(registration.copy(isolationGroup = invalid)))
            val failure = assertThrows(IllegalArgumentException::class.java) { task.generate() }
            assertTrue(failure.message.orEmpty().contains("portal service manifest service"), failure.message)
            assertTrue(failure.message.orEmpty().contains("UTF-8"), failure.message)
            assertArrayEquals(prior, Files.readAllBytes(file))
        }
    }

    @Test
    fun `service manifest index refuses one byte over its load limit before publication`() {
        val task = generator()
        val registrations = fullIndex()
        task.registrations.set(registrations)
        task.generate()
        val file = root.resolve("manifests/META-INF/mazewall/portal/services.index")
        val prior = Files.readAllBytes(file)
        assertEquals(4096, prior.size)
        loadFrom("manifests") { assertEquals(32, PortalServiceManifestCatalog.load(it).size) }

        task.registrations.set(registrations.dropLast(1) + registrations.last().let { it.copy(serviceId = it.serviceId + "x") })
        val failure = assertThrows(IllegalArgumentException::class.java) { task.generate() }
        assertTrue(failure.message.orEmpty().contains("service manifest index"), failure.message)
        assertArrayEquals(prior, Files.readAllBytes(file))
    }

    @Test
    fun `worker artifact index refuses one byte over its load limit before publication`() {
        val task = metadataPublisher()
        val registrations = fullIndex()
        task.registrations.set(registrations)
        task.publish()
        val file = root.resolve("resources/META-INF/mazewall/portal/worker-artifacts.index")
        val prior = Files.readAllBytes(file)
        assertEquals(4096, prior.size)
        loadFrom("resources") { assertEquals(32, PortalWorkerArtifactCatalog.load(it, root.resolve("cache")).size) }

        task.registrations.set(registrations.dropLast(1) + registrations.last().let { it.copy(workerArtifact = it.workerArtifact + "x") })
        val failure = assertThrows(IllegalArgumentException::class.java) { task.publish() }
        assertTrue(failure.message.orEmpty().contains("worker artifact index"), failure.message)
        assertArrayEquals(prior, Files.readAllBytes(file))
    }

    @Test
    fun `worker artifact keys accepted by Codegen can be loaded at runtime`() {
        val task = metadataPublisher()
        task.registrations.set(listOf(registration("example.v1")))
        task.publish()
        val file = root.resolve("resources/META-INF/mazewall/portal/worker-artifacts.index")
        val prior = Files.readAllBytes(file)
        loadFrom("resources") {
            assertEquals(setOf("example.v1"), PortalWorkerArtifactCatalog.load(it, root.resolve("cache")).keys)
        }

        task.registrations.set(listOf(registration("example..v1")))
        val failure = assertThrows(IllegalArgumentException::class.java) { task.publish() }
        assertTrue(failure.message.orEmpty().contains("unsafe artifact key"), failure.message)
        assertArrayEquals(prior, Files.readAllBytes(file))
    }

    private fun metadataPublisher(): PublishPortalWorkerArtifactMetadataTask {
        val archive = root.resolve("worker.zip")
        ZipOutputStream(Files.newOutputStream(archive)).close()
        val digest = root.resolve("worker.zip.sha256")
        Files.writeString(digest, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(archive))))
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        return project.tasks.register("workerMetadata", PublishPortalWorkerArtifactMetadataTask::class.java).get().apply {
            archiveFile.set(archive.toFile())
            digestFile.set(digest.toFile())
            outputDirectory.set(root.resolve("resources").toFile())
        }
    }

    private fun generator(): GeneratePortalStubsTask {
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        val serviceClasses = SampleGreeter::class.java.protectionDomain.codeSource.location
        return project.tasks.register("generatePortalStubs", GeneratePortalStubsTask::class.java).get().apply {
            generateWorker.set(true)
            classpath.from(File(serviceClasses.toURI()))
            stubOutputDir.set(root.resolve("stubs").toFile())
            dispatcherOutputDir.set(root.resolve("dispatchers").toFile())
            manifestOutputDir.set(root.resolve("manifests").toFile())
            workerResourceDir.set(root.resolve("worker").toFile())
        }
    }

    private fun registration(id: String): PortalServiceRegistration =
        PortalServiceRegistration(
            id,
            SampleGreeter::class.java.name,
            "example.Implementation",
            "group",
            PortalInstanceMode.STATELESS,
            "profile",
            id,
        )

    private fun fullIndex(): List<PortalServiceRegistration> = List(32) { registration(it.toString().padStart(2, '0') + "x".repeat(125)) }

    private fun loadFrom(
        directory: String,
        action: (ClassLoader) -> Unit,
    ) {
        URLClassLoader(arrayOf(root.resolve(directory).toUri().toURL()), null).use(action)
    }
}
