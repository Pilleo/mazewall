package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.spi.PortalServiceManifestCatalog
import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.spi.PortalWorkerArtifactCatalog
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.createDirectories
import kotlin.io.path.writeText

class PortalServiceManifestTest {
    @TempDir
    lateinit var temporaryDir: Path

    @Test
    fun `artifact indexes bound encoded bytes before collecting or sorting more keys`() {
        val boundary = "é".repeat(2047) + "a"
        assertEquals(boundary + "\n", PortalWorkerArtifactCatalog.encodeIndex(listOf(boundary)))
        val oversized = object : AbstractCollection<String>() {
            override val size: Int = 2

            override fun iterator(): Iterator<String> =
                sequence {
                    yield(boundary + "a")
                    error("an oversized index must not consume further entries")
                }.iterator()
        }
        val failure = assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerArtifactCatalog.encodeIndex(oversized)
        }
        assertTrue(failure.message.orEmpty().contains("exceeds 4096 bytes"), failure.message)
    }

    @Test
    fun `catalog index encoders reject duplicate keys and invalid service IDs`() {
        assertEquals("a\nz\n", PortalServiceManifestCatalog.encodeIndex(listOf("z", "a")))
        assertEquals("a\nz\n", PortalWorkerArtifactCatalog.encodeIndex(listOf("z", "a")))
        assertThrows(IllegalArgumentException::class.java) {
            PortalServiceManifestCatalog.encodeIndex(listOf("bad service"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalServiceManifestCatalog.encodeIndex(listOf("twice", "twice"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerArtifactCatalog.encodeIndex(listOf("twice", "twice"))
        }
    }

    @Test
    fun `manifest retains worker names as metadata`() {
        val manifest =
            PortalServiceManifest(
                serviceId = PortalServiceId("pdf-parser"),
                contractName = "example.DocumentParser",
                implementationName = "example.PdfDocumentParser",
                dispatcherName = "example.DocumentParserPortalDispatcher",
                schemaId = "sha256:abc123",
                isolationGroup = "document-processing",
                instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
                policyProfile = "restricted-parser",
                workerArtifact = "document-parser.portal-worker.jar",
            )

        assertEquals("example.PdfDocumentParser", manifest.implementationName)
        assertEquals("document-processing", manifest.isolationGroup)
    }

    @Test
    fun `manifest rejects unsafe or incomplete bindings`() {
        assertThrows(IllegalArgumentException::class.java) {
            PortalServiceManifest(
                serviceId = PortalServiceId("pdf-parser"),
                contractName = "example.DocumentParser",
                implementationName = "example.DocumentParser",
                dispatcherName = "example.DocumentParserPortalDispatcher",
                schemaId = "sha256:abc123",
                isolationGroup = "document-processing",
                instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
                policyProfile = "restricted-parser",
                workerArtifact = "document-parser.portal-worker.jar",
            )
        }
        assertThrows(IllegalArgumentException::class.java) { PortalServiceId(" ") }
    }

    @Test
    fun `manifest resource round trips deterministically`() {
        val manifest = sampleManifest()

        val encoded = PortalServiceManifestCodec.encode(manifest)

        assertEquals(manifest, PortalServiceManifestCodec.decode(encoded))
        assertTrue(encoded.startsWith("format=1\n"), encoded)
    }

    @Test
    fun `manifest resource rejects duplicate or unknown keys`() {
        val encoded = PortalServiceManifestCodec.encode(sampleManifest())

        val duplicate = encoded + "serviceId=another-service\n"
        val unknown = encoded + "unexpected=value\n"

        assertTrue(
            assertThrows(IllegalArgumentException::class.java) {
                PortalServiceManifestCodec.decode(duplicate)
            }.message!!.contains("duplicate"),
        )
        assertTrue(
            assertThrows(IllegalArgumentException::class.java) {
                PortalServiceManifestCodec.decode(unknown)
            }.message!!.contains("unknown"),
        )
    }

    @Test
    fun `catalog loads only manifests listed by its index`() {
        val resources = temporaryDir.resolve("META-INF/mazewall/portal/services").createDirectories()
        resources.resolve("pdf-parser").writeText(PortalServiceManifestCodec.encode(sampleManifest()))
        resources.resolveSibling("services.index").writeText("pdf-parser\n")

        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            val manifests = PortalServiceManifestCatalog.load(loader)

            assertEquals(listOf(sampleManifest()), manifests)
        }
    }

    @Test
    fun `catalog preserves valid Unicode and rejects malformed UTF-8 in the same manifest field`() {
        val resources = temporaryDir.resolve("META-INF/mazewall/portal/services").createDirectories()
        val manifest = sampleManifest().copy(isolationGroup = "café")
        val file = resources.resolve("pdf-parser")
        file.writeText(PortalServiceManifestCodec.encode(manifest))
        resources.resolveSibling("services.index").writeText("pdf-parser\n")

        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            assertEquals(listOf(manifest), PortalServiceManifestCatalog.load(loader))
            val malformed = PortalServiceManifestCodec
                .encode(manifest)
                .replace("café", "caf\u0000")
                .encodeToByteArray()
            malformed[malformed.indexOf(0)] = 0xff.toByte()
            Files.write(file, malformed)

            val failure = assertThrows(IllegalArgumentException::class.java) { PortalServiceManifestCatalog.load(loader) }
            assertTrue(failure.message.orEmpty().contains("UTF-8"), failure.message)
            assertTrue(failure.message.orEmpty().contains("pdf-parser"), failure.message)
        }
    }

    @Test
    fun `worker artifact catalog refuses malformed UTF-8 before resolving index entries`() {
        val root = temporaryDir.resolve("META-INF/mazewall/portal").createDirectories()
        Files.write(root.resolve("worker-artifacts.index"), byteArrayOf(0xff.toByte(), '\n'.code.toByte()))

        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            val failure = assertThrows(IllegalArgumentException::class.java) {
                PortalWorkerArtifactCatalog.load(loader, temporaryDir.resolve("cache"))
            }
            assertTrue(failure.message.orEmpty().contains("UTF-8"), failure.message)
            assertTrue(failure.message.orEmpty().contains("worker-artifacts.index"), failure.message)
        }
    }

    @Test
    fun `catalog rejects an index that names a different manifest`() {
        val resources = temporaryDir.resolve("META-INF/mazewall/portal/services").createDirectories()
        resources.resolve("fixture-a").writeText(PortalServiceManifestCodec.encode(sampleManifest()))
        resources.resolveSibling("services.index").writeText("another-service\n")

        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            val failure = assertThrows(IllegalArgumentException::class.java) { PortalServiceManifestCatalog.load(loader) }
            assertTrue(failure.message!!.contains("another-service"), failure.message)
        }
    }

    @Test
    fun `worker artifact catalog supplies runtime configuration`() {
        val content = "opaque worker resource"
        val digest = java.security.MessageDigest
            .getInstance("SHA-256")
            .digest(content.toByteArray())
            .joinToString("") { "%02x".format(it) }
        val name = "META-INF/mazewall/portal/worker-bundles/$digest.zip"
        val artifact = temporaryDir.resolve(name)
        artifact.parent.createDirectories()
        artifact.writeText(content)
        val artifactResources = temporaryDir.resolve("META-INF/mazewall/portal/worker-artifacts").createDirectories()
        artifactResources.resolve("fixture-worker").writeText(
            PortalWorkerArtifactCatalog.encodeResource(name, digest),
        )
        artifactResources.resolveSibling("worker-artifacts.index").writeText("fixture-worker\n")

        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            val loaded = PortalWorkerArtifactCatalog.load(loader, temporaryDir.resolve("cache")).getValue("fixture-worker")
            assertEquals(digest, loaded.sha256)
            assertEquals(
                content,
                java.nio.file.Files
                .readString(loaded.path),
            )
        }
    }

    @Test
    fun `worker artifact catalog preflights every indexed record before writing the cache`() {
        val content = "opaque worker resource"
        val hash = java.security.MessageDigest
            .getInstance("SHA-256")
            .digest(content.toByteArray())
        val digest = java.util.HexFormat
            .of()
            .formatHex(hash)
        val name = "META-INF/mazewall/portal/worker-bundles/$digest.zip"
        val artifact = temporaryDir.resolve(name)
        artifact.parent.createDirectories()
        artifact.writeText(content)
        val artifactResources = temporaryDir.resolve("META-INF/mazewall/portal/worker-artifacts").createDirectories()
        val record = PortalWorkerArtifactCatalog.encodeResource(name, digest)
        artifactResources.resolve("a-valid").writeText(record)
        artifactResources.resolveSibling("worker-artifacts.index").writeText("a-valid\nz-missing\n")
        val cache = temporaryDir.resolve("cache")

        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            val failure = assertThrows(IllegalArgumentException::class.java) { PortalWorkerArtifactCatalog.load(loader, cache) }
            assertTrue(failure.message.orEmpty().contains("z-missing"), failure.message)
            assertTrue(Files.notExists(cache), "the first record must not create cache entries before catalog preflight")
        }

        artifactResources.resolve("z-missing").writeText(record)
        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            val artifacts = PortalWorkerArtifactCatalog.load(loader, cache)
            assertEquals(setOf("a-valid", "z-missing"), artifacts.keys)
            val loaded = artifacts.getValue("a-valid")
            assertEquals(loaded, artifacts.getValue("z-missing"))
            assertEquals(digest, loaded.sha256)
            assertEquals(
                content,
                java.nio.file.Files
                .readString(loaded.path),
            )
        }
    }

    @Test
    fun `runtime configuration discovers generated manifest and worker artifact together`() {
        val content = "opaque worker resource"
        val digest = java.security.MessageDigest
            .getInstance("SHA-256")
            .digest(content.toByteArray())
            .joinToString("") { "%02x".format(it) }
        val name = "META-INF/mazewall/portal/worker-bundles/$digest.zip"
        val artifact = temporaryDir.resolve(name)
        artifact.parent.createDirectories()
        artifact.writeText(content)
        val serviceResources = temporaryDir.resolve("META-INF/mazewall/portal/services").createDirectories()
        serviceResources.resolve("pdf-parser").writeText(PortalServiceManifestCodec.encode(sampleManifest()))
        serviceResources.resolveSibling("services.index").writeText("pdf-parser\n")
        val artifactResources = temporaryDir.resolve("META-INF/mazewall/portal/worker-artifacts").createDirectories()
        artifactResources.resolve("document-parser.portal-worker.jar").writeText(
            PortalWorkerArtifactCatalog.encodeResource(name, digest),
        )
        artifactResources.resolveSibling("worker-artifacts.index").writeText("document-parser.portal-worker.jar\n")

        URLClassLoader(arrayOf(temporaryDir.toUri().toURL()), null).use { loader ->
            val cache = temporaryDir.resolve("cache")
            val config = PortalRuntimeConfig.load(loader, workerBundleCache = cache)

            assertEquals(listOf(sampleManifest()), config.manifests)
            val loaded = config.workerArtifacts.getValue("document-parser.portal-worker.jar")
            assertEquals(digest, loaded.sha256)
            assertEquals(
                content,
                java.nio.file.Files
                .readString(loaded.path),
            )
            val override = mapOf("document-parser.portal-worker.jar" to loaded)
            val overridden = PortalRuntimeConfig.load(loader, override, cache)
            assertEquals(override, overridden.workerArtifacts)
            val mismatch = assertThrows(IllegalArgumentException::class.java) {
                PortalRuntimeConfig.load(loader, mapOf("document-parser.portal-worker.jar" to loaded.copy(path = artifact)), cache)
            }
            assertTrue(mismatch.message.orEmpty().contains("differs from generated metadata"), mismatch.message)

            val conflicting = sampleManifest().copy(serviceId = PortalServiceId("second"), workerArtifact = "different-artifact")
            serviceResources.resolve("second").writeText(PortalServiceManifestCodec.encode(conflicting))
            serviceResources.resolveSibling("services.index").writeText("pdf-parser\nsecond\n")

            val untouchedCache = temporaryDir.resolve("unused-cache")
            val failure = assertThrows(IllegalArgumentException::class.java) {
                PortalRuntimeConfig.load(loader, workerBundleCache = untouchedCache)
            }
            assertTrue(failure.message.orEmpty().contains("incompatible worker artifact"), failure.message)
            assertFalse(Files.exists(untouchedCache))
        }
    }

    @Test
    fun `worker artifact catalog rejects resource traversal`() {
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalWorkerArtifactCatalog.encodeResource("META-INF/mazewall/portal/worker-bundles/../worker.zip", "ab".repeat(32))
            }

        assertTrue(failure.message!!.contains("bundle root"), failure.message)
    }

    private fun sampleManifest(): PortalServiceManifest =
        PortalServiceManifest(
            serviceId = PortalServiceId("pdf-parser"),
            contractName = "example.DocumentParser",
            implementationName = "example.PdfDocumentParser",
            dispatcherName = "example.DocumentParserPortalDispatcher",
            schemaId = "sha256:abc123",
            isolationGroup = "document-processing",
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            policyProfile = "restricted-parser",
            workerArtifact = "document-parser.portal-worker.jar",
        )
}
