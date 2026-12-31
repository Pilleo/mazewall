package dev.mazewall.portal.worker

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.net.URLClassLoader
import java.nio.file.Path
import java.util.stream.Stream
import kotlin.io.path.createDirectories
import kotlin.io.path.writeText
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalGeneratedDescriptorTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `descriptor is required before implementation construction`() {
        val builder = PortalDispatcherTable.Builder()
        assertFailsWith<IllegalArgumentException> {
            builder.bootstrapGenerated("${PublishedTableEchoService::class.java.name}=${PublishedTableEchoServiceImpl::class.java.name}", javaClass.classLoader)
        }
    }

    @Test
    fun `worker descriptor selects dispatcher from explicit loader`() {
        val resource = directory.resolve("META-INF/mazewall/portal/${PublishedTableEchoService::class.java.name}")
        java.nio.file.Files
            .createDirectories(resource.parent)
        java.nio.file.Files
            .writeString(resource, PublishedTableEchoServicePortalDispatcher::class.java.name + "\n")
        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val builder = PortalDispatcherTable.Builder()
            builder.bootstrapGenerated("${PublishedTableEchoService::class.java.name}=${PublishedTableEchoServiceImpl::class.java.name}", loader)
            assertContentEquals(
                byteArrayOf(9),
                builder.build().dispatchOrNull(
                    dev.mazewall.portal.wire.PortalMethod
                .Generated(1100),
                    byteArrayOf(9),
                    emptyList(),
                ),
            )
        }
    }

    @Test
    fun `conflicting and oversized descriptors cannot publish handlers`() {
        val service = PublishedTableEchoService::class.java.name
        val resource = directory.resolve("META-INF/mazewall/portal/$service")
        java.nio.file.Files
            .createDirectories(resource.parent)
        java.nio.file.Files
            .writeString(resource, PublishedTableEchoServicePortalDispatcher::class.java.name)
        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            assertFailsWith<IllegalArgumentException> {
                PortalDispatcherTable.Builder().bootstrapGenerated("$service=${PublishedTableEchoServiceImpl::class.java.name};wrong.Dispatcher", loader)
            }
            java.nio.file.Files
                .writeString(resource, "A".repeat(4097))
            assertFailsWith<IllegalArgumentException> {
                PortalDispatcherTable.Builder().bootstrapGenerated("$service=${PublishedTableEchoServiceImpl::class.java.name}", loader)
            }
        }
    }

    @Test
    fun `manifest resolves its generated dispatcher before implementation loading`() {
        val root = directory.resolve("META-INF/mazewall/portal")
        root.resolve("services").createDirectories()
        root.resolve("services.index").writeText("published-echo\n")
        root.resolve("services/published-echo").writeText(echoManifest("sha256:test"))
        root.resolve(PublishedTableEchoService::class.java.name).writeText(PublishedTableEchoServicePortalDispatcher::class.java.name)

        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            assertEquals(
                listOf(
                    "${PublishedTableEchoService::class.java.name}=" +
                        "${PublishedTableEchoServiceImpl::class.java.name};${PublishedTableEchoServicePortalDispatcher::class.java.name}",
                ),
                generatedManifestEntries(loader),
            )
            val builder = PortalDispatcherTable.Builder()
            assertEquals(1, bootstrapWorkerDispatchers(builder, "malformed legacy property", loader))
            assertContentEquals(
                byteArrayOf(9),
                builder.build().dispatchOrNull(
                    dev.mazewall.portal.wire.PortalMethod
                    .Generated(1100),
                        byteArrayOf(9),
                    emptyList(),
                ),
            )
        }
    }

    @Test
    fun `worker rejects a dispatcher from a different schema before creating services`() {
        val root = directory.resolve("META-INF/mazewall/portal")
        root.resolve("services").createDirectories()
        root.resolve("services.index").writeText("published-echo\n")
        root.resolve("services/published-echo").writeText(echoManifest("sha256:different", "missing.Implementation"))
        root.resolve(PublishedTableEchoService::class.java.name).writeText(PublishedTableEchoServicePortalDispatcher::class.java.name)

        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val failure = assertFailsWith<IllegalArgumentException> {
                bootstrapWorkerDispatchers(PortalDispatcherTable.Builder(), null, loader)
            }
            assertTrue(failure.message.orEmpty().contains("schema does not match"), failure.message)
        }
    }

    private fun echoManifest(
        schemaId: String,
        implementationName: String = PublishedTableEchoServiceImpl::class.java.name,
    ): String =
        dev.mazewall.portal.spi.PortalServiceManifestCodec.encode(
            dev.mazewall.portal.PortalServiceManifest(
                serviceId = dev.mazewall.portal.PortalServiceId("published-echo"),
                contractName = PublishedTableEchoService::class.java.name,
                implementationName = implementationName,
                dispatcherName = PublishedTableEchoServicePortalDispatcher::class.java.name,
                schemaId = schemaId,
                isolationGroup = "published",
                instanceMode = dev.mazewall.portal.PortalInstanceMode.STATEFUL_SINGLETON,
                policyProfile = "restricted",
                workerArtifact = "published.portal-worker.jar",
            ),
        )

    @Test
    fun `worker rejects a dispatcher missing PortalGeneratedContract before creating services`() {
        val root = directory.resolve("META-INF/mazewall/portal")
        root.resolve("services").createDirectories()
        root.resolve("services.index").writeText("published-echo\n")
        val manifest =
            dev.mazewall.portal.spi.PortalServiceManifestCodec.encode(
                dev.mazewall.portal.PortalServiceManifest(
                    serviceId = dev.mazewall.portal.PortalServiceId("published-echo"),
                    contractName = PublishedTableEchoService::class.java.name,
                    implementationName = "missing.Implementation",
                    dispatcherName = ClosingCapabilityPortalDispatcher::class.java.name,
                    schemaId = "sha256:test",
                    isolationGroup = "published",
                    instanceMode = dev.mazewall.portal.PortalInstanceMode.STATEFUL_SINGLETON,
                    policyProfile = "restricted",
                    workerArtifact = "published.portal-worker.jar",
                ),
            )
        root.resolve("services/published-echo").writeText(manifest)
        root.resolve(PublishedTableEchoService::class.java.name).writeText(ClosingCapabilityPortalDispatcher::class.java.name)

        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val failure = assertFailsWith<IllegalArgumentException> {
                bootstrapWorkerDispatchers(PortalDispatcherTable.Builder(), null, loader)
            }
            assertTrue(failure.message.orEmpty().contains("missing @PortalGeneratedContract"), failure.message)
        }
    }

    @Test
    fun `worker rejects a callback dispatcher missing 5-arg handle before creating services`() {
        val root = directory.resolve("META-INF/mazewall/portal")
        root.resolve("services").createDirectories()
        root.resolve("services.index").writeText("broken-cb\n")
        val manifest =
            dev.mazewall.portal.spi.PortalServiceManifestCodec.encode(
                dev.mazewall.portal.PortalServiceManifest(
                    serviceId = dev.mazewall.portal.PortalServiceId("broken-cb"),
                    contractName = PublishedTableEchoService::class.java.name,
                    implementationName = "missing.Implementation",
                    dispatcherName = BrokenCallbackShapePortalDispatcher::class.java.name,
                    schemaId = "sha256:broken-callback",
                    isolationGroup = "published",
                    instanceMode = dev.mazewall.portal.PortalInstanceMode.STATELESS,
                    policyProfile = "restricted",
                    workerArtifact = "published.portal-worker.jar",
                ),
            )
        root.resolve("services/broken-cb").writeText(manifest)
        root.resolve(PublishedTableEchoService::class.java.name).writeText(BrokenCallbackShapePortalDispatcher::class.java.name)

        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val failure = assertFailsWith<IllegalArgumentException> {
                bootstrapWorkerDispatchers(PortalDispatcherTable.Builder(), null, loader)
            }
            assertTrue(failure.message.orEmpty().contains("5-arg handle"), failure.message)
        }
    }

    @Test
    fun `worker rejects incompatible manifests in one isolation group before descriptor loading`() {
        val root = directory.resolve("META-INF/mazewall/portal")
        root.resolve("services").createDirectories()
        root.resolve("services.index").writeText("first\nsecond\n")
        root.resolve("services/first").writeText(manifest("first", "one.zip"))
        root.resolve("services/second").writeText(manifest("second", "two.zip"))

        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val failure = assertFailsWith<IllegalArgumentException> { generatedManifestEntries(loader) }
            assertTrue(failure.message!!.contains("incompatible"), failure.message)
        }
    }

    @Test
    fun `verifyGeneratedWorkerConfiguration accepts valid manifest and rejects missing service or mismatched types`() {
        val root = directory.resolve("META-INF/mazewall/portal")
        root.resolve("services").createDirectories()
        root.resolve("services.index").writeText("published-echo\n")
        root.resolve("services/published-echo").writeText(echoManifest("sha256:test"))
        root.resolve(PublishedTableEchoService::class.java.name).writeText(PublishedTableEchoServicePortalDispatcher::class.java.name)

        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            verifyGeneratedWorkerConfiguration(loader, setOf("published-echo"))
            val missing = assertFailsWith<IllegalArgumentException> {
                verifyGeneratedWorkerConfiguration(loader, setOf("missing-svc"))
            }
            assertTrue(missing.message.orEmpty().contains("no generated manifests"))
            val emptyGroup = assertFailsWith<IllegalArgumentException> {
                generatedManifestEntries(loader, group = "other-group")
            }
            assertTrue(emptyGroup.message.orEmpty().contains("required worker group has no generated manifests"))
        }

        // Implementation does not implement contract
        root.resolve("services/published-echo").writeText(echoManifest("sha256:test", implementationName = Any::class.java.name))
        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val failure = assertFailsWith<IllegalArgumentException> {
                verifyGeneratedWorkerConfiguration(loader, setOf("published-echo"))
            }
            assertTrue(failure.message.orEmpty().contains("does not implement"))
        }

        // Missing implementation class wraps ClassNotFoundException
        root.resolve("services/published-echo").writeText(echoManifest("sha256:test", implementationName = "missing.Implementation"))
        URLClassLoader(arrayOf(directory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val failure = assertFailsWith<IllegalArgumentException> {
                verifyGeneratedWorkerConfiguration(loader, setOf("published-echo"))
            }
            assertTrue(failure.message.orEmpty().contains("worker configuration:"))
        }
    }

    @Test
    fun `duplicate dispatcher descriptors across classpath roots are rejected`() {
        val firstDir = directory.resolve("root1")
        val secondDir = directory.resolve("root2")
        val service = PublishedTableEchoService::class.java.name
        listOf(firstDir, secondDir).forEach { base ->
            val meta = base.resolve("META-INF/mazewall/portal")
            meta.createDirectories()
            meta.resolve(service).writeText(PublishedTableEchoServicePortalDispatcher::class.java.name)
        }
        val firstMeta = firstDir.resolve("META-INF/mazewall/portal")
        firstMeta.resolve("services").createDirectories()
        firstMeta.resolve("services.index").writeText("published-echo\n")
        firstMeta.resolve("services/published-echo").writeText(echoManifest("sha256:test"))

        URLClassLoader(arrayOf(firstDir.toUri().toURL(), secondDir.toUri().toURL()), javaClass.classLoader).use { loader ->
            val failure = assertFailsWith<IllegalArgumentException> {
                generatedManifestEntries(loader)
            }
            assertTrue(failure.message.orEmpty().contains("exactly one generated dispatcher descriptor"))
        }
    }

    @ParameterizedTest(name = "bootstrapGenerated handles empty or blank raw input ({0})")
    @MethodSource("blankLegacyEntries")
    fun `bootstrapGenerated returns zero for null or blank legacy entries`(
        label: String,
        raw: String?,
    ) {
        assertEquals(0, PortalDispatcherTable.Builder().bootstrapGenerated(raw, javaClass.classLoader), label)
    }

    @ParameterizedTest(name = "bootstrapGenerated rejects malformed legacy entry ({0})")
    @MethodSource("malformedLegacyEntries")
    fun `bootstrapGenerated rejects malformed legacy entries`(
        label: String,
        raw: String,
    ) {
        assertFailsWith<IllegalArgumentException>(label) {
            PortalDispatcherTable.Builder().bootstrapGenerated(raw, javaClass.classLoader)
        }
    }

    private fun manifest(
        serviceId: String,
        workerArtifact: String,
    ): String =
        dev.mazewall.portal.spi.PortalServiceManifestCodec.encode(
            dev.mazewall.portal.PortalServiceManifest(
                serviceId = dev.mazewall.portal.PortalServiceId(serviceId),
                contractName = "fixture.$serviceId.Contract",
                implementationName = "fixture.$serviceId.Implementation",
                dispatcherName = "fixture.$serviceId.Dispatcher",
                schemaId = "schema",
                isolationGroup = "same-group",
                instanceMode = dev.mazewall.portal.PortalInstanceMode.STATEFUL_SINGLETON,
                policyProfile = "restricted",
                workerArtifact = workerArtifact,
            ),
        )

    private companion object {
        @JvmStatic
        fun blankLegacyEntries(): Stream<Arguments> =
            Stream.of(
                Arguments.of("null", null),
                Arguments.of("empty", ""),
                Arguments.of("whitespace", "   "),
            )

        @JvmStatic
        fun malformedLegacyEntries(): Stream<Arguments> =
            Stream.of(
                Arguments.of("missing-equals", "no.equals.here"),
                Arguments.of("invalid-service-name", "bad-name=Impl"),
            )
    }
}
