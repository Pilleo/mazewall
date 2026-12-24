package io.mazewall.portal.codegen

import io.mazewall.portal.PortalInstanceMode
import io.mazewall.portal.PortalServiceId
import io.mazewall.portal.PortalServiceManifest
import io.mazewall.portal.codegen.testapi.SampleFd
import io.mazewall.portal.codegen.testapi.SampleGreeter
import io.mazewall.portal.spi.PortalServiceManifestCodec
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.nio.file.Files
import java.nio.file.Path
import java.util.stream.Stream
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalGroupCatalogTest {
    @TempDir
    lateinit var tempDir: Path

    @ParameterizedTest(name = "rejects invalid package name ({0})")
    @MethodSource("invalidPackages")
    fun `rejects invalid package names`(
        label: String,
        packageName: String,
    ) {
        assertFailsWith<IllegalArgumentException>(label) {
            PortalGroupCatalog(packageName)
        }
    }

    @Test
    fun `writes typed PortalGroups object for multiple isolation groups and services`() {
        val manifestsDir = tempDir.resolve("manifests")
        val outputDir = tempDir.resolve("out")
        writeManifests(
            manifestsDir,
            listOf(
                manifest("greeter-svc", SampleGreeter::class.java.name, "alpha-one"),
                manifest("fd-svc", SampleFd::class.java.name, "beta"),
            ),
        )

        PortalGroupCatalog("com.example.generated").write(
            output = outputDir,
            localManifests = manifestsDir,
            dependencies = emptySet(),
            contractLoader = javaClass.classLoader,
        )

        val generated = Files.readString(outputDir.resolve("com/example/generated/PortalGroups.kt"))
        assertTrue(generated.contains("public object PortalGroups"), generated)
        assertTrue(generated.contains("public class Group_ALPHA_ONE"), generated)
        assertTrue(generated.contains("public class Group_BETA"), generated)
        assertTrue(generated.contains("GROUP_ALPHA_ONE"), generated)
        assertTrue(generated.contains("GROUP_BETA"), generated)
        assertTrue(generated.contains("SERVICE_GREETER_SVC"), generated)
        assertTrue(generated.contains("SERVICE_FD_SVC"), generated)
        assertTrue(generated.contains("@JvmField"), generated)
    }

    @ParameterizedTest(name = "rejects colliding identifiers ({0})")
    @MethodSource("collidingCases")
    fun `rejects colliding isolation group or service identifiers`(
        label: String,
        manifests: List<PortalServiceManifest>,
    ) {
        val manifestsDir = tempDir.resolve("collide-$label")
        val outputDir = tempDir.resolve("out-$label")
        writeManifests(manifestsDir, manifests)

        val failure = assertFailsWith<IllegalArgumentException>(label) {
            PortalGroupCatalog("com.example.generated").write(
                output = outputDir,
                localManifests = manifestsDir,
                dependencies = emptySet(),
                contractLoader = javaClass.classLoader,
            )
        }
        assertTrue(failure.message.orEmpty().contains("collide"), failure.message)
    }

    private fun writeManifests(
        root: Path,
        manifests: List<PortalServiceManifest>,
    ) {
        val servicesDir = root.resolve("META-INF/mazewall/portal/services")
        Files.createDirectories(servicesDir)
        Files.writeString(
            root.resolve("META-INF/mazewall/portal/services.index"),
            manifests.joinToString("\n", postfix = "\n") { it.serviceId.value },
        )
        manifests.forEach { manifest ->
            Files.writeString(servicesDir.resolve(manifest.serviceId.value), PortalServiceManifestCodec.encode(manifest))
        }
    }

    private companion object {
        fun manifest(
            serviceId: String,
            contractName: String,
            group: String,
        ): PortalServiceManifest =
            PortalServiceManifest(
                serviceId = PortalServiceId(serviceId),
                contractName = contractName,
                implementationName = "$contractName.Impl",
                dispatcherName = "$contractName.Dispatcher",
                schemaId = "sha256:test",
                isolationGroup = group,
                instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
                policyProfile = "restricted",
                workerArtifact = "worker.jar",
            )

        @JvmStatic
        fun invalidPackages(): Stream<Arguments> =
            Stream.of(
                Arguments.of("empty", ""),
                Arguments.of("leading-digit", "123.bad"),
                Arguments.of("double-dot", "a..b"),
                Arguments.of("whitespace", "foo bar"),
                Arguments.of("keyword", "class.invalid"),
            )

        @JvmStatic
        fun collidingCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(
                    "group-collision",
                    listOf(
                        manifest("svc-one", SampleGreeter::class.java.name, "alpha-1"),
                        manifest("svc-two", SampleFd::class.java.name, "alpha_1"),
                    ),
                ),
                Arguments.of(
                    "service-collision",
                    listOf(
                        manifest("svc-a", SampleGreeter::class.java.name, "group-a"),
                        manifest("svc_a", SampleFd::class.java.name, "group-b"),
                    ),
                ),
            )
    }
}
