package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.codegen.testapi.KotlinDataDtoService
import dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDtoService
import dev.mazewall.portal.codegen.testapi.MethodIdShadowService
import dev.mazewall.portal.spi.PortalServiceManifestCodec
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.io.path.createDirectories
import kotlin.io.path.readText

@Tag("portal-testkit")
class PortalCodegenBundleFunctionalTest : PortalCodegenFunctionalTestBase() {
    @Test
    fun `registered service publishes identical host and worker manifests`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                KotlinDataDtoService::class.java.name,
                KotlinJvmRecordDtoService::class.java.name,
                MethodIdShadowService::class.java.name,
            ),
            compileGenerated = true,
            registration =
                PortalServiceRegistration(
                    serviceId = "fixture-a",
                    contractName = "fixture.A",
                    implementationName = "fixture.AImpl",
                    isolationGroup = "fixture",
                    instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
                    policyProfile = "restricted",
                    workerArtifact = "fixture.portal-worker.jar",
                ),
        )

        val result = runner("generatePortalStubs").build()
        assertBuilt(result, ":generatePortalStubs")

        val host = projectDir.resolve("build/generated/portal-manifests/META-INF/mazewall/portal/services/fixture-a").readText()
        val worker = projectDir.resolve("build/generated/portal-worker-resources/META-INF/mazewall/portal/services/fixture-a").readText()
        assertEquals(host, worker)
        assertEquals(
            "fixture-a\n",
            projectDir.resolve("build/generated/portal-manifests/META-INF/mazewall/portal/services.index").readText(),
        )
        assertEquals("fixture.AImpl", PortalServiceManifestCodec.decode(host).implementationName)
    }

    @Test
    fun `registered service publishes verified worker bundle metadata for the host`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                KotlinDataDtoService::class.java.name,
                KotlinJvmRecordDtoService::class.java.name,
                MethodIdShadowService::class.java.name,
            ),
            compileGenerated = true,
            registration =
                PortalServiceRegistration(
                    serviceId = "fixture-a",
                    contractName = "fixture.A",
                    implementationName = "fixture.AImpl",
                    isolationGroup = "fixture",
                    instanceMode = PortalInstanceMode.STATELESS,
                    policyProfile = "restricted",
                    workerArtifact = "fixture-worker",
                ),
        )

        val hostOnly = projectDir.resolve("host-only.jar")
        java.util.jar
            .JarOutputStream(
                java.nio.file.Files
                    .newOutputStream(hostOnly),
            ).use { jar ->
                jar.putNextEntry(java.util.jar.JarEntry("host-only-marker.txt"))
                jar.write("must not reach worker".toByteArray())
                jar.closeEntry()
            }
        projectDir.resolve("build.gradle.kts").toFile().appendText("\ndependencies { implementation(files(\"$hostOnly\")) }\n")
        val result = runner("jar", "publishPortalWorkerArtifactMetadata").build()

        assertBuilt(result, ":publishPortalWorkerArtifactMetadata")
        val metadata =
            projectDir.resolve(
                "build/generated/portal-worker-artifacts/META-INF/mazewall/portal/worker-artifacts/fixture-worker",
            )
        assertTrue(metadata.readText().contains("sha256="), metadata.readText())
        assertTrue(metadata.readText().startsWith("format=2\n"), metadata.readText())
        assertFalse(metadata.readText().contains(projectDir.toString()), metadata.readText())
        java.util.zip.ZipFile(projectDir.resolve("build/libs/portal-codegen-fixture-portal-worker.zip").toFile()).use { zip ->
            assertFalse(zip.entries().asSequence().any { it.name.endsWith("host-only.jar") }, "host implementation dependencies must not be inherited by worker bundles")
        }
        assertEquals(
            "fixture-worker\n",
            projectDir
                .resolve(
                    "build/generated/portal-worker-artifacts/META-INF/mazewall/portal/worker-artifacts.index",
                ).readText(),
        )
        val relocated = projectDir.resolve("relocated").createDirectories()
        val privatePermissions = PosixFilePermissions.fromString("rwx------")
        Files.setPosixFilePermissions(projectDir, privatePermissions)
        Files.setPosixFilePermissions(relocated, privatePermissions)
        java.nio.file.Files
            .copy(projectDir.resolve("build/libs/portal-codegen-fixture.jar"), relocated.resolve("host.jar"))
        projectDir.resolve("build").toFile().deleteRecursively()
        java.net.URLClassLoader(arrayOf(relocated.resolve("host.jar").toUri().toURL()), null).use { loader ->
            val artifact = dev.mazewall.portal.spi.PortalWorkerArtifactCatalog
                .load(loader, relocated.resolve("cache"))
                .getValue("fixture-worker")
            val bundle = dev.mazewall.portal.spi.WorkerBundleMaterializer
                .materialize(artifact, relocated.resolve("cache"))
            assertTrue(bundle.classpath.all(java.nio.file.Files::isRegularFile))
            java.util.jar.JarFile(relocated.resolve("host.jar").toFile()).use { jar ->
                assertFalse(jar.entries().asSequence().any { it.name.contains("PortalDispatcher.class") }, "guest dispatchers must remain opaque bundle data")
            }
        }
    }
}
