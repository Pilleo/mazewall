package io.mazewall.portal.codegen

import io.mazewall.portal.PortalWorkerArtifact
import io.mazewall.portal.WorkerBundleMaterializer
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.readText
import kotlin.io.path.writeText

class PortalConventionsFunctionalTest {
    @TempDir
    lateinit var projectDir: Path

    @Test
    fun `single project convention compiles and packages isolated roles`() {
        writeFixture()
        val built = runner("build", "portalCheck", "portalDescribe").build()
        assertTrue(built.output.contains("service=digest"), built.output)
        assertTrue(built.output.contains("method=digest id="), built.output)
        assertTrue(built.output.contains("return.value"), built.output)
        assertTrue(built.output.contains("runtimeLimits=unresolved"), built.output)
        val repeated = runner("build", "portalCheck", "portalDescribe").build()
        assertTrue(repeated.output.contains("Reusing configuration cache"), repeated.output)
        assertEquals(TaskOutcome.UP_TO_DATE, repeated.task(":portalWorkerBundle")?.outcome, repeated.output)
        ZipFile(projectDir.resolve("build/libs/consumer.jar").toFile()).use { host ->
            assertTrue(host.getEntry("fixture/DigestPortalStub.class") != null)
            assertTrue(host.getEntry("fixture/DigestWorker.class") == null)
        }
        ZipFile(projectDir.resolve("build/libs/consumer-portal-worker.zip").toFile()).use { worker ->
            val names = worker
                .entries()
                .asSequence()
                .map { it.name }
                .toList()
            assertTrue(names.any { it.endsWith("-consumer-portal-api.jar") }, names.toString())
            assertTrue(names.none { it.endsWith("-enforcer.jar") }, names.toString())
        }
        write(
            "src/portalWorker/java/fixture/DigestWorker.java",
            "package fixture; public final class DigestWorker implements Digest {}",
        )
        val failed = runner("build").buildAndFail()
        assertEquals(TaskOutcome.FAILED, failed.task(":compilePortalWorkerJava")?.outcome, failed.output)
    }

    @Test
    fun `manual registrations and named services reject mixed configuration`() {
        writeFixture("""portalCodegen.workerSourceSet.set("differentWorker")""")
        val failed = runner("portalCheck").buildAndFail()
        assertTrue(failed.output.contains("cannot be combined with"), failed.output)
    }

    @Test
    fun `Kotlin source sets build identically after relocation and remove deleted bindings`() {
        val root = projectDir
        val archives = listOf("first", "relocated").map { directory ->
            projectDir = root.resolve(directory).createDirectories()
            writeKotlinFixture(withService = true)
            val built = runner("build", "portalDescribe").build()
            assertTrue(built.output.contains("group=explicit-group"), built.output)
            Files.readAllBytes(projectDir.resolve("build/libs/consumer-portal-worker.zip"))
        }
        assertTrue(archives.first().contentEquals(archives.last()))

        writeKotlinFixture(withService = false)
        val result = runner("build", "portalDescribe").build()
        assertFalse(result.output.contains("service=digest"), result.output)
        assertFalse(projectDir.resolve("build/generated/portal-manifests/META-INF/mazewall/portal/services/digest").exists())
        assertFalse(projectDir.resolve("build/generated/portal-dispatchers/fixture/DigestPortalDispatcher.kt").exists())
    }

    @Test
    fun `portalCheck publishes the exact bundle entry limit and rejects an excess entry`() {
        writeFixture(
            """
            afterEvaluate {
                tasks.named<io.mazewall.portal.codegen.PortalWorkerBundleTask>("portalWorkerBundle") {
                    workerJars.from(fileTree("bundle-inputs"))
                }
            }
            """.trimIndent(),
        )
        val inputs = projectDir.resolve("bundle-inputs").createDirectories()
        val bundle = projectDir.resolve("build/libs/consumer-portal-worker.zip")
        runner("portalWorkerBundle").build()
        val dependencyCount = ZipFile(bundle.toFile()).use { it.size() }
        val fillerCount = 256 - dependencyCount
        for (index in 1..fillerCount) {
            writeJar(inputs, index)
        }
        runner("portalCheck").build()
        val digest = bundle.resolveSibling("${bundle.fileName}.sha256").readText().trim()
        val materialized = WorkerBundleMaterializer.materialize(PortalWorkerArtifact(bundle, digest), projectDir.resolve("cache"))
        assertEquals(256, materialized.classpath.size)

        writeJar(inputs, fillerCount + 1)
        val failed = runner("portalCheck").buildAndFail()
        assertTrue(failed.output.contains("worker bundle contains more than 256 entries"), failed.output)
        assertEquals(digest, bundle.resolveSibling("${bundle.fileName}.sha256").readText().trim())
    }

    private fun writeJar(
        inputs: Path,
        index: Int,
    ) {
        JarOutputStream(Files.newOutputStream(inputs.resolve("library-$index.jar"))).use { jar ->
            jar.putNextEntry(JarEntry("identity"))
            jar.write(index.toString().encodeToByteArray())
            jar.closeEntry()
        }
    }

    private fun writeFixture(extra: String = "") {
        write("settings.gradle.kts", """rootProject.name = "consumer"""".trimIndent())
        val runtime = System.getProperty("portal.codegen.portalJar")
        val platform = System.getProperty("portal.codegen.platformJar")
        val hostOnly = System.getProperty("portal.codegen.enforcerJar")
        write(
            "build.gradle.kts",
            """
            plugins {
                java
                id("io.mazewall.portal.codegen")
            }
            repositories { mavenCentral() }
            portalCodegen {
                services {
                    register("digest") {
                        contractName.set("fixture.Digest")
                        implementationName.set("fixture.DigestWorker")
                        instanceMode.set(io.mazewall.portal.PortalInstanceMode.STATELESS)
                        policyProfile.set("portal-compute")
                    }
                }
            }
            dependencies {
                add("portalApiImplementation", files("$runtime", "$platform"))
                implementation(files("$hostOnly"))
            }
            $extra
            """.trimIndent(),
        )
        write("src/portalApi/java/fixture/Digest.java", "package fixture; public interface Digest { Result digest(byte[] input); }")
        write("src/portalApi/java/fixture/Result.java", "package fixture; public record Result(int value) {}")
        write(
            "src/portalWorker/java/fixture/DigestWorker.java",
            "package fixture; public final class DigestWorker implements Digest { " +
                "public Result digest(byte[] input) { return new Result(input.length); } }",
        )
    }

    private fun writeKotlinFixture(withService: Boolean) {
        write("settings.gradle.kts", """rootProject.name = "consumer"""")
        val runtime = System.getProperty("portal.codegen.portalJar")
        val platform = System.getProperty("portal.codegen.platformJar")
        val service =
            if (withService) {
                """
                portalCodegen.services.register("digest") {
                    contractName.set("fixture.Digest")
                    implementationName.set("fixture.DigestWorker")
                    instanceMode.set(io.mazewall.portal.PortalInstanceMode.STATELESS)
                    policyProfile.set("portal-compute")
                    isolationGroup.set("explicit-group")
                }
                """.trimIndent()
            } else {
                "portalCodegen.services { }"
            }
        write(
            "build.gradle.kts",
            """
            plugins {
                id("org.jetbrains.kotlin.jvm")
                id("io.mazewall.portal.codegen")
            }
            repositories { mavenCentral() }
            $service
            dependencies {
                add("portalApiImplementation", files("$runtime", "$platform"))
            }
            """.trimIndent(),
        )
        write("src/portalApi/kotlin/fixture/Digest.kt", "package fixture; interface Digest { fun digest(input: ByteArray): Int }")
        write(
            "src/portalWorker/kotlin/fixture/DigestWorker.kt",
            "package fixture; class DigestWorker : Digest { override fun digest(input: ByteArray): Int = input.size }",
        )
        write("src/main/kotlin/fixture/App.kt", "package fixture; fun digest(service: Digest): Int = service.digest(byteArrayOf(1))")
    }

    private fun write(
        relative: String,
        contents: String,
    ) {
        val path = projectDir.resolve(relative)
        path.parent.createDirectories()
        path.writeText(contents)
    }

    private fun runner(vararg tasks: String): GradleRunner =
        GradleRunner
            .create()
            .withProjectDir(projectDir.toFile())
            .withPluginClasspath()
            .withArguments(*tasks, "--configuration-cache", "--offline", "--max-workers=1", "--stacktrace")
}
