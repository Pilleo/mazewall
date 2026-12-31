@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.Portals
import dev.mazewall.portal.spi.PortalNativeImageElfCheck
import dev.mazewall.portal.spi.PosixPathTrust
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Locale
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.readText
import kotlin.io.path.writeText

@Tag("portal-testkit")
class PortalNativeWorkerFunctionalTest {
    @TempDir
    lateinit var projectDir: Path

    @Test
    fun `pure Kotlin nativeWorkers generates and compiles zero-reflection entrypoint with zero kapt and configuration cache`() {
        writePureKotlinNativeFixture()

        val first = runner("generatePortalNativeWorkers", "compilePortalNativeWorkersJava", "check").build()
        assertEquals(TaskOutcome.SUCCESS, first.task(":generatePortalNativeWorkers")?.outcome, first.output)
        assertEquals(TaskOutcome.SUCCESS, first.task(":compilePortalNativeWorkersJava")?.outcome, first.output)

        val generatedSource =
            projectDir.resolve("build/generated/portal-native-workers/fixture/MathServiceNativeWorkerMain.java")
        assertTrue(generatedSource.exists(), "Expected generated source at $generatedSource")
        val content = generatedSource.readText()
        assertTrue("public static final java.lang.String SCHEMA_FINGERPRINT = \"sha256:" in content, content)
        assertTrue("dev.mazewall.portal.worker.PortalNativeWorker.run(" in content, content)
        for (forbidden in listOf("Class.forName", "getMethod", "enumConstants", "enumValue(", "MethodHandles")) {
            assertFalse(forbidden in content, "Generated Java must not contain reflection token '$forbidden'")
        }
        val compiledClass =
            projectDir.resolve("build/classes/java/portal-native-workers/fixture/MathServiceNativeWorkerMain.class")
        assertTrue(compiledClass.exists(), "Expected compiled Path A entrypoint at $compiledClass")

        val repeated = runner("generatePortalNativeWorkers", "compilePortalNativeWorkersJava", "check").build()
        assertTrue("Reusing configuration cache" in repeated.output, repeated.output)
        assertEquals(TaskOutcome.UP_TO_DATE, repeated.task(":generatePortalNativeWorkers")?.outcome, repeated.output)
        assertEquals(TaskOutcome.UP_TO_DATE, repeated.task(":compilePortalNativeWorkersJava")?.outcome, repeated.output)
    }

    @Test
    fun `nativeWorkers fails closed on PortalHandle contract during Gradle build`() {
        writePureKotlinNativeFixture(
            contractClass = "fixture.BadHandleService",
            implementationClass = "fixture.BadHandleServiceImpl",
        )
        write(
            "src/main/java/fixture/SessionHandle.java",
            """
            package fixture;
            @dev.mazewall.portal.PortalHandle
            public interface SessionHandle extends AutoCloseable {
                String ping();
            }
            """.trimIndent() + "\n",
        )
        write(
            "src/main/java/fixture/BadHandleService.java",
            """
            package fixture;
            public interface BadHandleService {
                SessionHandle open();
            }
            """.trimIndent() + "\n",
        )
        write(
            "src/main/java/fixture/BadHandleServiceImpl.java",
            """
            package fixture;
            public final class BadHandleServiceImpl implements BadHandleService {
                public BadHandleServiceImpl() {}
                @Override public SessionHandle open() {
                    return new SessionHandle() {
                        @Override public String ping() { return "pong"; }
                        @Override public void close() {}
                    };
                }
            }
            """.trimIndent() + "\n",
        )
        val failed = runner("generatePortalNativeWorkers").buildAndFail()
        assertEquals(TaskOutcome.FAILED, failed.task(":generatePortalNativeWorkers")?.outcome, failed.output)
        assertTrue("@PortalHandle" in failed.output, failed.output)
    }

    @Test
    @Timeout(value = 6, unit = TimeUnit.MINUTES)
    fun `buildPortalNativeWorker compiles real GraalVM native binary with 0500 permissions, ELF64 attestation, and trusted sha256`() {
        val isLinux = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")
        assumeTrue(isLinux, "Path A ELF64 native-image build requires Linux")
        val nativeImageBin = findGraalNativeImageExecutable()
        assumeTrue(nativeImageBin != null, "GraalVM native-image not available; skipping live Path A Gradle build test")
        val gccBin = findExecutableOnPath("gcc")
        assumeTrue(gccBin != null, "gcc not available; skipping live Path A Gradle build test")

        Files.setPosixFilePermissions(projectDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        writePureKotlinNativeFixture(nativeImageExecutable = nativeImageBin)

        val result = runner("buildPortalNativeWorkerMath").build()
        assertEquals(TaskOutcome.SUCCESS, result.task(":buildPortalNativeWorkerMath")?.outcome, result.output)

        val binary = projectDir.resolve("build/native/portal-workers/math-worker")
        val sidecar = projectDir.resolve("build/native/portal-workers/math-worker.sha256")
        assertTrue(Files.isRegularFile(binary), "Missing native worker binary: $binary")
        assertTrue(Files.isRegularFile(sidecar), "Missing native worker digest sidecar: $sidecar")
        assertEquals("r-x------", PosixFilePermissions.toString(Files.getPosixFilePermissions(binary)))
        assertEquals("r--------", PosixFilePermissions.toString(Files.getPosixFilePermissions(sidecar)))

        // Build-time ELF64 attestation and runtime PortalNativeImageSpec.fromDigestFile compatibility.
        val elf = PortalNativeImageElfCheck.verifyBinaryElf(binary)
        assertTrue(elf.needed.isNotEmpty(), "Expected standard glibc DT_NEEDED entries")
        val spec = PortalNativeImageSpec.fromDigestFile(binary)
        assertEquals(binary.toAbsolutePath().normalize(), spec.binaryPath)
        assertEquals(64, spec.normalizedSha256.length)

        // Launch the Gradle-built Path A native binary live via Portals.isolate under ProcAccess.NONE + W^X.
        val kotlinClassesDir = projectDir.resolve("build/classes/kotlin/main")
        URLClassLoader(arrayOf(kotlinClassesDir.toUri().toURL()), javaClass.classLoader).use { loader ->
            val contractClass = loader.loadClass("fixture.MathService")
            val config =
                PortalIsolateConfig
                    .builder()
                    .limits(PortalRuntimeLimits(workers = 1))
                    .nativeImage(spec)
                    .build()
            Portals.isolate(contractClass, config).use { portal ->
                assertTrue(portal.warmUp().workerPids.isNotEmpty())
                val svc = portal.service
                val add = contractClass.getMethod("add", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
                assertEquals(42, add.invoke(svc, 17, 25))
                val version = contractClass.getMethod("version")
                assertEquals("v5-kotlin-native", version.invoke(svc))
            }
        }

        // Second invocation reuses configuration cache and stays UP_TO_DATE.
        val repeated = runner("buildPortalNativeWorkerMath").build()
        assertTrue("Reusing configuration cache" in repeated.output, repeated.output)
        assertEquals(TaskOutcome.UP_TO_DATE, repeated.task(":buildPortalNativeWorkerMath")?.outcome, repeated.output)
    }

    @Test
    fun `nativeWorkers supports pre-existing entrypointClassName without codegen and rejects half-configured specs`() {
        write("settings.gradle.kts", """rootProject.name = "prebuilt-entrypoint"""" + "\n")
        val portalJar = requireNotNull(System.getProperty("portal.codegen.portalJar"))
        val platformJar = requireNotNull(System.getProperty("portal.codegen.platformJar"))
        val workerJar = requireNotNull(System.getProperty("portal.codegen.workerJar"))
        write(
            "build.gradle.kts",
            """
            plugins {
                id("org.jetbrains.kotlin.jvm")
                id("dev.mazewall.portal.codegen")
            }
            ${offlineRepositoriesBlock()}
            dependencies {
                implementation(files(
                    "${escapeKotlinString(portalJar)}",
                    "${escapeKotlinString(platformJar)}",
                    "${escapeKotlinString(workerJar)}",
                ))
            }
            portalCodegen {
                nativeWorkers {
                    register("custom-entry") {
                        entrypointClassName.set("fixture.HandWrittenNativeMain")
                    }
                }
            }
            """.trimIndent() + "\n",
        )
        write(
            "gradle.properties",
            "org.gradle.jvmargs=-Xmx512m -XX:MaxMetaspaceSize=256m\n" +
                "kotlin.daemon.jvmargs=-Xmx512m\n",
        )
        val tasksResult = runner("tasks", "--group=build").build()
        assertTrue("buildPortalNativeWorkerCustomEntry" in tasksResult.output, tasksResult.output)

        write(
            "build.gradle.kts",
            """
            plugins {
                id("org.jetbrains.kotlin.jvm")
                id("dev.mazewall.portal.codegen")
            }
            ${offlineRepositoriesBlock()}
            portalCodegen {
                nativeWorkers {
                    register("broken") {
                        contractClass.set("fixture.OnlyContract")
                    }
                }
            }
            """.trimIndent() + "\n",
        )
        val failed = runner("help").buildAndFail()
        assertTrue("must specify both contractClass and implementationClass" in failed.output, failed.output)
    }

    private fun writePureKotlinNativeFixture(
        contractClass: String = "fixture.MathService",
        implementationClass: String = "fixture.MathServiceImpl",
        nativeImageExecutable: String? = null,
    ) {
        write("settings.gradle.kts", """rootProject.name = "native-worker-fixture"""" + "\n")
        val portalJar = requireNotNull(System.getProperty("portal.codegen.portalJar"))
        val platformJar = requireNotNull(System.getProperty("portal.codegen.platformJar"))
        val enforcerJar = requireNotNull(System.getProperty("portal.codegen.enforcerJar"))
        val workerJar = requireNotNull(System.getProperty("portal.codegen.workerJar"))
        val nativeExecLine =
            nativeImageExecutable?.let { "nativeImageExecutable.set(\"${escapeKotlinString(it)}\")" }.orEmpty()

        write(
            "build.gradle.kts",
            """
            plugins {
                id("org.jetbrains.kotlin.jvm")
                id("dev.mazewall.portal.codegen")
            }
            ${offlineRepositoriesBlock()}
            dependencies {
                implementation(files(
                    "${escapeKotlinString(portalJar)}",
                    "${escapeKotlinString(platformJar)}",
                    "${escapeKotlinString(enforcerJar)}",
                    "${escapeKotlinString(workerJar)}",
                ))
            }
            portalCodegen {
                nativeWorkers {
                    register("math") {
                        this.contractClass.set("$contractClass")
                        this.implementationClass.set("$implementationClass")
                        binaryName.set("math-worker")
                        extraNativeImageArgs.add("-Ob")
                        $nativeExecLine
                    }
                }
            }
            """.trimIndent() + "\n",
        )
        write(
            "src/main/kotlin/fixture/MathService.kt",
            """
            package fixture

            sealed interface MathOutcome {
                data object Zero : MathOutcome
                data class Value(val amount: Int, val note: String?) : MathOutcome
            }

            interface MathService {
                fun add(a: Int, b: Int): Int
                fun evaluate(input: MathOutcome): MathOutcome
                fun version(): String = "v5-kotlin-native"
                suspend fun asyncDouble(x: Int): Int
            }

            class MathServiceImpl : MathService {
                override fun add(a: Int, b: Int): Int = a + b
                override fun evaluate(input: MathOutcome): MathOutcome =
                    when (input) {
                        is MathOutcome.Zero -> MathOutcome.Zero
                        is MathOutcome.Value -> MathOutcome.Value(input.amount * 2, input.note)
                    }
                override suspend fun asyncDouble(x: Int): Int = x * 2
            }
            """.trimIndent() + "\n",
        )
        write(
            "gradle.properties",
            "org.gradle.jvmargs=-Xmx512m -XX:MaxMetaspaceSize=256m\n" +
                "kotlin.daemon.jvmargs=-Xmx512m\n",
        )
    }

    private fun write(
        relative: String,
        content: String,
    ) {
        val target = projectDir.resolve(relative)
        target.parent.createDirectories()
        target.writeText(content)
    }

    private fun offlineRepositoriesBlock(): String {
        val repo = requireNotNull(System.getProperty("portal.codegen.offlineRepo")) { "Missing portal.codegen.offlineRepo system property" }
        val repoUri = Path.of(repo).toUri()
        return """
            repositories {
                maven {
                    url = uri("$repoUri")
                    metadataSources {
                        gradleMetadata()
                        mavenPom()
                    }
                }
            }
            """.trimIndent()
    }

    private fun runner(vararg tasks: String): GradleRunner =
        GradleRunner
            .create()
            .withProjectDir(projectDir.toFile())
            .withPluginClasspath()
            .withArguments(*tasks, "--offline", "--configuration-cache", "--max-workers=1", "--stacktrace")

    private fun escapeKotlinString(raw: String): String = raw.replace("\\", "\\\\").replace("\"", "\\\"").replace("$", "\\$")

    private fun findGraalNativeImageExecutable(): String? {
        val userHome = System.getProperty("user.home")
        val candidates =
            listOfNotNull(
                System.getenv("GRAALVM_HOME")?.let { "$it/bin/native-image" },
                System.getenv("JAVA_HOME")?.let { "$it/bin/native-image" },
                userHome?.let { "$it/.sdkman/candidates/java/current/bin/native-image" },
            )
        return candidates.firstOrNull { File(it).canExecute() } ?: findExecutableOnPath("native-image")
    }

    private fun findExecutableOnPath(name: String): String? =
        System
            .getenv("PATH")
            ?.split(File.pathSeparator)
            ?.map { "$it/$name" }
            ?.firstOrNull { File(it).canExecute() }
}
