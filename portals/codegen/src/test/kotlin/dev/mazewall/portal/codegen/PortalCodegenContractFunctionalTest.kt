package dev.mazewall.portal.codegen

import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.PortalWorkerArtifact
import dev.mazewall.portal.codegen.testapi.AbstractDtoService
import dev.mazewall.portal.codegen.testapi.KotlinDataDtoService
import dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDtoService
import dev.mazewall.portal.codegen.testapi.MethodIdShadowService
import dev.mazewall.portal.codegen.testapi.NullableListMemberDtoService
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.worker.PortalWorkerMain
import org.gradle.testkit.runner.TaskOutcome
import org.gradle.testkit.runner.UnexpectedBuildFailure
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.name
import kotlin.io.path.readText
import kotlin.io.path.writeText

@Tag("portal-testkit")
class PortalCodegenContractFunctionalTest : PortalCodegenFunctionalTestBase() {
    @Timeout(value = 5, unit = TimeUnit.MINUTES)
    @Test
    fun `independent fixture copies reuse compilation while changed guest bytes rebuild the bundle`() {
        val home = System.getProperty("mazewall.test.gradleUserHome")
        assertTrue(home != null, "Portal TestKit must use the cache-owned Gradle home")
        val testKitDir = Path.of(System.getProperty("org.gradle.testkit.dir"))
        assertTrue(testKitDir.endsWith("mazewall/test-kit"), "TestKit dir must live under mazewall/test-kit: $testKitDir")
        assertTrue(!testKitDir.startsWith(Path.of(home).resolve("caches")), "TestKit dir must not be nested inside GRADLE_USER_HOME/caches: $testKitDir")
        assertTrue(testKitDir.resolve("init.d/mazewall-ci-cache-retention.init.gradle.kts").exists(), "TestKit retention init script must exist in $testKitDir")
        val fixtureRoot = projectDir
        val cache = fixtureRoot.resolve("cache")
        var previousBundle: String? = null
        for (copy in listOf("first", "second")) {
            projectDir = fixtureRoot.resolve(copy).createDirectories()
            val api = compileApiJar(projectDir)
            writeFixture(
                api,
                listOf("fixture.A", KotlinDataDtoService::class.java.name, KotlinJvmRecordDtoService::class.java.name),
                compileGenerated = true,
            )
            projectDir.resolve("settings.gradle.kts").toFile().appendText("\nbuildCache { local { directory = file(\"$cache\") } }\n")
            val built = runner("classes").build()
            if (copy == "second") {
                for (task in listOf(":compileKotlin", ":compilePortalWorkerKotlin", ":generatePortalStubs", ":portalWorkerBundle")) {
                    assertEquals(TaskOutcome.FROM_CACHE, built.task(task)?.outcome, built.output)
                }
            }
            val bundle = sha256(projectDir.resolve("build/libs/portal-codegen-fixture-portal-worker.zip"))
            if (previousBundle != null) assertEquals(previousBundle, bundle)
            previousBundle = bundle
        }
        val guest = projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt")
        guest.writeText(guest.readText().replace("ROUND_TRIP_OK", "CHANGED_ROUND_TRIP_OK"))
        val changed = runner("classes").build()
        assertEquals(TaskOutcome.SUCCESS, changed.task(":compilePortalWorkerKotlin")?.outcome, changed.output)
        assertFalse(previousBundle == sha256(projectDir.resolve("build/libs/portal-codegen-fixture-portal-worker.zip")))
    }

    @Test
    fun `plugin consumer classpath resolves aligned kotlin reflect`() {
        val metadata = java.util.Properties()
        val resource = requireNotNull(javaClass.classLoader.getResourceAsStream("plugin-under-test-metadata.properties"))
        resource.use(metadata::load)
        val jars = requireNotNull(metadata.getProperty("implementation-classpath"))
            .split(java.io.File.pathSeparatorChar)
            .map { Path.of(it).fileName.toString() }
            .filter { it.startsWith("kotlin-reflect-") && it.endsWith(".jar") }
        val expectedKotlinVersion = requireNotNull(System.getProperty("portal.codegen.kotlinVersion")) {
            "Missing portal.codegen.kotlinVersion system property"
        }
        assertEquals(listOf("kotlin-reflect-$expectedKotlinVersion.jar"), jars)
    }

    @Test
    fun `host only configuration publishes no worker code or descriptor`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.A"), workerSourceSet = null)
        val result = runCatching { runner("build").build() }.getOrElse { failure ->
            throw AssertionError((failure as UnexpectedBuildFailure).buildResult.output, failure)
        }
        assertEquals(null, result.task(":portalWorkerJar"))
        val generated = generatedContents()
        assertEquals(setOf("APortalStub.kt", "schema.txt"), generated.keys.map { it.name }.toSet())
        val schemaReport = generated.getValue(projectDir.resolve("build/generated/portal-diagnostics/schema.txt"))
        assertTrue(schemaReport.contains("hostStub=fixture.APortalStub"))
        assertFalse(schemaReport.contains("workerDispatcher="))
    }

    @Test
    fun `ordinary build compiles opted in worker sources`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.A"))
        projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt").writeText(
            "package fixture\nfun brokenGuest(): String = workerCompilationMustRun()\n",
        )

        val result = runner("build").buildAndFail()

        assertEquals(TaskOutcome.FAILED, result.task(":compilePortalWorkerKotlin")?.outcome)
        assertTrue(result.output.contains("workerCompilationMustRun"), result.output)
    }

    @Test
    fun `Java only consumer compiles generated portal sources without applying Kotlin`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                KotlinDataDtoService::class.java.name,
                KotlinJvmRecordDtoService::class.java.name,
            ),
            applyKotlinPlugin = false,
        )

        val result = runner("classes", "plainJavaPortalExample").build()

        assertBuilt(result, ":compileKotlin")
        assertBuilt(result, ":compilePortalWorkerKotlin")
        assertTrue(result.output.contains("PLAIN_JAVA_PORTAL_EXAMPLE_OK"), result.output)
    }

    @Test
    fun `worker bundle packages the generated worker jar beneath lib`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                "fixture.StringCollection",
                KotlinDataDtoService::class.java.name,
                KotlinJvmRecordDtoService::class.java.name,
                MethodIdShadowService::class.java.name,
            ),
            compileGenerated = true,
        )

        val result = runner("portalWorkerBundle").build()

        assertBuilt(result, ":portalWorkerBundle")
        val bundle = projectDir.resolve("build/libs/portal-codegen-fixture-portal-worker.zip")
        val digest = bundle.resolveSibling("${bundle.fileName}.sha256")
        java.util.zip.ZipFile(bundle.toFile()).use { zip ->
            assertTrue(
                zip
                    .entries()
                    .asSequence()
                    .map { it.name }
                    .any { it.startsWith("lib/") && it.endsWith(".jar") },
            )
            assertTrue(zip.entries().asSequence().none { it.name.startsWith("src/") || it.name.endsWith(".class") })
            val bootstrapJar =
                zip
                    .entries()
                    .asSequence()
                    .filter { it.name.startsWith("lib/") && it.name.endsWith(".jar") }
                    .map { entry ->
                        zip.getInputStream(entry).use { bytes ->
                            java.util.jar.JarInputStream(bytes).use { jar ->
                                generateSequence { jar.nextJarEntry }.any { it.name == "dev/mazewall/portal/worker/PortalWorkerMain.class" }
                            }
                        }
                    }.any { it }
            assertTrue(bootstrapJar, "worker bundle must include PortalWorkerMain")
        }
        assertTrue(digest.exists())
        assertTrue(digest.readText().matches(Regex("[0-9a-f]{64}\\n")))
    }

    @Test
    fun `verified worker bundle launches from a directory outside its project`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                KotlinDataDtoService::class.java.name,
                KotlinJvmRecordDtoService::class.java.name,
            ),
            compileGenerated = true,
        )
        runner("portalWorkerBundle").build()
        val bundle = projectDir.resolve("build/libs/portal-codegen-fixture-portal-worker.zip")
        val extracted = WorkerBundleMaterializer.materialize(
            PortalWorkerArtifact(bundle, sha256(bundle)),
            Files.createTempDirectory("portal-worker-cache"),
        )
        val freshDirectory = Files.createTempDirectory("portal-worker-fresh-directory")
        val socketPath = freshDirectory.resolve("portal.sock")
        val server = RealSocketManager.createUnixServer(socketPath.toString())
        val workerErrors = freshDirectory.resolve("worker.stderr")
        val coldStartNanos = System.nanoTime()
        val process =
            ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp",
                WorkerBundleMaterializer.classpath(extracted.directory),
                PortalWorkerMain::class.java.name,
                socketPath.toString(),
            ).directory(freshDirectory.toFile()).redirectError(workerErrors.toFile()).start()
        try {
            val peer = RealSocketManager.accept(server)
            val channel = PortalChannel(peer, RealSocketManager)
            try {
                assertEquals(PortalWorkerMain.READY, process.inputStream.bufferedReader().readLine(), Files.readString(workerErrors))
                val coldStartMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - coldStartNanos)
                val payload = PortalCodec.encodeString("plain-java-example")
                val warmStartNanos = System.nanoTime()
                channel.send(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload(payload), 0))
                val (reply, capabilities) = channel.receive(10_000)
                assertTrue(capabilities.isEmpty())
                assertEquals("plain-java-example", PortalCodec.Reader(reply.payload.copyToByteArray()).string())
                val warmCallMicros = TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - warmStartNanos)
                val residentBytes = Files
                    .readString(Path.of("/proc", process.pid().toString(), "status"))
                    .lineSequence()
                    .first { it.startsWith("VmRSS:") }
                    .trim()
                    .split(Regex("\\s+"))[1]
                    .toLong() * 1024L
                assertTrue(coldStartMillis >= 0)
                assertTrue(warmCallMicros >= 0)
                assertTrue(payload.isNotEmpty())
                assertTrue(residentBytes > 0)
                println("PORTAL_MEASUREMENTS cold_start_ms=$coldStartMillis warm_call_us=$warmCallMicros payload_bytes=${payload.size} worker_rss_bytes=$residentBytes")
            } finally {
                channel.retire()
            }
            assertTrue(process.waitFor(10, TimeUnit.SECONDS))
        } finally {
            RealSocketManager.close(server)
            if (process.isAlive) process.destroyForcibly()
        }
    }

    @Test
    fun `portal check validates the worker bundle for opted in projects`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                "fixture.StringCollection",
                KotlinDataDtoService::class.java.name,
                KotlinJvmRecordDtoService::class.java.name,
                MethodIdShadowService::class.java.name,
            ),
            compileGenerated = true,
        )

        val result = runner("portalCheck").build()

        assertEquals(TaskOutcome.SUCCESS, result.task(":portalCheck")?.outcome)
        assertBuilt(result, ":portalWorkerBundle")
    }

    @Test
    fun `portal check rejects broken service bindings without initializing guest classes`() {
        projectDir.resolve("settings.gradle.kts").writeText("rootProject.name = \"worker-preflight\"\n")
        val dependencies = listOf("portalJar", "platformJar", "enforcerJar")
            .joinToString(", ") { "\"${System.getProperty("portal.codegen.$it")}\"" }
        projectDir.resolve("build.gradle.kts").writeText(
            """
            plugins {
                java
                id("dev.mazewall.portal.codegen")
            }
            ${offlineRepositoriesBlock()}
            portalCodegen {
                services.register("echo") {
                    contractName.set("fixture.Echo")
                    implementationName.set("fixture.EchoWorker")
                    instanceMode.set(dev.mazewall.portal.PortalInstanceMode.STATELESS)
                    policyProfile.set("portal-compute")
                }
            }
            dependencies.add("portalApiImplementation", files($dependencies))
            """.trimIndent(),
        )
        val api = projectDir.resolve("src/portalApi/java/fixture").createDirectories()
        api.resolve("Echo.java").writeText("package fixture; public interface Echo { String echo(String value); }")
        val directory = projectDir.resolve("src/portalWorker/java/fixture").createDirectories()
        val implementation = directory.resolve("EchoWorker.java")
        val missing = runner("portalCheck").buildAndFail()
        assertTrue(missing.output.contains("portal service echo worker configuration"), missing.output)
        assertTrue(missing.output.contains("fixture.EchoWorker"), missing.output)

        implementation.writeText(
            """
            package fixture;
            public final class EchoWorker implements Echo {
                public EchoWorker(EchoWorker self) {}
                public String echo(String value) { return value; }
            }
            """.trimIndent(),
        )
        val cycle = runner("check").buildAndFail()
        assertTrue(cycle.output.contains("constructor cycle: fixture.EchoWorker -> fixture.EchoWorker"), cycle.output)

        implementation.writeText(
            """
            package fixture;
            public final class EchoWorker implements Echo {
                static { if (true) throw new AssertionError("Guest initializer must not run"); }
                public EchoWorker(Collaborator collaborator) {
                    throw new AssertionError("Guest constructor must not run");
                }
                public String echo(String value) { return value; }
                public static final class Collaborator {
                    public Collaborator() { throw new AssertionError("Collaborator constructor must not run"); }
                }
            }
            """.trimIndent(),
        )
        val valid = runner("portalCheck").build()
        assertBuilt(valid, ":portalCheck")
    }

    @Test
    fun `main source set cannot be selected as worker output`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.A"), workerSourceSet = "main")
        val result = runner("generatePortalStubs").buildAndFail()
        assertTrue(result.output.contains("dedicated worker source set"), result.output)
    }

    @Test
    fun `generatePortalStubs rejects overlapping destination directories before mutating previous output`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.A"))
        runner("generatePortalStubs").build()
        val before = generatedContents()

        projectDir.resolve("build.gradle.kts").toFile().appendText(
            """

            tasks.named<dev.mazewall.portal.codegen.GeneratePortalStubsTask>("generatePortalStubs") {
                dispatcherOutputDir.set(stubOutputDir.dir("nested"))
            }
            """.trimIndent(),
        )
        val failed = runner("generatePortalStubs", "--rerun").buildAndFail()

        assertTrue(failed.output.contains("portal generated output directories must not overlap"), failed.output)
        assertEquals(before, generatedContents())
    }

    @Test
    fun `generation synchronizes A B to A to empty without stale outputs`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.A", "fixture.B"))
        runner("generatePortalStubs").build()
        assertGeneratedServices(setOf("A", "B"))

        writeFixture(apiJar, listOf("fixture.A"))
        runner("generatePortalStubs", "--rerun").build()
        assertGeneratedServices(setOf("A"))

        writeFixture(apiJar, emptyList())
        runner("generatePortalStubs", "--rerun").build()
        assertGeneratedServices(emptySet())
    }

    @Test
    fun `schema failure leaves both previously published trees unchanged`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.A", "fixture.B"))
        runner("generatePortalStubs").build()
        val before = generatedContents()

        writeFixture(apiJar, listOf("fixture.A", "fixture.Missing"))
        runner("generatePortalStubs", "--rerun").buildAndFail()

        assertEquals(before, generatedContents())
    }

    @Test
    fun `invalid DTO shapes fail generation with field path and preserve sentinels`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.A", "fixture.B"))
        runner("generatePortalStubs").build()
        val before = generatedContents()

        writeFixture(apiJar, listOf("fixture.A", AbstractDtoService::class.java.name))
        val abstractResult = runner("generatePortalStubs", "--rerun").buildAndFail()
        assertTrue(abstractResult.output.contains("abstract DTO dev.mazewall.portal.codegen.testapi.AbstractDto is not constructible"), abstractResult.output)
        assertTrue(abstractResult.output.contains("AbstractDtoService.echo parameter dto"), abstractResult.output)
        assertEquals(before, generatedContents())

        writeFixture(apiJar, listOf("fixture.A", NullableListMemberDtoService::class.java.name))
        val nullableResult = runner("generatePortalStubs", "--rerun").buildAndFail()
        assertTrue(nullableResult.output.contains("nullable generic type arguments in DTO components are not supported"), nullableResult.output)
        assertTrue(nullableResult.output.contains("NullableListMemberDtoService.echo parameter dto field values"), nullableResult.output)
        assertEquals(before, generatedContents())
    }

    @Test
    fun `generation rejects nested artifacts reserved by a legal top level service`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.CollisionOuter\$Service",
                "fixture.Nested_14_CollisionOuter_7_Service",
            ),
        )

        val result = runner("generatePortalStubs").buildAndFail()

        assertTrue(result.output.contains("portal services produce colliding generated names"), result.output)
        assertTrue(generatedContents().isEmpty(), generatedContents().toString())
    }
}
