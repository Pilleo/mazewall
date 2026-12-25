package io.mazewall.portal.codegen

import io.mazewall.portal.PortalRuntime
import io.mazewall.portal.PortalRuntimeConfig
import io.mazewall.portal.PortalRuntimeLimits
import io.mazewall.portal.PortalWorkerArtifact
import io.mazewall.portal.PortalWorkerProfile
import io.mazewall.portal.PortalWorkerStartupException
import io.mazewall.portal.spi.PortalServiceManifestCatalog
import io.mazewall.portal.spi.WorkerBundleMaterializer
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.readText
import kotlin.io.path.writeText

@Tag("portal-testkit")
class PortalConventionsFunctionalTest {
    @TempDir
    lateinit var projectDir: Path

    @Test
    fun `single project convention compiles and packages isolated roles`() {
        writeFixture()
        val built = runner("build", "portalCheck", "portalDescribe").build()
        assertTrue(built.output.contains("service=digest"), built.output)
        assertTrue(built.output.contains("method=digest id="), built.output)
        assertTrue(built.output.contains("request receiver=worker kind=Request capabilitySlots=0"), built.output)
        assertTrue(built.output.contains("reply receiver=host kind=Response capabilitySlots=0"), built.output)
        assertTrue(built.output.contains("return.value"), built.output)
        assertTrue(built.output.contains("runtimeLimits=unresolved"), built.output)
        val repeated = runner("build", "portalCheck", "portalDescribe").build()
        assertTrue(repeated.output.contains("Reusing configuration cache"), repeated.output)
        assertEquals(TaskOutcome.UP_TO_DATE, repeated.task(":portalWorkerBundle")?.outcome, repeated.output)
        ZipFile(projectDir.resolve("build/libs/consumer.jar").toFile()).use { host ->
            assertTrue(host.getEntry("fixture/DigestPortalStub.class") != null)
            assertTrue(host.getEntry("fixture/DigestWorker.class") == null)
            assertTrue(host.getEntry("fixture/DigestPortalDispatcher.class") == null)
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
    fun `packaged worker rejects a different schema before publishing readiness`() {
        val enforcerJar = System.getProperty("portal.codegen.enforcerJar")
        writeFixture("""dependencies.add("portalWorkerRuntimeOnly", files("$enforcerJar"))""")
        val narrow = packageContract("int")
        val wide = packageContract("long")

        val narrowSchema = withPackagedRuntime(narrow, narrow) { runtime, contract ->
            assertDigest(runtime, contract)
            PortalServiceManifestCatalog.load(contract.classLoader).single().schemaId
        }
        val wideSchema = withPackagedRuntime(wide, wide) { runtime, contract ->
            assertDigest(runtime, contract)
            PortalServiceManifestCatalog.load(contract.classLoader).single().schemaId
        }
        assertNotEquals(narrowSchema, wideSchema)

        withPackagedRuntime(narrow, wide) { runtime, _ ->
            val failure = assertThrows(PortalWorkerStartupException::class.java) { runtime.warmUp() }
            val diagnostic = failure.stackTraceToString()
            assertTrue(diagnostic.contains("actual worker inputs do not match required launch generation"), diagnostic)
            val health = runtime.health().single()
            assertTrue(health.workerPids.isEmpty(), "incompatible worker must not be published")
        }
    }

    private fun packageContract(width: String): Path {
        write("src/portalApi/java/fixture/Result.java", "package fixture; public record Result($width value) {}")
        runner("jar", "portalApiJar", "portalWorkerBundle").build()
        val snapshot = projectDir.resolve(width).createDirectories()
        val output = projectDir.resolve("build/libs")
        listOf("consumer.jar", "consumer-portal-api.jar", "consumer-portal-worker.zip", "consumer-portal-worker.zip.sha256")
            .forEach { filename -> Files.copy(output.resolve(filename), snapshot.resolve(filename)) }
        return snapshot
    }

    private fun <T> withPackagedRuntime(
        host: Path,
        worker: Path,
        check: (PortalRuntime, Class<*>) -> T,
    ): T {
        val cacheDir = projectDir.resolve("worker-cache")
        val privatePermissions = PosixFilePermissions.fromString("rwx------")
        Files.setPosixFilePermissions(projectDir, privatePermissions)
        Files.createDirectories(cacheDir, PosixFilePermissions.asFileAttribute(privatePermissions))
        val hostJars = listOf("consumer.jar", "consumer-portal-api.jar").map { host.resolve(it).toUri().toURL() }
        URLClassLoader(hostJars.toTypedArray(), javaClass.classLoader).use { loader ->
            val manifests = PortalServiceManifestCatalog.load(loader)
            val manifest = manifests.single()
            val artifact = PortalWorkerArtifact(
                worker.resolve("consumer-portal-worker.zip"),
                worker.resolve("consumer-portal-worker.zip.sha256").readText().trim(),
            )
            val config = PortalRuntimeConfig(
                manifests = manifests,
                workerArtifacts = mapOf(manifest.workerArtifact to artifact),
                workerBundleCache = cacheDir,
                workerProfiles = mapOf(manifest.policyProfile to PortalWorkerProfile()),
                limits = PortalRuntimeLimits(workers = 1),
            )
            return PortalRuntime.open(config).use { runtime ->
                check(runtime, loader.loadClass(manifest.contractName))
            }
        }
    }

    private fun assertDigest(
        runtime: PortalRuntime,
        contract: Class<*>,
    ) {
        val service = runtime.get(contract)
        val health = runtime.health().single()
        assertEquals(1, health.workerPids.size)
        val digest = contract.getMethod("digest", ByteArray::class.java)
        val result = digest.invoke(service, byteArrayOf(1, 2, 3))
        val component = result.javaClass.getMethod("value")
        val value = component.invoke(result) as Number
        assertEquals(3L, value.toLong())
    }

    @Test
    fun `manual registrations and named services reject mixed configuration`() {
        writeFixture("""portalCodegen.workerSourceSet.set("differentWorker")""")
        val failed = runner("portalCheck").buildAndFail()
        assertTrue(failed.output.contains("cannot be combined with"), failed.output)
    }

    @Test
    fun `generated operations accept only their configured grant root type`() {
        writeFixture()
        write(
            "src/portalApi/java/fixture/Digest.java",
            """
            package fixture;
            import io.mazewall.portal.Capability;
            import io.mazewall.portal.PortalGrantFrom;
            public interface Digest {
                Result digest(@PortalGrantFrom(root = "documents") Capability.ReadFd document);
                Result archive(@PortalGrantFrom(root = "archive") Capability.ReadFd document);
            }
            """.trimIndent(),
        )
        write(
            "src/portalWorker/java/fixture/DigestWorker.java",
            """
            package fixture;
            import io.mazewall.portal.Capability;
            public final class DigestWorker implements Digest {
                public Result digest(Capability.ReadFd input) { return new Result(input.read(new byte[8])); }
                public Result archive(Capability.ReadFd input) { return digest(input); }
            }
            """.trimIndent(),
        )
        val javaSource = """
            package fixture;
            import io.mazewall.portal.PortalRuntime;
            import io.mazewall.portal.PortalServiceId;
            public class ScopedHost {
                public void submit(PortalRuntime runtime) {
                    try (var grant = runtime.openReadOnly(new PortalServiceId("digest"), DigestPortalStub.GRANT_ROOT_DOCUMENTS, "file")) {
                        runtime.bind(DigestPortalStub.DIGEST_OPERATION).submit(grant);
                    }
                }
            }
        """.trimIndent()
        val kotlinSource = """
            package fixture
            import io.mazewall.portal.PortalRuntime
            import io.mazewall.portal.PortalServiceId
            fun submit(runtime: PortalRuntime) {
                runtime.openReadOnly(PortalServiceId("digest"), DigestPortalStub.GRANT_ROOT_DOCUMENTS, "file").use {
                    runtime.bind(DigestPortalStub.DIGEST_OPERATION).submit(it)
                }
            }
        """.trimIndent()
        write("src/main/java/fixture/ScopedHost.java", javaSource)
        write("src/main/kotlin/fixture/ScopedHost.kt", kotlinSource)
        runner("build").build()

        write("src/main/java/fixture/ScopedHost.java", javaSource.replace("GRANT_ROOT_DOCUMENTS", "GRANT_ROOT_ARCHIVE"))
        val wrongJava = runner("compileJava").buildAndFail()
        assertEquals(TaskOutcome.FAILED, wrongJava.task(":compileJava")?.outcome, wrongJava.output)
        assertTrue(wrongJava.output.contains("incompatible"), wrongJava.output)

        write("src/main/java/fixture/ScopedHost.java", javaSource)
        write("src/main/kotlin/fixture/ScopedHost.kt", kotlinSource.replace("GRANT_ROOT_DOCUMENTS", "GRANT_ROOT_ARCHIVE"))
        val wrongKotlin = runner("compileKotlin").buildAndFail()
        assertEquals(TaskOutcome.FAILED, wrongKotlin.task(":compileKotlin")?.outcome, wrongKotlin.output)
        assertTrue(wrongKotlin.output.contains("Argument type mismatch"), wrongKotlin.output)
    }

    @Test
    fun `optional host call check reports exact direct invocations from Java and Kotlin`() {
        writeFixture(
            """
            portalHostCalls {
                enabled.set(providers.gradleProperty("scanHost").map { true }.orElse(false))
                rules.add(io.mazewall.portal.codegen.PortalHostCallRule(
                    io.mazewall.portal.codegen.PortalJvmMethod("java/lang/Integer", "parseInt", "(Ljava/lang/String;)I"),
                    "digest",
                    listOf(io.mazewall.portal.codegen.PortalJvmMethod("fixture/JavaHost", "allowed", "()I"))
                ))
            }
            """.trimIndent(),
        )
        write(
            "src/main/java/fixture/JavaHost.java",
            """
            package fixture;
            public class JavaHost {
                public int forbidden() { return Integer.parseInt("1"); }
                public int allowed() { return Integer.parseInt("2"); }
                public int otherOverload() { return Integer.parseInt("11", 2); }
            }
        """.trimIndent(),
        )
        write("src/main/kotlin/fixture/KotlinHost.kt", "package fixture; fun forbidden() = Integer.parseInt(\"1\")")
        write(
            "src/portalWorker/java/fixture/DigestWorker.java",
            """
            package fixture;
            public final class DigestWorker implements Digest {
                public Result digest(byte[] input) { return new Result(Integer.parseInt("2")); }
            }
        """.trimIndent(),
        )

        assertEquals(null, runner("build", "portalCheck").build().task(":portalHostCallCheck"))
        val failed = runner("build", "-PscanHost").buildAndFail()
        assertEquals(TaskOutcome.FAILED, failed.task(":portalHostCallCheck")?.outcome, failed.output)
        assertTrue(failed.output.contains("fixture/JavaHost.forbidden()I -> java/lang/Integer.parseInt(Ljava/lang/String;)I"), failed.output)
        assertTrue(failed.output.contains("fixture/KotlinHostKt.forbidden()I -> java/lang/Integer.parseInt(Ljava/lang/String;)I"), failed.output)
        assertTrue(failed.output.contains("Portal entry: digest"), failed.output)

        write("src/main/kotlin/fixture/KotlinHost.kt", "package fixture; fun permitted() = Integer.parseInt(\"11\", 2)")
        val javaSource = projectDir.resolve("src/main/java/fixture/JavaHost.java")
        javaSource.writeText(javaSource.readText().replace("""return Integer.parseInt("1");""", "return 1;"))
        val allowed = runner("build", "-PscanHost").build()
        assertEquals(TaskOutcome.SUCCESS, allowed.task(":portalHostCallCheck")?.outcome, allowed.output)
    }

    @Test
    fun `typed group catalog accepts same-group calls and rejects mismatches in both languages and at runtime`() {
        writeFixture(
            """
            portalGroupCatalog.packageName.set("fixture.catalog")
            portalCodegen.services.register("other") {
                contractName.set("fixture.Digest")
                implementationName.set("fixture.DigestWorker")
                instanceMode.set(io.mazewall.portal.PortalInstanceMode.STATELESS)
                policyProfile.set("portal-compute")
            }
            tasks.register<JavaExec>("checkRawGroup") {
                classpath = sourceSets.main.get().runtimeClasspath
                mainClass.set("fixture.JavaHost")
            }
            """.trimIndent(),
        )
        val javaSource = """
            package fixture;
            import fixture.catalog.PortalGroups;
            import io.mazewall.portal.PortalRuntime;
            import io.mazewall.portal.PortalRuntimeConfig;
            import io.mazewall.portal.PortalGroup;
            import io.mazewall.portal.PortalServiceRef;
            public class JavaHost {
                public Digest sameGroup(PortalRuntime runtime) {
                    return runtime.get(PortalGroups.GROUP_DIGEST, PortalGroups.SERVICE_DIGEST);
                }
                // SUPPRESSION-RATIONALE: [type-erasure-proof] Deliberate raw PortalGroup cast tests runtime isolation-group rejection.
                @SuppressWarnings({"rawtypes", "unchecked"})
                public static void main(String[] args) {
                    try (var runtime = PortalRuntime.open(PortalRuntimeConfig.loadBaseline())) {
                        try {
                            runtime.get((PortalGroup) PortalGroups.GROUP_OTHER, PortalGroups.SERVICE_DIGEST);
                            throw new AssertionError("Raw wrong-group lookup succeeded");
                        } catch (IllegalArgumentException expected) {
                            if (!expected.getMessage().contains("isolation group")) throw expected;
                        }
                        try {
                            runtime.get(PortalGroups.GROUP_OTHER, new PortalServiceRef<>("other", "digest", Digest.class));
                            throw new AssertionError("Mismatched registry binding succeeded");
                        } catch (IllegalArgumentException expected) {
                            if (!expected.getMessage().contains("registered digest")) throw expected;
                        }
                    }
                }
            }
        """.trimIndent()
        val kotlinSource = """
            package fixture
            import fixture.catalog.PortalGroups
            import io.mazewall.portal.PortalRuntime
            fun sameGroup(runtime: PortalRuntime): Digest = runtime.get(PortalGroups.GROUP_DIGEST, PortalGroups.SERVICE_DIGEST)
        """.trimIndent()
        write("src/main/java/fixture/JavaHost.java", javaSource)
        write("src/main/kotlin/fixture/KotlinHost.kt", kotlinSource)
        runner("checkRawGroup").build()

        write("src/main/java/fixture/JavaHost.java", javaSource.replace("runtime.get(PortalGroups.GROUP_DIGEST", "runtime.get(PortalGroups.GROUP_OTHER"))
        val wrongJava = runner("compileJava").buildAndFail()
        assertEquals(TaskOutcome.FAILED, wrongJava.task(":compileJava")?.outcome, wrongJava.output)
        assertTrue(wrongJava.output.contains("incompatible"), wrongJava.output)

        write("src/main/java/fixture/JavaHost.java", javaSource)
        write("src/main/kotlin/fixture/KotlinHost.kt", kotlinSource.replace("PortalGroups.GROUP_DIGEST", "PortalGroups.GROUP_OTHER"))
        val wrongKotlin = runner("compileKotlin").buildAndFail()
        assertEquals(TaskOutcome.FAILED, wrongKotlin.task(":compileKotlin")?.outcome, wrongKotlin.output)
        assertTrue(wrongKotlin.output.contains("Argument type mismatch"), wrongKotlin.output)
    }

    @Test
    fun `application catalog consumes producer manifests and shares its markers with callers`() {
        writeFixture()
        projectDir.resolve("settings.gradle.kts").toFile().appendText("\ninclude(\"catalog\", \"client\")\n")
        val runtime = System.getProperty("portal.codegen.portalJar")
        val platform = System.getProperty("portal.codegen.platformJar")
        write(
            "catalog/build.gradle.kts",
            """
            plugins {
                `java-library`
                id("io.mazewall.portal.codegen")
            }
            ${offlineRepositoriesBlock()}
            val producer = rootProject.tasks.named<Jar>("jar").flatMap { it.archiveFile }
            val apiJar = rootProject.tasks.named<Jar>("portalApiJar").flatMap { it.archiveFile }
            dependencies { api(files(apiJar, "$runtime", "$platform")) }
            portalGroupCatalog {
                packageName.set("application.catalog")
                manifests.from(producer)
            }
            """.trimIndent(),
        )
        write(
            "client/build.gradle.kts",
            """
            plugins { java }
            ${offlineRepositoriesBlock()}
            dependencies { implementation(project(":catalog")) }
            """.trimIndent(),
        )
        write(
            "client/src/main/java/client/Host.java",
            """
            package client;
            import application.catalog.PortalGroups;
            import fixture.Digest;
            import io.mazewall.portal.PortalRuntime;
            public class Host {
                public Digest bind(PortalRuntime runtime) {
                    return runtime.get(PortalGroups.GROUP_DIGEST, PortalGroups.SERVICE_DIGEST);
                }
            }
            """.trimIndent(),
        )
        val result = runner(":client:compileJava").build()
        assertEquals(TaskOutcome.SUCCESS, result.task(":client:compileJava")?.outcome, result.output)
        assertTrue(projectDir.resolve("catalog/build/generated/portal-stubs/application/catalog/PortalGroups.kt").exists())
        assertFalse(projectDir.resolve("build/generated/portal-stubs/application/catalog/PortalGroups.kt").exists())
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
        val privatePermissions = PosixFilePermissions.fromString("rwx------")
        Files.setPosixFilePermissions(projectDir, privatePermissions)
        val cacheDir = projectDir.resolve("cache")
        Files.createDirectories(cacheDir, PosixFilePermissions.asFileAttribute(privatePermissions))
        val materialized = WorkerBundleMaterializer.materialize(PortalWorkerArtifact(bundle, digest), cacheDir)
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
            ${offlineRepositoriesBlock()}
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
            ${offlineRepositoriesBlock()}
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
}
