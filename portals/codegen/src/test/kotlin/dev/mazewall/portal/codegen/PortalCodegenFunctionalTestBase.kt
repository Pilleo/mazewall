package dev.mazewall.portal.codegen

import dev.mazewall.portal.codegen.testapi.KotlinDataDtoService
import dev.mazewall.portal.codegen.testapi.MethodIdShadowService
import dev.mazewall.portal.codegen.testapi.NamesRecordService
import org.gradle.testkit.runner.BuildResult
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.name
import kotlin.io.path.readText
import kotlin.io.path.writeText

/** Shared TestKit fixture harness for portal codegen functional tests. */
open class PortalCodegenFunctionalTestBase {
    @TempDir
    protected lateinit var projectDir: Path

    protected fun writeFixture(
        apiJar: Path,
        services: List<String>,
        compileGenerated: Boolean = false,
        workerSourceSet: String? = "portalWorker",
        registration: PortalServiceRegistration? = null,
        applyKotlinPlugin: Boolean = true,
    ) {
        projectDir.resolve("settings.gradle.kts").writeText("rootProject.name = \"portal-codegen-fixture\"\n")
        writeFixtureBuildScript(apiJar, services, compileGenerated, workerSourceSet, registration, applyKotlinPlugin)
        writePlainJavaFixtureSource()
        writeWorkerRoundTripSource(services)
    }

    private fun writeFixtureBuildScript(
        apiJar: Path,
        services: List<String>,
        compileGenerated: Boolean,
        workerSourceSet: String?,
        registration: PortalServiceRegistration?,
        applyKotlinPlugin: Boolean,
    ) {
        val apiPath = projectDir.relativize(apiJar)
        val portalJar = Path.of(System.getProperty("portal.codegen.portalJar")).toAbsolutePath()
        val platformJar = Path.of(System.getProperty("portal.codegen.platformJar")).toAbsolutePath()
        val enforcerJar = Path.of(System.getProperty("portal.codegen.enforcerJar")).toAbsolutePath()
        val testApiClasses = Path
            .of(
                KotlinDataDtoService::class.java.protectionDomain.codeSource.location
            .toURI(),
            ).toAbsolutePath()
        val javaTestApiClasses = Path
            .of(
                MethodIdShadowService::class.java.protectionDomain.codeSource.location
            .toURI(),
            ).toAbsolutePath()
        val quotedServices =
            services.joinToString(", ") { service ->
                val escaped = service.replace("\\", "\\\\").replace("\"", "\\\"").replace("\$", "\\\$")
                "\"$escaped\""
            }
        val extra =
            if (compileGenerated) {
                """
                tasks.register<JavaExec>("roundTrip") {
                    dependsOn("portalWorkerClasses")
                    classpath = sourceSets["portalWorker"].runtimeClasspath
                    mainClass.set("fixture.MainKt")
                }
                """.trimIndent()
            } else {
                ""
            }
        val plainJavaExampleTask =
            if (!applyKotlinPlugin) {
                """
                tasks.register<JavaExec>("plainJavaPortalExample") {
                    dependsOn("classes")
                    classpath = sourceSets["main"].runtimeClasspath
                    mainClass.set("fixture.PlainJavaPortalExample")
                }
                """.trimIndent()
            } else {
                ""
            }
        val registrationDsl = registrationBlock(registration)
        val hasCustomWorkerSet = workerSourceSet != null && workerSourceSet !in setOf("main", "test")
        val depFiles = "\"$apiPath\", \"$portalJar\", \"$platformJar\", \"$enforcerJar\", \"$testApiClasses\", \"$javaTestApiClasses\""
        projectDir.resolve("build.gradle.kts").writeText(
            """
            plugins {
                ${if (applyKotlinPlugin) "id(\"org.jetbrains.kotlin.jvm\")" else "java"}
                id("dev.mazewall.portal.codegen")
            }
            ${offlineRepositoriesBlock()}
            ${if (hasCustomWorkerSet) "sourceSets.create(\"$workerSourceSet\")" else ""}
            dependencies {
                implementation(files($depFiles))
                ${if (hasCustomWorkerSet) "\"${workerSourceSet}Implementation\"(files($depFiles))" else ""}
            }
            portalCodegen {
                interfaces.set(listOf($quotedServices))
                ${workerSourceSet?.let { "workerSourceSet.set(\"$it\")" }.orEmpty()}
                $registrationDsl
            }
            $extra
            $plainJavaExampleTask
            """.trimIndent(),
        )
    }

    private fun registrationBlock(registration: PortalServiceRegistration?): String =
        registration
            ?.let {
                """
                registrations.set(
                    listOf(
                        dev.mazewall.portal.codegen.PortalServiceRegistration(
                            serviceId = "${it.serviceId}",
                            contractName = "${it.contractName}",
                            implementationName = "${it.implementationName}",
                            isolationGroup = "${it.isolationGroup}",
                            instanceMode = dev.mazewall.portal.PortalInstanceMode.${it.instanceMode.name},
                            policyProfile = "${it.policyProfile}",
                            workerArtifact = "${it.workerArtifact}",
                        ),
                    ),
                )
                """.trimIndent()
            }.orEmpty()

    private fun writePlainJavaFixtureSource() {
        val javaSourceDir = projectDir.resolve("src/main/java/fixture").createDirectories()
        javaSourceDir.resolve("PlainJavaPortalExample.java").writeText(
            """
            package fixture;

            import dev.mazewall.portal.wire.PortalCodec;

            public final class PlainJavaPortalExample {
                public static void main(String[] args) {
                    byte[] payload = PortalCodec.INSTANCE.encodeString("plain-java-portal");
                    String decoded = new PortalCodec.Reader(payload).string();
                    if (!"plain-java-portal".equals(decoded)) throw new AssertionError(decoded);
                    try {
                        Class.forName("fixture.APortalStub");
                    } catch (ClassNotFoundException failure) {
                        throw new AssertionError("generated portal stub was not compiled", failure);
                    }
                    System.out.println("PLAIN_JAVA_PORTAL_EXAMPLE_OK");
                }
            }
            """.trimIndent(),
        )
    }

    private fun writeWorkerRoundTripSource(services: List<String>) {
        val namesCheck =
            if (services.contains(NamesRecordService::class.java.name)) {
                """
                val namesImplementation = object : dev.mazewall.portal.codegen.testapi.NamesRecordService {
                    override fun echo(names: dev.mazewall.portal.codegen.testapi.NamesRecord) =
                        dev.mazewall.portal.codegen.testapi.NamesRecord(names.values().map { it + "!" })
                }
                val namesPayload = PortalCodec.concat(
                    listOf(
                        PortalCodec.encodeInt(2),
                        PortalCodec.encodeString("hello"),
                        PortalCodec.encodeString("world"),
                    ),
                )
                val namesResult = dev.mazewall.portal.codegen.testapi.NamesRecordServicePortalDispatcher.handle(
                    namesImplementation,
                    PortalMethod.Generated(
                        (("dev.mazewall.portal.codegen.testapi.NamesRecordService#echo#" +
                            "dev.mazewall.portal.codegen.testapi.NamesRecord").hashCode() and Int.MAX_VALUE) % 1_000_000_000 + 1_000,
                    ),
                    namesPayload,
                    emptyList(),
                )
                val namesReader = PortalCodec.Reader(namesResult)
                check(namesReader.int() == 2)
                check(namesReader.string() == "hello!")
                check(namesReader.string() == "world!")
                """.trimIndent()
            } else {
                ""
            }
        val sourceDir = projectDir.resolve("src/portalWorker/kotlin/fixture").createDirectories()
        sourceDir.resolve("Main.kt").writeText(workerRoundTripBody(namesCheck))
    }

    private fun workerRoundTripBody(namesCheck: String): String =
        """
        @file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
        package fixture
        import dev.mazewall.portal.codegen.testapi.KotlinDataDto
        import dev.mazewall.portal.codegen.testapi.KotlinDataDtoService
        import dev.mazewall.portal.codegen.testapi.KotlinDataDtoServicePortalDispatcher
        import dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDto
        import dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDtoService
        import dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDtoServicePortalDispatcher
        import dev.mazewall.portal.wire.PortalCodec
        import dev.mazewall.portal.wire.PortalMethod
        private fun methodId(name: String, parameterTypes: String): Int =
            (("fixture.A#" + name + "#" + parameterTypes).hashCode() and Int.MAX_VALUE) % 1_000_000_000 + 1_000
        fun main() {
            val implementation = object : A {
                override fun inherited(value: String): String = "inherited:" + value
                override fun overridden(value: Int): Int = value + 1
                override fun diamond(value: String): String = "diamond:" + value
                override fun payload(payload: String, reader: String, result: String, impl: String, method: String, granted: String, broker: String) =
                    payload + reader + result + impl + method + granted + broker
                override fun ping(value: Int): Int = value
                override fun PING(value: String): String = value
                override fun echoPojo(value: SamplePojo): SamplePojo = SamplePojo(value.getName() + "!", value.count() + 1)
                override fun echoNestedRecord(value: NestedDtos.NestedRecord): NestedDtos.NestedRecord =
                    NestedDtos.NestedRecord(value.name() + "!", value.count() + 1)
                override fun echoNestedPojo(value: NestedDtos.NestedPojo): NestedDtos.NestedPojo =
                    NestedDtos.NestedPojo(value.getName() + "!", value.count() + 1)
                override fun countValues(values: MutableList<String>): MutableMap<String, Int> = values.associateWithTo(mutableMapOf(), String::length)
            }
            val inherited = APortalDispatcher.handle(
                implementation,
                PortalMethod.Generated(methodId("inherited", "java.lang.String")),
                PortalCodec.encodeString("safe"),
                emptyList(),
            )
            check(PortalCodec.Reader(inherited).string() == "inherited:safe")
            val diamond = APortalDispatcher.handle(
                implementation,
                PortalMethod.Generated(methodId("diamond", "java.lang.String")),
                PortalCodec.encodeString("safe"),
                emptyList(),
            )
            check(PortalCodec.Reader(diamond).string() == "diamond:safe")
            val pojoPayload = PortalCodec.concat(listOf(PortalCodec.encodeString("safe"), PortalCodec.encodeInt(4)))
            val pojo = APortalDispatcher.handle(
                implementation,
                PortalMethod.Generated(methodId("echoPojo", "fixture.SamplePojo")),
                pojoPayload,
                emptyList(),
            )
            val reader = PortalCodec.Reader(pojo)
            check(reader.string() == "safe!")
            check(reader.int() == 5)
            val nestedRecord = APortalDispatcher.handle(
                implementation,
                PortalMethod.Generated(methodId("echoNestedRecord", "fixture.NestedDtos\${'$'}NestedRecord")),
                pojoPayload,
                emptyList(),
            )
            val nestedRecordReader = PortalCodec.Reader(nestedRecord)
            check(nestedRecordReader.string() == "safe!")
            check(nestedRecordReader.int() == 5)
            val nestedPojo = APortalDispatcher.handle(
                implementation,
                PortalMethod.Generated(methodId("echoNestedPojo", "fixture.NestedDtos\${'$'}NestedPojo")),
                pojoPayload,
                emptyList(),
            )
            val nestedPojoReader = PortalCodec.Reader(nestedPojo)
            check(nestedPojoReader.string() == "safe!")
            check(nestedPojoReader.int() == 5)
            val collectionPayload = PortalCodec.concat(
                listOf(
                    PortalCodec.encodeInt(2),
                    PortalCodec.encodeString("one"),
                    PortalCodec.encodeString("four"),
                ),
            )
            val countedValues = APortalDispatcher.handle(
                implementation,
                PortalMethod.Generated(methodId("countValues", "java.util.List")),
                collectionPayload,
                emptyList(),
            )
            val countedValuesReader = PortalCodec.Reader(countedValues)
            check(countedValuesReader.collectionCount() == 2)
            check(countedValuesReader.string() == "one")
            check(countedValuesReader.int() == 3)
            check(countedValuesReader.string() == "four")
            check(countedValuesReader.int() == 4)
            val kotlinImplementation = object : KotlinDataDtoService {
                override fun echoKotlin(value: KotlinDataDto): KotlinDataDto =
                    KotlinDataDto(value.name + "!", value.count + 1)
            }
            val kotlinDto = KotlinDataDtoServicePortalDispatcher.handle(
                kotlinImplementation,
                PortalMethod.Generated(
                    (("dev.mazewall.portal.codegen.testapi.KotlinDataDtoService#echoKotlin#" +
                        "dev.mazewall.portal.codegen.testapi.KotlinDataDto").hashCode() and Int.MAX_VALUE) % 1_000_000_000 + 1_000,
                ),
                pojoPayload,
                emptyList(),
            )
            val kotlinReader = PortalCodec.Reader(kotlinDto)
            check(kotlinReader.string() == "safe!")
            check(kotlinReader.int() == 5)
            val recordImplementation = object : KotlinJvmRecordDtoService {
                override fun echoKotlinJvmRecord(value: KotlinJvmRecordDto) = KotlinJvmRecordDto(value.name + "!", value.count + 1)
            }
            val recordResult = KotlinJvmRecordDtoServicePortalDispatcher.handle(
                recordImplementation,
                PortalMethod.Generated(
                    (("dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDtoService#echoKotlinJvmRecord#" +
                        "dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDto").hashCode() and Int.MAX_VALUE) % 1_000_000_000 + 1_000,
                ),
                pojoPayload,
                emptyList(),
            )
            val recordReader = PortalCodec.Reader(recordResult)
            check(recordReader.string() == "safe!")
            check(recordReader.int() == 5)
            $namesCheck
            println("ROUND_TRIP_OK")
        }
        """.trimIndent()

    protected fun compileApiJar(root: Path): Path {
        val target = root.resolve("api.jar")
        Files.write(target, getOrBuildSharedApiJarBytes())
        return target
    }

    protected fun sha256(file: Path): String =
        MessageDigest
            .getInstance("SHA-256")
            .digest(Files.readAllBytes(file))
            .joinToString("") { "%02x".format(it) }

    protected fun assertGeneratedServices(expected: Set<String>) {
        val generated = generatedContents()
        val files = generated.keys.map { it.name }.toSet()
        val expectedFiles = expected.flatMap { listOf("${it}PortalStub.kt", "${it}PortalDispatcher.kt", "fixture.$it") }.toSet() + "schema.txt"
        assertEquals(expectedFiles, files)
        assertFalse(files.any { it.contains("Missing") })
        val schemaReport = generated.getValue(projectDir.resolve("build/generated/portal-diagnostics/schema.txt"))
        val describedContracts =
            schemaReport
                .lineSequence()
                .filter { it.startsWith("portal contract=fixture.") }
                .map { it.substringAfter("portal contract=fixture.").substringBefore(' ') }
                .toSet()
        assertEquals(expected, describedContracts)
    }

    protected fun generatedContents(): Map<Path, String> {
        val root = projectDir.resolve("build/generated")
        if (!root.exists()) return emptyMap()
        return Files.walk(root).use { paths ->
            paths
                .iterator()
                .asSequence()
                .filter(Files::isRegularFile)
                .associateWith { it.readText() }
        }
    }

    protected fun assertBuilt(
        result: BuildResult,
        task: String,
    ) {
        assertTrue(result.task(task)?.outcome in setOf(TaskOutcome.SUCCESS, TaskOutcome.FROM_CACHE), result.output)
    }

    protected fun runner(vararg arguments: String): GradleRunner {
        ensureNestedDaemonProps()
        val args =
            buildList {
                add("--stacktrace")
                add("--build-cache")
                add("--configuration-cache")
                add("--offline")
                add("--max-workers=1")
                addAll(arguments)
            }
        return GradleRunner
            .create()
            .withProjectDir(projectDir.toFile())
            .withPluginClasspath()
            .withArguments(args)
    }

    private fun ensureNestedDaemonProps() {
        val gradleProps = projectDir.resolve("gradle.properties")
        val existing = if (gradleProps.exists()) gradleProps.readText() else ""
        if ("org.gradle.jvmargs" !in existing) {
            val prefix = if (existing.isEmpty() || existing.endsWith("\n")) existing else "$existing\n"
            gradleProps.writeText(
                prefix +
                    "org.gradle.jvmargs=-Xmx512m -XX:MaxMetaspaceSize=256m\n" +
                    "kotlin.daemon.jvmargs=-Xmx512m\n",
            )
        }
    }

    protected fun offlineRepositoriesBlock(): String {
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

    companion object {
        private val apiJarLock = Any()
        private var cachedApiJarBytes: ByteArray? = null

        private fun getOrBuildSharedApiJarBytes(): ByteArray =
            synchronized(apiJarLock) {
                cachedApiJarBytes
                    ?: run {
                        val tempDir = Files.createTempDirectory("portal-codegen-shared-api-")
                        try {
                            Files.readAllBytes(buildSharedApiJar(tempDir))
                        } finally {
                            tempDir.toFile().deleteRecursively()
                        }
                    }.also { cachedApiJarBytes = it }
            }

        private fun writeCoreApiSources(sources: Path) {
            sources.resolve("A.java").writeText(
                """
                package fixture;
                public interface A extends Base, DiamondLeft, DiamondRight {
                    @Override int overridden(int value);
                    String payload(String payload, String reader, String result, String impl, String method, String granted, String broker);
                    int ping(int value);
                    String PING(String value);
                    SamplePojo echoPojo(SamplePojo value);
                    NestedDtos.NestedRecord echoNestedRecord(NestedDtos.NestedRecord value);
                    NestedDtos.NestedPojo echoNestedPojo(NestedDtos.NestedPojo value);
                    java.util.Map<String, Integer> countValues(java.util.List<String> values);
                }
                """.trimIndent(),
            )
            sources.resolve("DiamondLeft.java").writeText("package fixture; public interface DiamondLeft { String diamond(String value); }")
            sources.resolve("DiamondRight.java").writeText("package fixture; public interface DiamondRight { String diamond(String value); }")
            sources.resolve("B.java").writeText("package fixture; public interface B extends A {}")
            sources.resolve("GenericCollection.java").writeText(
                "package fixture; public interface GenericCollection<T> { java.util.Map<String, T> transform(java.util.List<T> values); }",
            )
            sources.resolve("StringCollection.java").writeText("package fixture; public interface StringCollection extends GenericCollection<String> {}")
            sources.resolve("Base.java").writeText("package fixture; public interface Base { String inherited(String value); int overridden(int value); }")
        }

        private fun writePojoAndDtoSources(sources: Path) {
            sources.resolve("SamplePojo.java").writeText(
                """
                package fixture;
                public final class SamplePojo {
                    private final String name;
                    private final int count;
                    public SamplePojo(String name, int count) { this.name = name; this.count = count; }
                    public String getName() { return name; }
                    public int count() { return count; }
                }
                """.trimIndent(),
            )
            sources.resolve("BooleanPojo.java").writeText(
                """
                package fixture;
                public final class BooleanPojo {
                    private final boolean primitiveEnabled;
                    private final Boolean boxedEnabled;
                    public BooleanPojo(boolean primitiveEnabled, Boolean boxedEnabled) {
                        this.primitiveEnabled = primitiveEnabled;
                        this.boxedEnabled = boxedEnabled;
                    }
                    public boolean isPrimitiveEnabled() { return primitiveEnabled; }
                    public Boolean isBoxedEnabled() { return boxedEnabled; }
                }
                """.trimIndent(),
            )
            sources.resolve("BooleanPojoService.java").writeText(
                "package fixture; public interface BooleanPojoService { BooleanPojo invert(BooleanPojo value); }",
            )
            sources.resolve("ArrayAndListService.java").writeText(
                "package fixture; public interface ArrayAndListService { byte[] echo(byte[] value); java.util.List<Integer> many(); }",
            )
            sources.resolve("NestedDtos.java").writeText(
                """
                package fixture;
                public final class NestedDtos {
                    private NestedDtos() {}
                    public record NestedRecord(String name, int count) {}
                    public static final class NestedPojo {
                        private final String name;
                        private final int count;
                        public NestedPojo(String name, int count) { this.name = name; this.count = count; }
                        public String getName() { return name; }
                        public int count() { return count; }
                    }
                }
                """.trimIndent(),
            )
            sources.resolve("CollisionOuter.java").writeText(
                "package fixture; public final class CollisionOuter { public interface Service { String echo(String value); } }",
            )
            sources.resolve("Nested_14_CollisionOuter_7_Service.java").writeText(
                "package fixture; public interface Nested_14_CollisionOuter_7_Service { String echo(String value); }",
            )
            sources.resolve("ThrowingGetterPojo.java").writeText(
                """
                package fixture;
                public final class ThrowingGetterPojo {
                    private final String name;
                    private final boolean failOnRead;
                    public ThrowingGetterPojo(String name, boolean failOnRead) {
                        this.name = name;
                        this.failOnRead = failOnRead;
                    }
                    public String getName() {
                        if (failOnRead) throw new IllegalStateException("user getter exploded");
                        return name;
                    }
                    public boolean isFailOnRead() { return failOnRead; }
                }
                """.trimIndent(),
            )
            sources.resolve("BoundedEncodeService.java").writeText(
                """
                package fixture;
                public interface BoundedEncodeService {
                    java.util.List<Integer> listInts(java.util.List<Integer> values);
                    String echoString(String value);
                    java.util.List<String> echoStrings(java.util.List<String> values);
                    int sendLists(java.util.List<String> values);
                    int sendThrowingPojo(ThrowingGetterPojo value);
                }
                """.trimIndent(),
            )
        }

        private fun buildSharedApiJar(root: Path): Path {
            val sources = root.resolve("api-src/fixture").createDirectories()
            writeCoreApiSources(sources)
            writePojoAndDtoSources(sources)
            val sourceFiles =
                listOf(
                    "A.java",
                    "B.java",
                    "GenericCollection.java",
                    "StringCollection.java",
                    "Base.java",
                    "DiamondLeft.java",
                    "DiamondRight.java",
                    "SamplePojo.java",
                    "BooleanPojo.java",
                    "BooleanPojoService.java",
                    "ArrayAndListService.java",
                    "NestedDtos.java",
                    "CollisionOuter.java",
                    "Nested_14_CollisionOuter_7_Service.java",
                    "ThrowingGetterPojo.java",
                    "BoundedEncodeService.java",
                ).map { sources.resolve(it).toString() }.toTypedArray()
            val classes = root.resolve("api-classes").createDirectories()
            val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler())
            val exit = compiler.run(null, null, null, "-parameters", "-d", classes.toString(), *sourceFiles)
            assertEquals(0, exit)
            val jar = root.resolve("api.jar")
            JarOutputStream(Files.newOutputStream(jar)).use { output ->
                Files.walk(classes).use { paths ->
                    paths.filter(Files::isRegularFile).sorted().forEach { file ->
                        val entry = classes.relativize(file).toString().replace('\\', '/')
                        output.putNextEntry(JarEntry(entry).apply { time = 0 })
                        Files.copy(file, output)
                        output.closeEntry()
                    }
                }
            }
            return jar
        }
    }
}
