package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalWorkerArtifact
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.codegen.testapi.BinaryAndCollectionService
import dev.mazewall.portal.codegen.testapi.KotlinDataDtoService
import dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDtoService
import dev.mazewall.portal.codegen.testapi.MethodIdShadowService
import dev.mazewall.portal.codegen.testapi.StrictContractService
import dev.mazewall.portal.spi.PortalGenerationMeasurement
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunch
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.time.Duration
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories
import kotlin.io.path.writeText

@Tag("portal-testkit")
class PortalCodegenFunctionalTest : PortalCodegenFunctionalTestBase() {
    @Test
    fun `generated sources compile and round trip Java and Kotlin DTOs`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                "fixture.StringCollection",
                KotlinDataDtoService::class.java.name,
                KotlinJvmRecordDtoService::class.java.name,
                MethodIdShadowService::class.java.name,
                dev.mazewall.portal.codegen.testapi.NamesRecordService::class.java.name,
            ),
            compileGenerated = true,
        )

        val result = runner("assemble", "roundTrip").build()

        assertBuilt(result, ":compileKotlin")
        assertEquals(TaskOutcome.SUCCESS, result.task(":portalWorkerJar")?.outcome)
        assertTrue(result.output.contains("ROUND_TRIP_OK"), result.output)
        val jars = Files.list(projectDir.resolve("build/libs")).use { it.toList() }
        val host = jars.single { !it.fileName.toString().contains("portal-worker") }
        java.util.jar.JarFile(host.toFile()).use { jar ->
            assertFalse(
                jar
                    .entries()
                    .asSequence()
                    .any { it.name.endsWith("PortalDispatcher.class") || it.name.startsWith("META-INF/mazewall/portal/services/") },
            )
        }
        val worker = jars.single { it.fileName.toString().contains("portal-worker") && it.fileName.toString().endsWith(".jar") }
        java.util.jar.JarFile(worker.toFile()).use { jar ->
            assertTrue(jar.entries().asSequence().any { it.name == "fixture/APortalDispatcher.class" })
            assertTrue(jar.getEntry("META-INF/mazewall/portal/fixture.A") != null)
        }
    }

    @Timeout(value = 5, unit = TimeUnit.MINUTES)
    @Test
    fun `generated sources round trip primitive and boxed Boolean is accessors`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf("fixture.BooleanPojoService"), compileGenerated = true)
        projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt").writeText(
            """
            @file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
            package fixture
            import dev.mazewall.portal.wire.PortalCodec
            import dev.mazewall.portal.wire.PortalMethod
            fun main() {
                val implementation = object : BooleanPojoService {
                    override fun invert(value: BooleanPojo) =
                        BooleanPojo(!value.isPrimitiveEnabled(), !value.isBoxedEnabled())
                }
                val method = PortalMethod.Generated(
                    (("fixture.BooleanPojoService#invert#fixture.BooleanPojo").hashCode() and Int.MAX_VALUE) % 1_000_000_000 + 1_000,
                )
                for (value in listOf(false, true)) {
                    val payload = PortalCodec.concat(listOf(PortalCodec.encodeBoolean(value), PortalCodec.encodeBoolean(!value)))
                    val response = BooleanPojoServicePortalDispatcher.handle(implementation, method, payload, emptyList())
                    val reader = PortalCodec.Reader(response)
                    check(reader.boolean() == !value)
                    check(reader.boolean() == value)
                }
                println("BOOLEAN_IS_ACCESSORS_OK")
            }
            """.trimIndent(),
        )

        val result = runner("roundTrip").build()

        assertBuilt(result, ":compilePortalWorkerKotlin")
        assertTrue(result.output.contains("BOOLEAN_IS_ACCESSORS_OK"), result.output)
    }

    @Test
    fun `generated byte array and list contracts compile and round trip empty and nonempty values`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf(
                "fixture.A",
                "fixture.ArrayAndListService",
                "fixture.StringCollection",
                BinaryAndCollectionService::class.java.name,
            ),
            compileGenerated = true,
        )
        projectDir.resolve("src/main/kotlin/fixture").createDirectories()
        projectDir.resolve("src/main/kotlin/fixture/HostCompileCheck.kt").writeText(
            """
            package fixture
            import dev.mazewall.portal.codegen.testapi.BinaryAndCollectionService
            import dev.mazewall.portal.codegen.testapi.BinaryAndCollectionServicePortalStub
            fun verifyHostStubSignatures(
                javaStub: ArrayAndListServicePortalStub,
                kotlinStub: BinaryAndCollectionServicePortalStub,
                genericStub: StringCollectionPortalStub,
            ): List<Any> =
                listOf(
                    { j: ArrayAndListService -> j.echo(byteArrayOf(1)) to j.many() }(javaStub),
                    { k: BinaryAndCollectionService ->
                        k.echoNested(mapOf("a" to k.echoMutable(k.echoReadOnly(listOf(k.echoBytes(byteArrayOf(2)))).toMutableList())))
                    }(kotlinStub),
                    { g: StringCollection -> g.transform(listOf("x")) }(genericStub),
                )
            """.trimIndent(),
        )
        projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt").writeText(
            """
            @file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
            package fixture
            import dev.mazewall.portal.wire.PortalCodec
            import dev.mazewall.portal.wire.PortalMethod
            import dev.mazewall.portal.codegen.testapi.BinaryAndCollectionService
            import dev.mazewall.portal.codegen.testapi.BinaryAndCollectionServicePortalDispatcher
            private fun idFor(service: String, name: String, params: String): PortalMethod.Generated =
                PortalMethod.Generated(((service + "#" + name + "#" + params).hashCode() and Int.MAX_VALUE) % 1_000_000_000 + 1_000)
            fun main() {
                val javaImpl = object : ArrayAndListService {
                    override fun echo(value: ByteArray): ByteArray = value.copyOf()
                    override fun many(): List<Int> = listOf(10, 20)
                }
                val emptyBytes = ArrayAndListServicePortalDispatcher.handle(
                    javaImpl,
                    idFor("fixture.ArrayAndListService", "echo", "[B"),
                    PortalCodec.encodeBytes(ByteArray(0)),
                    emptyList(),
                )
                check(PortalCodec.Reader(emptyBytes).bytes().isEmpty())
                val nonEmptyBytes = ArrayAndListServicePortalDispatcher.handle(
                    javaImpl,
                    idFor("fixture.ArrayAndListService", "echo", "[B"),
                    PortalCodec.encodeBytes(byteArrayOf(1, 2, 3)),
                    emptyList(),
                )
                check(PortalCodec.Reader(nonEmptyBytes).bytes().contentEquals(byteArrayOf(1, 2, 3)))
                val intList = ArrayAndListServicePortalDispatcher.handle(
                    javaImpl,
                    idFor("fixture.ArrayAndListService", "many", ""),
                    ByteArray(0),
                    emptyList(),
                )
                val listReader = PortalCodec.Reader(intList)
                check(listReader.collectionCount() == 2)
                check(listReader.int() == 10 && listReader.int() == 20)

                val kotlinImpl = object : BinaryAndCollectionService {
                    override fun echoBytes(value: ByteArray): ByteArray = value.reversedArray()
                    override fun echoReadOnly(values: List<ByteArray>): List<ByteArray> = values
                    override fun echoMutable(values: MutableList<ByteArray>): MutableList<ByteArray> = values
                    override fun echoNested(values: Map<String, List<ByteArray>>): MutableMap<String, MutableList<ByteArray>> =
                        values.mapValuesTo(mutableMapOf()) { it.value.toMutableList() }
                }
                val serviceName = BinaryAndCollectionService::class.java.name
                val roPayload = PortalCodec.concat(
                    listOf(PortalCodec.encodeInt(2), PortalCodec.encodeBytes(ByteArray(0)), PortalCodec.encodeBytes(byteArrayOf(7, 8))),
                )
                val roReply = BinaryAndCollectionServicePortalDispatcher.handle(
                    kotlinImpl,
                    idFor(serviceName, "echoReadOnly", "java.util.List"),
                    roPayload,
                    emptyList(),
                )
                val roReader = PortalCodec.Reader(roReply)
                check(roReader.collectionCount() == 2)
                check(roReader.bytes().isEmpty() && roReader.bytes().contentEquals(byteArrayOf(7, 8)))

                val emptyMutableReply = BinaryAndCollectionServicePortalDispatcher.handle(
                    kotlinImpl,
                    idFor(serviceName, "echoMutable", "java.util.List"),
                    PortalCodec.encodeInt(0),
                    emptyList(),
                )
                check(PortalCodec.Reader(emptyMutableReply).collectionCount() == 0)

                val nestedPayload = PortalCodec.concat(
                    listOf(
                        PortalCodec.encodeInt(1),
                        PortalCodec.encodeString("k"),
                        PortalCodec.encodeInt(1),
                        PortalCodec.encodeBytes(byteArrayOf(9)),
                    ),
                )
                val nestedReply = BinaryAndCollectionServicePortalDispatcher.handle(
                    kotlinImpl,
                    idFor(serviceName, "echoNested", "java.util.Map"),
                    nestedPayload,
                    emptyList(),
                )
                val nestedReader = PortalCodec.Reader(nestedReply)
                check(nestedReader.collectionCount() == 1)
                check(nestedReader.string() == "k")
                check(nestedReader.collectionCount() == 1)
                check(nestedReader.bytes().contentEquals(byteArrayOf(9)))
                println("ARRAY_AND_LIST_OK")
            }
            """.trimIndent(),
        )

        val result = runner("classes", "roundTrip").build()

        assertBuilt(result, ":compileKotlin")
        assertBuilt(result, ":compilePortalWorkerKotlin")
        assertTrue(result.output.contains("ARRAY_AND_LIST_OK"), result.output)
    }

    @Timeout(value = 5, unit = TimeUnit.MINUTES)
    @Test
    fun `generated dispatcher and stub decoding reject malformed payloads before service entry`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf("fixture.A", StrictContractService::class.java.name),
            compileGenerated = true,
        )
        projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt").writeText(strictDecodeDispatcherMainSource())

        val result = runner("classes", "roundTrip").build()
        assertBuilt(result, ":compileKotlin")
        assertBuilt(result, ":compilePortalWorkerKotlin")
        assertTrue(result.output.contains("STRICT_DECODE_DISPATCHER_OK"), result.output)

        val generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
        val queuedReplies = ConcurrentLinkedQueue<ByteArray>()
        val peerThreads = mutableListOf<Thread>()
        val dummyBundle = Files.write(projectDir.resolve("dummy-worker.zip"), ByteArray(0))
        val readySignals = Semaphore(0)
        val launcher = newStrictStubMockLauncher(generation, queuedReplies, peerThreads, readySignals)
        val broker =
            ProcessBroker(
                launcher = launcher,
                workerClasspath = projectDir.toString(),
                instanceMode = PortalInstanceMode.STATELESS,
                workerLaunch = PortalWorkerLaunch(emptyList(), PortalWorkerArtifact(dummyBundle, "0".repeat(64)), PortalGenerationMeasurement { _, _, _ -> generation }),
                limits = PortalRuntimeLimits(
                    startupTimeout = Duration.ofMillis(5_000L),
                    callTimeout = Duration.ofMillis(5_000L),
                    closeTimeout = Duration.ofMillis(2_000L),
                ),
            )
        try {
            broker.start()
            val classesDir = projectDir.resolve("build/classes/kotlin/main").toUri().toURL()
            exerciseStubMalformedReplies(projectDir, classesDir, broker, launcher, generation, dummyBundle, queuedReplies, readySignals)
            exerciseDispatcherCapabilityGrants(projectDir, broker, ::expectInvocationFailure)
        } finally {
            broker.close()
            peerThreads.forEach { it.interrupt() }
            peerThreads.forEach { it.join(1_000) }
        }
    }

    @Test
    fun `generated request and reply encoding enforce bounds before allocation and traversal`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(
            apiJar,
            listOf("fixture.BoundedEncodeService"),
            compileGenerated = true,
        )
        projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt").writeText(boundedDispatcherMainSource())

        val result = runner("classes", "roundTrip").build()
        assertBuilt(result, ":compileKotlin")
        assertBuilt(result, ":compilePortalWorkerKotlin")
        assertTrue(result.output.contains("BOUNDED_DISPATCHER_OK"), result.output)

        verifyLiveBrokerRequestBounds(projectDir, apiJar, ::expectInvocationFailure)
    }

    private fun expectInvocationFailure(action: () -> Unit): Throwable = assertThrows(InvocationTargetException::class.java, action).targetException
}
