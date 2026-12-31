package dev.mazewall.portal.codegen

import dev.mazewall.portal.codegen.testapi.BadStream
import dev.mazewall.portal.codegen.testapi.BinaryAndCollectionService
import dev.mazewall.portal.codegen.testapi.CompanionShadowService
import dev.mazewall.portal.codegen.testapi.FirstOuter
import dev.mazewall.portal.codegen.testapi.InheritedService
import dev.mazewall.portal.codegen.testapi.KotlinDataDtoService
import dev.mazewall.portal.codegen.testapi.KotlinJvmRecordDtoService
import dev.mazewall.portal.codegen.testapi.MethodIdShadowService
import dev.mazewall.portal.codegen.testapi.NullableService
import dev.mazewall.portal.codegen.testapi.Overloads
import dev.mazewall.portal.codegen.testapi.SampleFd
import dev.mazewall.portal.codegen.testapi.SampleGeom
import dev.mazewall.portal.codegen.testapi.SampleGreeter
import dev.mazewall.portal.codegen.testapi.SecondOuter
import dev.mazewall.portal.codegen.testapi.SnapshotStream
import dev.mazewall.portal.codegen.testapi.StrictContractService
import dev.mazewall.portal.codegen.testapi.UnreadablePojoService
import dev.mazewall.portal.codegen.testapi.ValidPojoService
import dev.mazewall.portal.codegen.testapi.WrongReaderPojoService
import dev.mazewall.portal.spi.PortalGeneratedNames
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.util.stream.Stream
import kotlin.io.path.createTempDirectory

class PortalStubGeneratorTest {
    @Test
    fun `host stubs expose typed operation descriptors alongside synchronous methods`() {
        val sources = PortalStubGenerator.generate(ResolvedPortalContract.compile(SampleGreeter::class.java))
        val stub = sources.hostStub.toString()
        assertTrue("PortalOperation<SampleGreeter, String, String>" in stub, stub)
        assertTrue("GREET_OPERATION" in stub, stub)
        assertFalse("GREET_OPERATION" in sources.workerDispatcher.toString(), sources.workerDispatcher.toString())
    }

    @Test
    fun `generated host and worker carry the resolved wire schema identity`() {
        val schema = ResolvedPortalContract.compile(SampleGreeter::class.java)
        val sources = PortalStubGenerator.generate(schema)
        val expected = "@PortalGeneratedContract(\"${PortalWireSchema.fingerprint(schema)}\")"
        assertTrue(expected in sources.hostStub.toString(), sources.hostStub.toString())
        assertTrue(expected in sources.workerDispatcher.toString(), sources.workerDispatcher.toString())
    }

    @Test
    fun `nested services receive distinct loadable generated names`() {
        val first = PortalStubGenerator.generate(FirstOuter.NestedService::class.java)
        val second = PortalStubGenerator.generate(SecondOuter.NestedService::class.java)

        assertTrue(first.any { it.name == PortalGeneratedNames.stubBinaryName(FirstOuter.NestedService::class.java).substringAfterLast('.') }, first.toString())
        assertTrue(first.any { it.name == PortalGeneratedNames.dispatcherBinaryName(FirstOuter.NestedService::class.java).substringAfterLast('.') }, first.toString())
        assertTrue(second.any { it.name == PortalGeneratedNames.stubBinaryName(SecondOuter.NestedService::class.java).substringAfterLast('.') }, second.toString())
        assertTrue(second.any { it.name == PortalGeneratedNames.dispatcherBinaryName(SecondOuter.NestedService::class.java).substringAfterLast('.') }, second.toString())
    }

    @Test
    fun `Companion parameter cannot shadow generated method id qualifier`() {
        val stub =
            PortalStubGenerator
                .generate(CompanionShadowService::class.java)
                .single { it.name.endsWith("PortalStub") }
                .toString()

        assertTrue(stub.contains("Companion: String"), stub)
        assertTrue(stub.contains("CompanionShadowServicePortalStub.Companion."), stub)
    }

    @Test
    fun `nullable Kotlin signatures remain nullable in generated overrides`() {
        val files = PortalStubGenerator.generate(NullableService::class.java)
        val stub = files.single { it.name.endsWith("PortalStub") }.toString()
        val dispatcher = files.single { it.name.endsWith("PortalDispatcher") }.toString()

        assertTrue(Regex("""\w+: String\?""").containsMatchIn(stub), stub)
        assertTrue(Regex("""fun echo\([^:]+: String\?\): String\?""").containsMatchIn(stub), stub)
        assertTrue(Regex("""val \w+: String\?""").containsMatchIn(dispatcher), dispatcher)
    }

    @ParameterizedTest(name = "capability placement reports service method and nested property ({0})")
    @MethodSource("misplacedCapabilityServices")
    fun `capability placement reports service method and nested property`(
        service: Class<*>,
        path: String,
    ) {
        val failure = assertThrows(IllegalArgumentException::class.java) { PortalStubGenerator.generate(service) }
        assertTrue(failure.message!!.contains(service.name), failure.message)
        assertTrue(failure.message!!.contains(path), failure.message)
    }

    @ParameterizedTest(name = "computed or delegated constructor component rejected ({0})")
    @ValueSource(
        classes = [
            dev.mazewall.portal.codegen.testapi.ComputedDtoService::class,
            dev.mazewall.portal.codegen.testapi.DelegatedDtoService::class,
        ],
    )
    fun `computed and delegated constructor components are rejected`(service: Class<*>) {
        val failure = assertThrows(IllegalArgumentException::class.java) { PortalStubGenerator.generate(service) }
        assertTrue(failure.message!!.contains("constructor-backed"), failure.message)
    }

    @Test
    fun `host stub serializes strings and never mentions Impl`() {
        val files = PortalStubGenerator.generate(SampleGreeter::class.java)
        val stub = files.single { it.name == "SampleGreeterPortalStub" }.toString()
        val dispatcher = files.single { it.name == "SampleGreeterPortalDispatcher" }.toString()
        assertTrue(stub.contains("SampleGreeterPortalStub"))
        assertTrue(stub.contains("PortalWireBroker"))
        assertTrue(stub.contains("broker.invoke"))
        assertTrue(stub.contains("PortalMethod.Generated"))
        assertTrue(stub.contains("broker.invokeEncoded("), stub)
        assertTrue(stub.contains("replyProfile = ReplyBudgetProfile.STRUCTURED"), stub)
        assertTrue(stub.contains("replyProfile = ReplyBudgetProfile.FLAT_SCALAR"), stub)
        assertFalse(stub.contains("broker.newRequestWriter()"), stub)
        assertTrue(stub.contains("writer.string("), stub)
        assertFalse(stub.contains("PortalCodec.concat("), stub)
        assertTrue(stub.contains("GREET_METHOD_ID"))
        assertFalse(stub.contains("Impl("))
        assertTrue(dispatcher.contains("SampleGreeterPortalDispatcher"))
        assertTrue(dispatcher.contains(".greet"))
        assertTrue(dispatcher.contains("method: PortalMethod.Generated"))
        assertTrue(dispatcher.contains("PortalRequestWriter.forReply()"), dispatcher)
        assertFalse(dispatcher.contains("PortalCodec.concat("), dispatcher)
        assertTrue(dispatcher.contains("GREET_METHOD_ID"))
        assertFalse(dispatcher.contains("Impl("))
    }

    @Test
    fun `dispatcher exposes METHOD_IDS for worker registry bootstrap`() {
        val files = PortalStubGenerator.generate(SampleGreeter::class.java)
        val dispatcher = files.single { it.name == "SampleGreeterPortalDispatcher" }.toString()
        assertTrue(dispatcher.contains("val METHOD_IDS: IntArray"), "registry bootstrap needs METHOD_IDS")
        assertTrue(dispatcher.contains("public const val GREET_METHOD_ID: Int = "), "dispatcher should expose symbolic method ID constants")
        assertFalse(dispatcher.contains("private const val GREET_METHOD_ID"), "dispatcher method ID constants must match dispatcher visibility")
        // Ids must stay outside the builtin range (PortalMethods 1..4).
        val ids = Regex("const val [A-Z_]+_METHOD_ID: Int = ([\\d_]+)")
            .find(dispatcher)!!
            .groupValues[1]
            .let { listOf(it.replace("_", "").toInt()) }
        assertTrue(ids.isNotEmpty())
        assertTrue(ids.all { it >= 1000 }, "generated ids must not collide with builtins: $ids")
    }

    @Test
    fun `existing wire method ids remain stable`() {
        assertTrue(
            PortalStubGenerator.methodId(
                SampleGreeter::class.java,
                SampleGreeter::class.java.getMethod("greet", String::class.java),
            ) == 89_666_149,
        )
        assertTrue(
            PortalStubGenerator.methodId(
                SampleGreeter::class.java,
                SampleGreeter::class.java.getMethod("add", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType),
            ) == 281_796_506,
        )
    }

    @Test
    fun `record components are allowed`() {
        val files = PortalStubGenerator.generate(SampleGeom::class.java)
        val stub = files.single { it.name == "SampleGeomPortalStub" }.toString()
        assertTrue(stub.contains("p.x") || stub.contains("writer.int("))
        assertTrue(stub.contains("broker.invokeEncoded("), stub)
        assertFalse(stub.contains("PortalCodec.concat("))
    }

    @Test
    fun `ReadFd is attached not serialized`() {
        val files = PortalStubGenerator.generate(SampleFd::class.java)
        val stub = files.single { it.name == "SampleFdPortalStub" }.toString()
        val dispatcher = files.single { it.name == "SampleFdPortalDispatcher" }.toString()
        assertTrue(stub.contains("broker.invoke"))
        assertTrue(Regex("""PortalOperation<SampleFd, (?:Capability\.)?ReadFd, Int>""").containsMatchIn(stub), stub)
        assertTrue("grants = { argument -> listOf(argument) }" in stub, stub)
        assertFalse(stub.contains("string(fd)"))
        assertTrue(dispatcher.contains("Capability slot 0: fd"), dispatcher)
    }

    @ParameterizedTest(name = "unsupported parameter type rejected at generate time ({1})")
    @MethodSource("unsupportedParameterServices")
    fun `unsupported parameter type is rejected at generate time`(
        service: Class<*>,
        expectedTypeName: String,
    ) {
        val failure = assertThrows(IllegalArgumentException::class.java) {
            PortalStubGenerator.generate(service)
        }
        assertTrue(failure.message.orEmpty().contains(expectedTypeName), failure.message)
    }

    @Test
    fun `InputStream is accepted only with an explicit bounded snapshot adapter`() {
        val files = PortalStubGenerator.generate(SnapshotStream::class.java)
        val stub = files.single { it.name == "SnapshotStreamPortalStub" }.toString()
        val dispatcher = files.single { it.name == "SnapshotStreamPortalDispatcher" }.toString()

        assertTrue(stub.contains("writer.inputSnapshot(source, 64)"), stub)
        assertFalse(stub.contains("PortalInputSnapshot.capture("), stub)
        assertTrue(dispatcher.contains("reader.inputSnapshot(64)"), dispatcher)
        assertTrue(dispatcher.contains("requireMinCapabilityCount("), dispatcher)
        assertTrue(dispatcher.contains("withAuxiliaryDescriptors("), dispatcher)
        assertTrue(dispatcher.contains("closeAuxiliaryBlobs()"), dispatcher)
    }

    @OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
    interface BlobService {
        fun digest(
            blob: dev.mazewall.portal.PortalBlob,
            label: String,
        ): Long
    }

    @OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
    interface SnapshotBeforeBlobService {
        fun upload(
            @dev.mazewall.portal.PortalInputSnapshotAdapter(maximumBytes = 256_000) stream: java.io.InputStream,
            blob: dev.mazewall.portal.PortalBlob,
        ): Long
    }

    @Test
    fun `PortalBlob generates experimental opt-in, auxiliary descriptor check, and skips operation snapshot`() {
        val files = PortalStubGenerator.generate(BlobService::class.java)
        val stub = files.single { it.name.endsWith("BlobServicePortalStub") }.toString()
        val dispatcher = files.single { it.name.endsWith("BlobServicePortalDispatcher") }.toString()

        assertTrue(stub.contains("MazewallExperimental::class"), stub)
        assertTrue(stub.contains("writer.blob(blob)"), stub)
        assertFalse(stub.contains("_OPERATION"), stub)
        assertTrue(dispatcher.contains("MazewallExperimental::class"), dispatcher)
        assertTrue(dispatcher.contains("requireMinCapabilityCount("), dispatcher)
        assertTrue(dispatcher.contains("withAuxiliaryDescriptors("), dispatcher)
        assertTrue(dispatcher.contains("reader.portalBlob()"), dispatcher)
        assertTrue(dispatcher.contains("finally"), dispatcher)
        assertTrue(dispatcher.contains("closeAuxiliaryBlobs()"), dispatcher)

        val comboFiles = PortalStubGenerator.generate(SnapshotBeforeBlobService::class.java)
        val comboStub = comboFiles.single { it.name.endsWith("SnapshotBeforeBlobServicePortalStub") }.toString()
        assertTrue(comboStub.contains("writer.reserveBlobSlots(1)"), comboStub)
    }

    interface HostCallbackService {
        fun run(callback: Runnable): Int
    }

    @Test
    fun `uuid and instant are binary encoded while decimal stays bounded string`() {
        val files = PortalStubGenerator.generate(CommonScalarService::class.java)
        val stub = files.single { it.name == "CommonScalarServicePortalStub" }.toString()
        val dispatcher = files.single { it.name == "CommonScalarServicePortalDispatcher" }.toString()

        assertTrue(stub.contains("reader.uuid()"), stub)
        assertTrue(stub.contains("reader.instant()"), stub)
        assertTrue(stub.contains("reader.bigDecimal()"), stub)
        assertTrue(stub.contains("writer.uuid("), stub)
        assertTrue(stub.contains("writer.instant("), stub)
        assertTrue(dispatcher.contains("uuid("), dispatcher)
        assertTrue(dispatcher.contains("instant("), dispatcher)
        assertTrue(dispatcher.contains("toString()"), dispatcher)
    }

    @Test
    fun `enums are generated via deterministic wireNames varint ordinal`() {
        val files = PortalStubGenerator.generate(EnumService::class.java)
        val stub = files.single { it.name == "EnumServicePortalStub" }.toString()
        val dispatcher = files.single { it.name == "EnumServicePortalDispatcher" }.toString()

        assertTrue(stub.contains("enumValue(TransportKind::class.java)"), stub)
        assertTrue(stub.contains("writer.enumValue("), stub)
        assertTrue(dispatcher.contains("enumValue(TransportKind::class.java)"), dispatcher)
        assertTrue(dispatcher.contains("enumValue("), dispatcher)
        assertFalse(stub.contains(".name"), stub)
        assertFalse(dispatcher.contains(".name"), dispatcher)
        assertFalse(stub.contains("ordinal"), stub)
        assertFalse(dispatcher.contains("ordinal"), dispatcher)
    }

    @Test
    fun `generated host calls preserve the remote error envelope for declared application exceptions`() {
        val stub =
            PortalStubGenerator
                .generate(DeclaredExceptionService::class.java)
                .single { it.name == "DeclaredExceptionServicePortalStub" }
                .toString()

        assertTrue(stub.contains("_OPERATION"), stub)
        assertFalse(stub.contains("PortalDeclaredExceptionMapper"), stub)
        assertFalse(stub.contains("InvalidDocument::class"), stub)
    }

    @JvmRecord
    data class StructuredKey(
        val value: String,
    )

    interface StructuredKeyService {
        fun lookup(): Map<StructuredKey, String>
    }

    @Test
    fun `structured map keys fail contract generation with the key path`() {
        val failure = assertThrows(IllegalArgumentException::class.java) {
            PortalStubGenerator.generate(StructuredKeyService::class.java)
        }
        assertTrue(failure.message.orEmpty().contains("return.{key}"), failure.message)
        assertTrue(failure.message.orEmpty().contains("map key"), failure.message)
    }

    @Test
    fun `overloads have distinct generated wire identities`() {
        val files = PortalStubGenerator.generate(Overloads::class.java)
        val stub = files.single { it.name == "OverloadsPortalStub" }.toString()
        val dispatcher = files.single { it.name == "OverloadsPortalDispatcher" }.toString()

        assertTrue(stub.contains("override fun echo(s: String)"), stub)
        assertTrue(stub.contains("override fun echo(n: Int)"), stub)
        assertTrue("PortalOperation<Overloads, String, String>" in stub, stub)
        assertTrue("PortalOperation<Overloads, Int, String>" in stub, stub)
        assertTrue(dispatcher.contains("ECHO_METHOD_ID"), dispatcher)
        assertTrue(dispatcher.contains("ECHO_METHOD_ID_"), dispatcher)
    }

    @Test
    fun `effective inherited methods and override are generated once`() {
        val files = PortalStubGenerator.generate(InheritedService::class.java)
        val stub = files.single { it.name == "InheritedServicePortalStub" }.toString()
        val dispatcher = files.single { it.name == "InheritedServicePortalDispatcher" }.toString()

        assertTrue(stub.contains("override fun inherited"), stub)
        assertTrue(stub.contains("override fun overridden"), stub)
        assertTrue(dispatcher.split(".overridden(").size == 2, dispatcher)
        assertTrue(dispatcher.contains("PING_METHOD_ID"), dispatcher)
        assertTrue(dispatcher.contains("PING_METHOD_ID_"), dispatcher)
    }

    @Test
    fun `compiled schema collections reject mutation`() {
        val schema = PortalServiceSchema.compile(InheritedService::class.java)

        val methods = schema.methods as MutableList<*>
        assertThrows(UnsupportedOperationException::class.java) { methods.clear() }
        val parameters = schema.methods
            .first { it.method.name == "payload" }
            .request.parameters as MutableList<*>
        assertThrows(UnsupportedOperationException::class.java) { parameters.clear() }
    }

    @Test
    fun `hostile parameter names do not collide with generated locals`() {
        val stub =
            PortalStubGenerator
                .generate(InheritedService::class.java)
                .single { it.name == "InheritedServicePortalStub" }
                .toString()
        assertTrue(stub.contains("writer.string(payload)"), stub)
        assertTrue(stub.contains("val reader_"), stub)
        assertTrue(stub.contains("result_ ->"), stub)
    }

    @Test
    fun `pojo readers are validated and emitted explicitly`() {
        val stub =
            PortalStubGenerator
                .generate(ValidPojoService::class.java)
                .single { it.name == "ValidPojoServicePortalStub" }
                .toString()
        assertTrue(stub.contains(".getName()"), stub)
        assertTrue(stub.contains(".count()"), stub)
    }

    @Test
    fun `Kotlin data class readers are modeled and emitted as property access`() {
        val method = PortalServiceSchema.compile(KotlinDataDtoService::class.java).methods.single()
        val kind = method.request.parameters
            .single()
            .kind as Kind.RecordT
        assertTrue(kind.components.all { it.reader is Kind.Reader.KotlinProperty }, kind.toString())

        val stub =
            PortalStubGenerator
                .generate(KotlinDataDtoService::class.java)
                .single { it.name == "KotlinDataDtoServicePortalStub" }
                .toString()
        assertTrue(stub.contains(".name)"), stub)
        assertTrue(stub.contains(".count)"), stub)
        assertFalse(stub.contains(".getName()"), stub)
        assertFalse(stub.contains(".getCount()"), stub)
    }

    @Test
    fun `Kotlin JVM records use record component accessors`() {
        val method = PortalServiceSchema.compile(KotlinJvmRecordDtoService::class.java).methods.single()
        val kind = method.request.parameters
            .single()
            .kind as Kind.RecordT
        assertTrue(kind.components.all { it.reader is Kind.Reader.KotlinProperty }, kind.toString())

        val stub =
            PortalStubGenerator
                .generate(KotlinJvmRecordDtoService::class.java)
                .single { it.name == "KotlinJvmRecordDtoServicePortalStub" }
                .toString()
        assertTrue(stub.contains(".name)"), stub)
        assertTrue(stub.contains(".count)"), stub)
    }

    @Test
    fun `method id constant cannot be shadowed by its identically named parameter`() {
        val method = MethodIdShadowService::class.java.getMethod("pinned", String::class.java)
        assertTrue(PortalStubGenerator.methodId(MethodIdShadowService::class.java, method) == 280_813_063)

        val stub =
            PortalStubGenerator
                .generate(MethodIdShadowService::class.java)
                .single { it.name == "MethodIdShadowServicePortalStub" }
                .toString()
        assertTrue(stub.contains("pinned(PINNED_METHOD_ID: String)"), stub)
        assertTrue(stub.contains("PortalMethod.Generated(MethodIdShadowServicePortalStub.Companion.PINNED_METHOD_ID)"), stub)
    }

    @Test
    fun `pojo without readable constructor component is rejected`() {
        val ex =
            assertThrows(IllegalArgumentException::class.java) {
                PortalStubGenerator.generate(UnreadablePojoService::class.java)
            }
        assertTrue(ex.message!!.contains("readable accessor"), ex.message)
        assertTrue(ex.message!!.contains("hidden"), ex.message)
    }

    @Test
    fun `pojo reader with incompatible type is rejected`() {
        val ex =
            assertThrows(IllegalArgumentException::class.java) {
                PortalStubGenerator.generate(WrongReaderPojoService::class.java)
            }
        assertTrue(ex.message!!.contains("type-compatible"), ex.message)
        assertTrue(ex.message!!.contains("value"), ex.message)
    }

    @Test
    fun `write splits stub and dispatcher into different directories`() {
        val stubDir = kotlin.io.path
            .createTempDirectory("portal-stubs")
            .toFile()
        val dispatcherDir = kotlin.io.path
            .createTempDirectory("portal-dispatchers")
            .toFile()
        PortalStubGenerator.write(SampleGreeter::class.java, stubDir, dispatcherDir)
        val stubFiles = stubDir
            .walkTopDown()
            .filter { it.isFile }
            .map { it.name }
            .toList()
        val dispatcherFiles = dispatcherDir
            .walkTopDown()
            .filter { it.isFile }
            .map { it.name }
            .toList()
        assertTrue(stubFiles.any { it.contains("PortalStub") }, stubFiles.toString())
        assertTrue(dispatcherFiles.any { it.contains("PortalDispatcher") }, dispatcherFiles.toString())
        assertTrue(stubFiles.none { it.contains("PortalDispatcher") }, stubFiles.toString())
        assertTrue(dispatcherFiles.none { it.contains("PortalStub") }, dispatcherFiles.toString())
        val dispatcherSource = dispatcherDir.walkTopDown().first { it.isFile && it.name.contains("PortalDispatcher") }.readText()
        assertTrue(dispatcherSource.contains("GREET_METHOD_ID"), dispatcherSource)
        assertTrue(dispatcherSource.contains("when (method.wire)"), dispatcherSource)
    }

    @Test
    fun `plugin apply registers portal generation and diagnostic tasks`() {
        val project = ProjectBuilder.builder().build()
        project.plugins.apply(PortalCodegenPlugin::class.java)
        assertTrue(project.tasks.findByName("generatePortalStubs") != null)
        assertTrue(project.tasks.findByName("portalCheck") != null)
        assertTrue(project.tasks.findByName("portalDescribe") != null)
    }

    @Test
    fun `byte array and list contracts emit compilable ByteArray List and Map signatures`() {
        val files = PortalStubGenerator.generate(BinaryAndCollectionService::class.java)
        val stub = files.single { it.name == "BinaryAndCollectionServicePortalStub" }.toString()
        val dispatcher = files.single { it.name == "BinaryAndCollectionServicePortalDispatcher" }.toString()

        assertTrue(stub.contains("override fun echoBytes(value_: ByteArray): ByteArray"), stub)
        assertTrue(stub.contains("override fun echoReadOnly(values: List<ByteArray>): List<ByteArray>"), stub)
        assertTrue(stub.contains("override fun echoMutable(values: MutableList<ByteArray>): MutableList<ByteArray>"), stub)
        assertTrue(
            stub.contains("override fun echoNested(values: Map<String, List<ByteArray>>): MutableMap<String, MutableList<ByteArray>>"),
            stub,
        )
        assertFalse(stub.contains("Array<Byte>"), stub)
        assertFalse(dispatcher.contains("Array<Byte>"), dispatcher)
    }

    @Test
    fun `generated stubs and dispatchers emit strict capability context and exhaustion checks`() {
        val files = PortalStubGenerator.generate(StrictContractService::class.java)
        val stub = files.single { it.name == "StrictContractServicePortalStub" }.toString()
        val dispatcher = files.single { it.name == "StrictContractServicePortalDispatcher" }.toString()

        assertTrue(dispatcher.contains("PortalCodec.requireCapabilityCount(granted.size, 1,"), dispatcher)
        assertTrue(dispatcher.contains("PortalCodec.requireCapabilityCount(granted.size, 0,"), dispatcher)
        assertTrue(dispatcher.contains("reader.inContext(\"label\")"), dispatcher)
        assertTrue(dispatcher.contains("reader.requireExhausted()"), dispatcher)
        assertTrue(dispatcher.contains("reader.map("), dispatcher)
        assertTrue(stub.contains("broker.invokeValidated("), stub)
        assertTrue(stub.contains("PortalCodec.Reader(result,"), stub)
        assertTrue(stub.contains(".requireExhausted()"), stub)
        assertTrue(stub.contains("reader.map("), stub)
        assertTrue(stub.contains("reader.inContext(\"label\")"), stub)
        assertTrue(stub.contains("({ StrictDto("), stub)
        assertTrue(stub.contains("broker.invokeReconstructed("), stub)
    }

    @Test
    fun `publisher rejects overlapping equal relative and symlinked output paths before mutating sentinels`() {
        val root = createTempDirectory("portal-publisher-overlap-")
        try {
            val childDest = dirWithFile(root.resolve("output/child"), "child.sentinel", "old-child")
            val parentSentinel = root.resolve("output/parent.sentinel")
            Files.writeString(parentSentinel, "old-parent")
            val childSentinel = childDest.resolve("child.sentinel")
            val stageA = dirWithFile(root.resolve("stage-a"), "new-a", "a")
            val stageB = dirWithFile(root.resolve("stage-b"), "new-b", "b")
            val symlinkAlias = root.resolve("link-output")
            Files.createSymbolicLink(symlinkAlias, root.resolve("output"))

            listOf(
                listOf(stageA to childDest, stageB to root.resolve("output")),
                listOf(stageA to root.resolve("output"), stageB to childDest),
                listOf(stageA to childDest, stageB to childDest.resolve("../child")),
                listOf(stageA to childDest, stageB to symlinkAlias),
                listOf(stageA to root.resolve("output"), root.resolve("output/nested-stage") to root.resolve("other-dest")),
            ).forEach { invalidPlan ->
                val failure = assertThrows(IllegalArgumentException::class.java) {
                    GeneratedOutputPublisher.publish(invalidPlan)
                }
                val message = failure.message.orEmpty()
                assertTrue(message.contains("overlap") || message.contains("distinct"), message)
                assertTrue(Files.readString(parentSentinel) == "old-parent")
                assertTrue(Files.readString(childSentinel) == "old-child")
            }
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `publisher restores dangling output links on rollback and retires their successful backups`() {
        val root = createTempDirectory("portal-publisher-links-")
        try {
            val missing = root.resolve("missing-target")
            val destination = Files.createSymbolicLink(root.resolve("previous-output"), missing)
            val stage = Files.writeString(root.resolve("staged-output"), "new-output")
            val laterStage = Files.writeString(root.resolve("staged-later"), "new-later")
            val failure = IOException("later publication refused")

            val thrown = assertThrows(IOException::class.java) {
                GeneratedOutputPublisher.publish(
                    outputs = listOf(stage to destination, laterStage to root.resolve("later-output")),
                    moveDirectory = { from, to ->
                        if (from == laterStage) throw failure
                        Files.move(from, to, ATOMIC_MOVE)
                    },
                )
            }
            assertSame(failure, thrown)
            assertTrue(Files.isSymbolicLink(destination))
            assertTrue(Files.readSymbolicLink(destination) == missing)

            val replacement = Files.writeString(root.resolve("staged-replacement"), "replacement")
            GeneratedOutputPublisher.publish(listOf(replacement to destination))
            assertTrue(Files.readString(destination) == "replacement")
            assertFalse(Files.exists(missing))
            Files.list(root).use { paths ->
                assertFalse(paths.anyMatch { ".backup-" in it.fileName.toString() })
            }
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `publisher retains the same failure and rolls back earlier outputs`() {
        val root = createTempDirectory("portal-publisher-repeated-failure-")
        try {
            val first = dirWithFile(root.resolve("first"), "old", "first")
            val last = dirWithFile(root.resolve("last"), "old", "last")
            val firstStage = dirWithFile(root.resolve("stage-first"), "new", "first")
            val lastStage = dirWithFile(root.resolve("stage-last"), "new", "last")
            val failure = IOException("publication and rollback refused")

            val thrown = assertThrows(IOException::class.java) {
                GeneratedOutputPublisher.publish(
                    outputs = listOf(firstStage to first, lastStage to last),
                    moveDirectory = { from, to ->
                        if (from == lastStage || (to == last && ".backup-" in from.fileName.toString())) throw failure
                        Files.move(from, to)
                    },
                )
            }
            assertSame(failure, thrown)
            assertTrue(thrown.suppressed.isEmpty())
            assertTrue(Files.readString(first.resolve("old")) == "first")
            assertFalse(Files.exists(first.resolve("new")))
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `publisher records the same rollback exception only once`() {
        val root = createTempDirectory("portal-publisher-duplicate-failure-")
        try {
            val outputs = (1..3).map { index ->
                dirWithFile(root.resolve("stage-$index"), "new", "$index") to dirWithFile(root.resolve("output-$index"), "old", "$index")
            }
            val publishFailure = IOException("last publication refused")
            val rollbackFailure = IOException("rollback refused twice")

            val thrown = assertThrows(IOException::class.java) {
                GeneratedOutputPublisher.publish(
                    outputs = outputs,
                    moveDirectory = { from, to ->
                        if (from == outputs.last().first) throw publishFailure
                        if (".backup-" in from.fileName.toString() && to != outputs.first().second) throw rollbackFailure
                        Files.move(from, to)
                    },
                )
            }
            assertSame(publishFailure, thrown)
            assertSame(rollbackFailure, thrown.suppressed.single())
            assertTrue(Files.readString(outputs.first().second.resolve("old")) == "1")
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `publisher preserves prior sentinels on move failures and preserves primary and fatal errors across cleanup`() {
        val root = createTempDirectory("portal-publisher-faults-")
        try {
            val destA = dirWithFile(root.resolve("dest-a"), "sentinel-a", "old-a")
            val destB = dirWithFile(root.resolve("dest-b"), "sentinel-b", "old-b")
            val stageA = dirWithFile(root.resolve("stage-a"), "fresh-a", "new-a")
            val stageB = dirWithFile(root.resolve("stage-b"), "fresh-b", "new-b")

            // Failure during backup of second entry restores first destination sentinel via rollback.
            var backupFaultCount = 0
            val backupFailure = assertThrows(IOException::class.java) {
                GeneratedOutputPublisher.publish(
                    outputs = listOf(stageA to destA, stageB to destB),
                    moveDirectory = { src, dst ->
                        backupFaultCount++
                        if (backupFaultCount == 3) throw IOException("injected backup failure on B")
                        Files.move(src, dst)
                    },
                )
            }
            assertTrue(backupFailure.message == "injected backup failure on B")
            assertTrue(Files.readString(destA.resolve("sentinel-a")) == "old-a")
            assertTrue(Files.readString(destB.resolve("sentinel-b")) == "old-b")

            // Failure during second publication restores first destination sentinel via rollback.
            val stageA1 = dirWithFile(root.resolve("stage-a1"), "fresh-a", "new-a")
            val stageB1 = dirWithFile(root.resolve("stage-b1"), "fresh-b", "new-b")
            var moveCount = 0
            val rollbackSuccess = assertThrows(IOException::class.java) {
                GeneratedOutputPublisher.publish(
                    outputs = listOf(stageA1 to destA, stageB1 to destB),
                    moveDirectory = { src, dst ->
                        moveCount++
                        if (moveCount == 4) throw IOException("injected publish failure on B")
                        Files.move(src, dst)
                    },
                )
            }
            assertTrue(rollbackSuccess.message == "injected publish failure on B")
            assertTrue(Files.readString(destA.resolve("sentinel-a")) == "old-a")
            assertTrue(Files.readString(destB.resolve("sentinel-b")) == "old-b")
            assertFalse(Files.exists(destA.resolve("fresh-a")))

            // Rollback failure attaches suppressed exception to primary failure; fatal Error during rollback wins.
            val stageA2 = dirWithFile(root.resolve("stage-a2"), "fresh-a2", "new-a2")
            val stageB2 = dirWithFile(root.resolve("stage-b2"), "fresh-b2", "new-b2")
            val suppressedRollback = assertThrows(IOException::class.java) {
                var calls = 0
                GeneratedOutputPublisher.publish(
                    outputs = listOf(stageA2 to destA, stageB2 to destB),
                    moveDirectory = { src, dst ->
                        calls++
                        if (calls == 4) throw IOException("primary publish failure")
                        if (src.fileName.toString().startsWith(".")) throw IOException("rollback move failed")
                        Files.move(src, dst)
                    },
                )
            }
            assertTrue(suppressedRollback.message == "primary publish failure")
            assertTrue(suppressedRollback.suppressed.any { it.message == "rollback move failed" })

            val fatalRollback = assertThrows(AssertionError::class.java) {
                var calls = 0
                val destD = dirWithFile(root.resolve("dest-d"), "sentinel-d", "old-d")
                val destE = dirWithFile(root.resolve("dest-e"), "sentinel-e", "old-e")
                val stageD = dirWithFile(root.resolve("stage-d"), "fresh-d", "new-d")
                val stageE = dirWithFile(root.resolve("stage-e"), "fresh-e", "new-e")
                GeneratedOutputPublisher.publish(
                    outputs = listOf(stageD to destD, stageE to destE),
                    moveDirectory = { src, dst ->
                        calls++
                        if (calls == 4) throw IOException("primary failure")
                        if (src.fileName.toString().startsWith(".")) throw AssertionError("fatal rollback error")
                        Files.move(src, dst)
                    },
                )
            }
            assertTrue(fatalRollback.message == "fatal rollback error")
            assertTrue(fatalRollback.suppressed.any { it.message == "primary failure" })

            val stageA3 = dirWithFile(root.resolve("stage-a3"), "fresh-a3", "new-a3")
            val destC = dirWithFile(root.resolve("dest-c"), "sentinel-c", "old-c")
            val cleanupError = assertThrows(AssertionError::class.java) {
                GeneratedOutputPublisher.publish(
                    outputs = listOf(stageA3 to destC),
                    deleteDirectory = { throw AssertionError("fatal backup delete error") },
                )
            }
            assertTrue(cleanupError.message == "fatal backup delete error")
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `record with generic list generates bounded collection reader and writer`() {
        val files = PortalStubGenerator.generate(dev.mazewall.portal.codegen.testapi.NamesRecordService::class.java)
        val stub = files.single { it.name.endsWith("PortalStub") }.toString()
        val dispatcher = files.single { it.name.endsWith("PortalDispatcher") }.toString()

        assertTrue(stub.contains("writer.list(names.values())"), stub)
        assertTrue(dispatcher.contains("reader.inContext(\"values\")"), dispatcher)
    }

    private fun dirWithFile(
        dir: Path,
        fileName: String,
        content: String,
    ): Path {
        Files.createDirectories(dir)
        Files.writeString(dir.resolve(fileName), content)
        return dir
    }

    private companion object {
        @JvmStatic
        fun misplacedCapabilityServices(): Stream<Arguments> =
            Stream.of(
                Arguments.of(dev.mazewall.portal.codegen.testapi.ReturnedFdService::class.java, "acquire.return"),
                Arguments.of(dev.mazewall.portal.codegen.testapi.NestedFdService::class.java, "consume.value.fd"),
            )

        @JvmStatic
        fun unsupportedParameterServices(): Stream<Arguments> =
            Stream.of(
                Arguments.of(BadStream::class.java, "java.io.InputStream"),
                Arguments.of(HostCallbackService::class.java, "java.lang.Runnable"),
            )
    }
}

private interface CommonScalarService {
    fun uuid(value: java.util.UUID): java.util.UUID

    fun instant(value: java.time.Instant): java.time.Instant

    fun decimal(value: java.math.BigDecimal): java.math.BigDecimal
}

private interface EnumService {
    fun echo(value: TransportKind): TransportKind
}

private interface DeclaredExceptionService {
    @Throws(InvalidDocument::class)
    fun parse(value: String): String
}

private class InvalidDocument(
    message: String,
) : Exception(message)

private enum class TransportKind { FIRST, SECOND }
