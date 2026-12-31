@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.codegen

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.processor.internal.PortalNativeDispatcherEmitter
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.worker.PortalNativeDispatcher
import fixture.nativeadapter.CallbackParamNativeContract
import fixture.nativeadapter.CallbackParamNativeContractImpl
import fixture.nativeadapter.CheckedCtorDtoContract
import fixture.nativeadapter.CheckedCtorDtoContractImpl
import fixture.nativeadapter.DeferredCheckedTag
import fixture.nativeadapter.DeferredDtoContract
import fixture.nativeadapter.DeferredDtoContractImpl
import fixture.nativeadapter.FullKotlinNativeContract
import fixture.nativeadapter.FullKotlinNativeContractImpl
import fixture.nativeadapter.HandleParamNativeContract
import fixture.nativeadapter.HandleParamNativeContractImpl
import fixture.nativeadapter.HandleReturningNativeContract
import fixture.nativeadapter.HandleReturningNativeContractImpl
import fixture.nativeadapter.InheritedGenericHandleContract
import fixture.nativeadapter.InheritedGenericHandleContractImpl
import fixture.nativeadapter.MissingNoArgImpl
import fixture.nativeadapter.NativeAdapterDetailedException
import fixture.nativeadapter.NativeAdapterDomainException
import fixture.nativeadapter.NativeAdapterJvmPoint
import fixture.nativeadapter.NativeAdapterOutcome
import fixture.nativeadapter.NativeAdapterPriority
import fixture.nativeadapter.NativeAdapterTag
import fixture.nativeadapter.NullableBlobNativeContract
import fixture.nativeadapter.NullableBlobNativeContractImpl
import fixture.nativeadapter.NullableReadFdNativeContract
import fixture.nativeadapter.NullableReadFdNativeContractImpl
import fixture.nativeadapter.NullableTypeArgNativeContract
import fixture.nativeadapter.NullableTypeArgNativeContractImpl
import fixture.nativeadapter.SampleNativeCallback
import fixture.nativeadapter.SampleNativeCallbackImpl
import fixture.nativeadapter.SampleNativeHandle
import fixture.nativeadapter.SampleNativeHandleImpl
import fixture.nativeadapter.SingletonObjectImpl
import fixture.nativeadapter.SuspendHandleNativeContract
import fixture.nativeadapter.SuspendHandleNativeContractImpl
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.StringWriter
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.tools.StandardLocation
import javax.tools.ToolProvider
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine

class PortalNativeModelAdapterTest {
    @Test
    fun `pure Kotlin contract achieves exact RuntimeSchemaCompiler parity and live wire round-trip`(
        @TempDir tempDir: Path,
    ) {
        val spec =
            PortalNativeModelAdapter.adapt(
                contract = FullKotlinNativeContract::class.java,
                implementation = FullKotlinNativeContractImpl::class.java,
            )
        val loopback = RuntimePortalSynthesizer.synthesizeLoopback(FullKotlinNativeContract::class.java)
        assertEquals(loopback.fingerprint, spec.schemaFingerprint)
        assertArrayEquals(loopback.dispatcher.methodIds, spec.methods().map { it.id() }.toIntArray())

        val source = PortalNativeDispatcherEmitter.emit(spec)
        for (forbidden in listOf("Class.forName", "getMethod", "enumConstants", "enumValue(", "MethodHandles")) {
            assertFalse(forbidden in source, "Emitted Java must not contain reflection token '$forbidden'")
        }
        val failCheckedSection = source.substring(source.indexOf("FullKotlinNativeContract.failChecked"))
        val detailedIdx = failCheckedSection.indexOf("instanceof fixture.nativeadapter.NativeAdapterDetailedException")
        val domainIdx = failCheckedSection.indexOf("instanceof fixture.nativeadapter.NativeAdapterDomainException")
        assertTrue(detailedIdx in 1 until domainIdx, "Most-specific exception must precede base exception:\n$failCheckedSection")

        val compiledDir = compileGeneratedJava(tempDir, spec.generatedPackageName(), spec.generatedSimpleName(), source)
        URLClassLoader(arrayOf(compiledDir.toUri().toURL()), javaClass.classLoader).use { loader ->
            val generatedClass = loader.loadClass(spec.generatedQualifiedName())
            assertEquals(loopback.fingerprint, generatedClass.getField("SCHEMA_FINGERPRINT").get(null))
            val dispatcher =
                generatedClass
                    .getConstructor(FullKotlinNativeContract::class.java)
                    .newInstance(FullKotlinNativeContractImpl()) as PortalNativeDispatcher

            val broker =
                LoopbackPortalWireBroker { method, payload, granted ->
                    dispatchTranslatingErrors(dispatcher, method, payload, granted)
                }
            val stub = loopback.instantiateStub(broker)

            assertEquals(42, stub.add(17, 25))
            assertNull(stub.nullableEcho(null))
            assertEquals("MAZEWALL", stub.nullableEcho("mazewall"))
            assertEquals("kotlin-default-v5", stub.defaultGreeting())

            val tag1 = NativeAdapterTag("k1", null)
            val tag2 = NativeAdapterTag("k2", "note-2")
            assertEquals(NativeAdapterTag("k1!", null), stub.echoGeneric(tag1))
            assertEquals(listOf(tag2, tag1), stub.echoGenericList(listOf(tag1, tag2)))

            val rich =
                NativeAdapterOutcome.Rich(
                    summary = "hello",
                    priority = NativeAdapterPriority.URGENT,
                    tags = listOf(tag1, tag2),
                    labels = setOf("alpha", "beta"),
                    primary = Optional.of(tag2),
                    byPriority = mapOf(NativeAdapterPriority.LOW to listOf(tag1)),
                    point = NativeAdapterJvmPoint(10, 20, "origin"),
                    score = null,
                )
            val transformed = stub.transform(rich) as NativeAdapterOutcome.Rich
            assertEquals("adapted:hello", transformed.summary)
            assertEquals(NativeAdapterPriority.URGENT, transformed.priority)
            assertEquals(listOf(tag1, tag2), transformed.tags)
            assertEquals(setOf("alpha", "beta"), transformed.labels)
            assertEquals(Optional.of(tag2), transformed.primary)
            assertEquals(listOf(tag1), transformed.byPriority[NativeAdapterPriority.LOW])
            assertEquals(NativeAdapterJvmPoint(11, 22, "origin"), transformed.point)
            assertNull(transformed.score)
            assertEquals(NativeAdapterOutcome.Empty, stub.transform(NativeAdapterOutcome.Empty))

            val inputBytes = byteArrayOf(1, 2, 3, 4, 5)
            PortalBlob.fromBytes(inputBytes).use { blobIn ->
                stub.transformBlob(blobIn, 0x5A).use { blobOut ->
                    val actual = blobOut.asInputStream().use { it.readAllBytes() }
                    val expected = ByteArray(inputBytes.size) { i -> (inputBytes[i].toInt() xor 0x5A).toByte() }
                    assertArrayEquals(expected, actual)
                }
            }
            assertEquals(5, stub.snapshotLength(ByteArrayInputStream(byteArrayOf(9, 8, 7, 6, 5))))

            assertEquals("ok", stub.failChecked(0))
            val detailed = assertThrows(NativeAdapterDetailedException::class.java) { stub.failChecked(1) }
            assertEquals("detailed-boom", detailed.message)
            val base = assertThrows(NativeAdapterDomainException::class.java) { stub.failChecked(2) }
            assertEquals(NativeAdapterDomainException::class.java, base.javaClass)
            assertEquals("base-boom", base.message)
            val undeclared = assertThrows(PortalRemoteCallException::class.java) { stub.failChecked(3) }
            assertTrue("undeclared-boom" in undeclared.message.orEmpty(), undeclared.message)

            assertEquals("async:Ada", runSuspend { stub.asyncGreet("Ada") })
            assertNull(runSuspend { stub.asyncNullable(null) })
            assertEquals("ok", runSuspend { stub.asyncNullable("ok") })
            runSuspend { stub.asyncPing() }
            val asyncEx = assertThrows(NativeAdapterDomainException::class.java) { runSuspend { stub.asyncFail() } }
            assertEquals("async-domain-fail", asyncEx.message)

            // Overloaded suspend methods with primitive Int vs nullable Int? must bind to their distinct JVM overloads.
            assertEquals("prim:7", runSuspend { stub.overloaded(7) })
            assertEquals("boxed:7", runSuspend { stub.overloaded(7 as Int?) })
            assertEquals("boxed:null", runSuspend { stub.overloaded(null) })
        }
    }

    @Test
    fun `emitted dispatcher defers DTO construction until after requireExhausted`(
        @TempDir tempDir: Path,
    ) {
        val spec =
            PortalNativeModelAdapter.adapt(
                contract = DeferredDtoContract::class.java,
                implementation = DeferredDtoContractImpl::class.java,
            )
        val source = PortalNativeDispatcherEmitter.emit(spec)
        val compiledDir = compileGeneratedJava(tempDir, spec.generatedPackageName(), spec.generatedSimpleName(), source)
        URLClassLoader(arrayOf(compiledDir.toUri().toURL()), javaClass.classLoader).use { loader ->
            val generatedClass = loader.loadClass(spec.generatedQualifiedName())
            val dispatcher =
                generatedClass
                    .getConstructor(DeferredDtoContract::class.java)
                    .newInstance(DeferredDtoContractImpl()) as PortalNativeDispatcher
            val methodId = spec.methods().single().id()
            val validPayload = PortalCodec.encodeString("good")
            val trailingGarbage = validPayload + byteArrayOf(0x7F)

            DeferredCheckedTag.CONSTRUCTOR_CALLS.set(0)
            assertThrows(PortalMalformedPayloadException::class.java) {
                dispatcher.dispatch(methodId, trailingGarbage, emptyList())
            }
            assertEquals(0, DeferredCheckedTag.CONSTRUCTOR_CALLS.get(), "DTO constructor must not run on trailing bytes")

            val reply = dispatcher.dispatch(methodId, validPayload, emptyList())
            assertEquals(1, DeferredCheckedTag.CONSTRUCTOR_CALLS.get())
            assertEquals("good", PortalCodec.Reader(reply).string())
        }
    }

    @Test
    fun `fails closed on PortalHandle across direct, generic, and suspend contracts`() {
        val pairs =
            listOf(
                SampleNativeHandle::class.java to SampleNativeHandleImpl::class.java,
                HandleReturningNativeContract::class.java to HandleReturningNativeContractImpl::class.java,
                HandleParamNativeContract::class.java to HandleParamNativeContractImpl::class.java,
                InheritedGenericHandleContract::class.java to InheritedGenericHandleContractImpl::class.java,
                SuspendHandleNativeContract::class.java to SuspendHandleNativeContractImpl::class.java,
            )
        for ((contract, impl) in pairs) {
            val err =
                assertThrows(IllegalArgumentException::class.java) {
                    PortalNativeModelAdapter.adapt(contract, impl)
                }
            assertTrue("@PortalHandle" in err.message.orEmpty(), "Expected @PortalHandle rejection for ${contract.name}: ${err.message}")
        }
    }

    @Test
    fun `fails closed on PortalCallback annotated contract and parameter`() {
        val pairs =
            listOf(
                CallbackParamNativeContract::class.java to CallbackParamNativeContractImpl::class.java,
                SampleNativeCallback::class.java to SampleNativeCallbackImpl::class.java,
            )
        for ((contract, impl) in pairs) {
            val err =
                assertThrows(IllegalArgumentException::class.java) {
                    PortalNativeModelAdapter.adapt(contract, impl)
                }
            assertTrue("@PortalCallback" in err.message.orEmpty(), "Expected @PortalCallback rejection for ${contract.name}: ${err.message}")
        }
    }

    @Test
    fun `fails closed on invalid DTOs, nullable resources, and invalid implementations`() {
        val checkedCtorErr =
            assertThrows(IllegalArgumentException::class.java) {
                PortalNativeModelAdapter.adapt(CheckedCtorDtoContract::class.java, CheckedCtorDtoContractImpl::class.java)
            }
        assertTrue("checked exception" in checkedCtorErr.message.orEmpty(), checkedCtorErr.message)

        assertThrows(IllegalArgumentException::class.java) {
            PortalNativeModelAdapter.adapt(NullableReadFdNativeContract::class.java, NullableReadFdNativeContractImpl::class.java)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalNativeModelAdapter.adapt(NullableBlobNativeContract::class.java, NullableBlobNativeContractImpl::class.java)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalNativeModelAdapter.adapt(NullableTypeArgNativeContract::class.java, NullableTypeArgNativeContractImpl::class.java)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalNativeModelAdapter.adapt(DeferredDtoContract::class.java, MissingNoArgImpl::class.java)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalNativeModelAdapter.adapt(DeferredDtoContract::class.java, SingletonObjectImpl::class.java)
        }
    }

    @Test
    fun `GeneratePortalNativeWorkersTask emits custom entrypoint names and rejects collisions`(
        @TempDir tempDir: Path,
    ) {
        val project = ProjectBuilder.builder().withProjectDir(tempDir.toFile()).build()
        val task = project.tasks.register("genNative", GeneratePortalNativeWorkersTask::class.java).get()
        val outDir = tempDir.resolve("generated-native")
        task.contractClasses.put("alpha", DeferredDtoContract::class.java.name)
        task.implementationClasses.put("alpha", DeferredDtoContractImpl::class.java.name)
        task.entrypointClassNames.put("alpha", "custom.pkg.AlphaWorkerMain")
        task.outputDir.set(outDir.toFile())
        task.generate()

        val emitted = outDir.resolve("custom/pkg/AlphaWorkerMain.java")
        assertTrue(Files.isRegularFile(emitted), "Expected emitted source at $emitted")
        val content = Files.readString(emitted)
        assertTrue("package custom.pkg;" in content)
        assertTrue("public final class AlphaWorkerMain implements dev.mazewall.portal.worker.PortalNativeDispatcher" in content)

        task.contractClasses.put("beta", DeferredDtoContract::class.java.name)
        task.implementationClasses.put("beta", DeferredDtoContractImpl::class.java.name)
        task.entrypointClassNames.put("beta", "custom.pkg.AlphaWorkerMain")
        val collision = assertThrows(IllegalArgumentException::class.java) { task.generate() }
        assertTrue("collision" in collision.message.orEmpty(), collision.message)
    }

    private fun compileGeneratedJava(
        tempDir: Path,
        packageName: String,
        simpleName: String,
        source: String,
    ): Path {
        val srcRoot = Files.createTempDirectory(tempDir, "gen-src-")
        val outRoot = Files.createTempDirectory(tempDir, "gen-classes-")
        val pkgDir = if (packageName.isEmpty()) srcRoot else Files.createDirectories(srcRoot.resolve(packageName.replace('.', '/')))
        val javaFile = pkgDir.resolve("$simpleName.java")
        Files.writeString(javaFile, source)
        compileJavaFiles(listOf(javaFile), outRoot)
        return outRoot
    }

    private fun compileJavaFiles(
        files: List<Path>,
        outRoot: Path,
    ) {
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "System JDK javac required" }
        val cp = System.getProperty("java.class.path")
        compiler.getStandardFileManager(null, null, null).use { fm ->
            fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, listOf(outRoot))
            val errors = StringWriter()
            val task =
                compiler.getTask(
                    errors,
                    fm,
                    null,
                    listOf("-parameters", "-classpath", cp),
                    null,
                    fm.getJavaFileObjectsFromPaths(files),
                )
            assertTrue(task.call() == true, "javac compilation failed:\n$errors")
        }
    }

    private fun <T> runSuspend(block: suspend () -> T): T {
        val future = CompletableFuture<T>()
        block.startCoroutine(
            object : Continuation<T> {
                override val context: CoroutineContext = EmptyCoroutineContext

                override fun resumeWith(result: Result<T>) {
                    result.fold(
                        onSuccess = { future.complete(it) },
                        onFailure = { future.completeExceptionally(it) },
                    )
                }
            },
        )
        return try {
            future.get(10, TimeUnit.SECONDS)
        } catch (wrapped: java.util.concurrent.ExecutionException) {
            throw wrapped.cause ?: wrapped
        }
    }

    private fun dispatchTranslatingErrors(
        dispatcher: PortalNativeDispatcher,
        method: PortalMethod,
        payload: ByteArray,
        granted: List<Capability.ReadFd>,
    ): ByteArray =
        try {
            dispatcher.dispatch((method as PortalMethod.Generated).wire, payload, granted)
        } catch (declared: PortalDeclaredExceptionMapper.DeclaredFailure) {
            throw PortalRemoteCallException(
                declared.cause.javaClass.name,
                declared.cause.message.orEmpty(),
                emptyList(),
                declared.declaredIndex,
            )
        } catch (malformed: PortalMalformedPayloadException) {
            throw malformed
        } catch (runtime: RuntimeException) {
            throw PortalRemoteCallException(
                runtime.javaClass.name,
                runtime.message.orEmpty(),
                emptyList(),
                PortalDeclaredExceptionMapper.UNDECLARED_INDEX,
            )
        }
}
