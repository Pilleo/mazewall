package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.spi.schema.RuntimeCodecClassGenerator
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.ReplyBudgetProfile
import jdk.jfr.Recording
import jdk.jfr.consumer.RecordingFile
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import unit.adapter.AdaptedEnvelope
import unit.adapter.AdaptedService
import unit.adapter.AdaptedServiceImpl
import unit.adapter.AsyncGreetingService
import unit.adapter.AsyncGreetingServiceImpl
import unit.adapter.ThirdPartyValue
import unit.adapter.WireRecord
import java.io.FileNotFoundException
import java.io.IOException
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.text.ParseException
import java.time.Duration
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.intrinsics.COROUTINE_SUSPENDED
import kotlin.coroutines.startCoroutine

@OptIn(MazewallInternal::class)
internal class PortalTypeAdapterAndExceptionTest {
    @Test
    fun `reconstructs declared ParseException via ordinal tag and fails closed for undeclared or invalid tags`() {
        val declared: Array<Class<out Throwable>> = arrayOf(ParseException::class.java)
        val tagged = PortalRemoteCallException("ignored.wire.Type", "bad syntax at token", emptyList(), declaredIndex = 0)

        val parsed =
            assertThrows(ParseException::class.java) {
                PortalDeclaredExceptionMapper.rethrow(tagged, tagged.declaredIndex, declared)
            }
        assertEquals("bad syntax at token", parsed.message)

        // Binary-compatible 2-arg overload honors non-negative ordinal tags too.
        val parsedViaLegacyOverload =
            assertThrows(ParseException::class.java) {
                PortalDeclaredExceptionMapper.rethrow(tagged, declared)
            }
        assertEquals("bad syntax at token", parsedViaLegacyOverload.message)

        // Undeclared tag (-1) on ordinal overload must NEVER fall back to remoteType string matching.
        val untaggedMatchingName = PortalRemoteCallException(ParseException::class.java.name, "spoofed", emptyList(), declaredIndex = -1)
        val untaggedThrown =
            assertThrows(PortalRemoteCallException::class.java) {
                PortalDeclaredExceptionMapper.rethrow(untaggedMatchingName, untaggedMatchingName.declaredIndex, declared)
            }
        assertSame(untaggedMatchingName, untaggedThrown)

        // Out-of-range ordinal tag fails closed as PortalRemoteCallException.
        val outOfRange = PortalRemoteCallException(ParseException::class.java.name, "oor", emptyList(), declaredIndex = 3)
        val outOfRangeThrown =
            assertThrows(PortalRemoteCallException::class.java) {
                PortalDeclaredExceptionMapper.rethrow(outOfRange, outOfRange.declaredIndex, declared)
            }
        assertSame(outOfRange, outOfRangeThrown)

        // PortalRemoteFailureCodec round-trips declaredIndex and rejects negative values below -1.
        val encoded = PortalRemoteFailureCodec.encode(PortalRemoteFailure(ParseException::class.java.name, "bad", listOf("A.b(A.java:1)"), declaredIndex = 2))
        val decoded = PortalRemoteFailureCodec.decode(encoded)
        assertEquals(2, decoded.declaredIndex)
        val defaultEncoded = PortalRemoteFailureCodec.encode(PortalRemoteFailure(ParseException::class.java.name, "bad"))
        assertEquals(-1, PortalRemoteFailureCodec.decode(defaultEncoded).declaredIndex)
        assertThrows(IllegalArgumentException::class.java) {
            PortalRemoteFailure(ParseException::class.java.name, "bad", emptyList(), declaredIndex = -2)
        }
    }

    @Test
    fun `round trips declared checked exceptions including subclass hierarchy through synthesized stub and dispatcher`(
        @TempDir tempDir: Path,
    ) {
        val jar = compileJavaJar(tempDir, "checked-exc.jar", checkedExceptionSources())
        URLClassLoader(arrayOf(jar.toUri().toURL()), PortalTypeAdapterAndExceptionTest::class.java.classLoader).use { loader ->
            val contract = loader.loadClass("unit.exc.ParserService")
            val implClass = loader.loadClass("unit.exc.ParserServiceImpl")
            val schema = RuntimeSchemaCompiler.compile(contract)
            val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(contract, schema.fingerprint)
            val impl = implClass.getConstructor().newInstance()
            val stub = RuntimeCodecClassGenerator.instantiateStub(
                contract,
                RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
                ErrorTranslatingLoopbackBroker(dispatcher, impl),
            )

            val parse = contract.getMethod("parse", String::class.java)
            val parseError =
                checkNotNull(
                    assertThrows(ReflectiveOperationException::class.java) {
                        parse.invoke(stub, "bad-token")
                    }.cause,
                )
            assertEquals(ParseException::class.java, parseError::class.java)
            assertEquals("unexpected bad-token", parseError.message)

            // FileNotFoundException extends IOException; catch ordering must preserve the more specific subclass tag.
            val readFile = contract.getMethod("readFile", String::class.java)
            val missing =
                checkNotNull(
                    assertThrows(ReflectiveOperationException::class.java) {
                        readFile.invoke(stub, "missing")
                    }.cause,
                )
            assertEquals(FileNotFoundException::class.java, missing::class.java)
            assertEquals("missing file", missing.message)

            val io =
                checkNotNull(
                    assertThrows(ReflectiveOperationException::class.java) {
                        readFile.invoke(stub, "io")
                    }.cause,
                )
            assertEquals(IOException::class.java, io::class.java)
            assertEquals("disk error", io.message)

            // Undeclared exception stays PortalRemoteCallException with declaredIndex = -1.
            val undeclared =
                checkNotNull(
                    assertThrows(ReflectiveOperationException::class.java) {
                        parse.invoke(stub, "undeclared")
                    }.cause,
                )
            assertEquals(PortalRemoteCallException::class.java, undeclared::class.java)
            assertEquals(-1, (undeclared as PortalRemoteCallException).declaredIndex)
        }
    }

    @Test
    fun `executes Kotlin suspend contract without blocking caller or pinning virtual-thread carriers`() {
        val schema = RuntimeSchemaCompiler.compile(AsyncGreetingService::class.java)
        val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(AsyncGreetingService::class.java, schema.fingerprint)
        val impl = AsyncGreetingServiceImpl()
        val gate = CountDownLatch(1)
        val started = CountDownLatch(1)
        val gatedBroker =
            ErrorTranslatingLoopbackBroker(dispatcher, impl) {
                started.countDown()
                check(gate.await(5, TimeUnit.SECONDS))
            }
        val gatedStub = RuntimeCodecClassGenerator.instantiateStub(
            AsyncGreetingService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            gatedBroker,
        )

        // Calling suspend fun returns COROUTINE_SUSPENDED immediately without blocking the caller thread.
        val resultFuture = CompletableFuture<String>()
        val rawRet =
            (gatedStub as Any).let {
                val m = AsyncGreetingService::class.java.getMethod("greet", String::class.java, Continuation::class.java)
                m.invoke(
                    it,
                    "Ada",
                    object : Continuation<String> {
                        override val context: CoroutineContext = EmptyCoroutineContext

                        override fun resumeWith(result: Result<String>) {
                            if (result.isSuccess) {
                                resultFuture.complete(result.getOrThrow())
                            } else {
                                resultFuture.completeExceptionally(result.exceptionOrNull())
                            }
                        }
                    },
                )
            }
        assertSame(COROUTINE_SUSPENDED, rawRet)
        assertTrue(started.await(5, TimeUnit.SECONDS))
        assertFalse(resultFuture.isDone)
        gate.countDown()
        assertEquals("hello, Ada", resultFuture.get(5, TimeUnit.SECONDS))

        // Direct suspend invocations covering async worker suspension, Unit, Int, nullable, and declared ParseException.
        val fastStub = RuntimeCodecClassGenerator.instantiateStub(
            AsyncGreetingService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            ErrorTranslatingLoopbackBroker(dispatcher, impl),
        )
        assertEquals("hello, Grace", runBlockingSimple { fastStub.greet("Grace") })
        assertEquals("delayed:hi", runBlockingSimple { fastStub.delayed("hi") })
        runBlockingSimple { fastStub.ping() }
        assertEquals(7, runBlockingSimple { fastStub.add(3, 4) })
        assertNull(runBlockingSimple { fastStub.maybeEcho(null) })
        assertEquals("ok", runBlockingSimple { fastStub.maybeEcho("ok") })
        val parseEx =
            assertThrows(ParseException::class.java) {
                runBlockingSimple { fastStub.parseAsync("nope") }
            }
        assertEquals("async parse nope", parseEx.message)

        // JFR check: 32 concurrent virtual-thread suspend RPCs emit zero VirtualThreadPinned events in dev.mazewall.portal.
        val jfrFile = Files.createTempFile("portal-suspend-pin-", ".jfr")
        try {
            // Warm up the exact virtual-thread suspend path before 0ms JFR capture so cold classloading is excluded.
            Executors.newVirtualThreadPerTaskExecutor().use { warmup ->
                assertEquals("delayed:warm", warmup.submit<String> { runBlockingSimple { fastStub.delayed("warm") } }.get(5, TimeUnit.SECONDS))
            }
            Recording().use { recording ->
                recording.enable("jdk.VirtualThreadPinned").withThreshold(Duration.ofMillis(0))
                recording.start()
                Executors.newVirtualThreadPerTaskExecutor().use { executor ->
                    val tasks =
                        (0 until 32).map { index ->
                            executor.submit<String> {
                                runBlockingSimple { fastStub.delayed("item-$index") }
                            }
                        }
                    tasks.forEachIndexed { index, task ->
                        assertEquals("delayed:item-$index", task.get(10, TimeUnit.SECONDS))
                    }
                }
                recording.stop()
                recording.dump(jfrFile)
            }
            val pins =
                RecordingFile.readAllEvents(jfrFile).filter { event ->
                    event.eventType.name == "jdk.VirtualThreadPinned" &&
                        event.stackTrace?.frames?.any { frame ->
                            val owner = frame.method?.type?.name ?: return@any false
                            owner.startsWith("dev.mazewall.portal.wire.") ||
                                owner.startsWith("dev.mazewall.portal.spi.") ||
                                owner.contains("MazewallPortalStub") ||
                                owner.contains("MazewallPortalDispatcher")
                        } == true
                }
            assertTrue(pins.isEmpty(), "Expected 0 VirtualThreadPinned events in portal runtime, saw ${pins.size}: $pins")
        } finally {
            Files.deleteIfExists(jfrFile)
        }
    }

    @Test
    fun `runs PortalTypeAdapter inside PortalReplyBudget ScopedValue Meter and hashes adapter id in fingerprint`() {
        // Without an adapter, ThirdPartyValue is rejected because it has no public constructor or matching accessor.
        assertThrows(IllegalArgumentException::class.java) {
            RuntimeSchemaCompiler.compile(AdaptedService::class.java)
        }

        val meterSeen = AtomicBoolean(false)
        val fromWireCalls = AtomicInteger(0)
        val adapter =
            object : PortalTypeAdapter<ThirdPartyValue, WireRecord> {
                override val id: String = "third-party-v1"
                override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
                override val wireType: Class<WireRecord> = WireRecord::class.java

                override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(value.rawToken, value.version)

                override fun fromWire(wire: WireRecord): ThirdPartyValue {
                    fromWireCalls.incrementAndGet()
                    if (PortalReplyBudget.current() != null) {
                        meterSeen.set(true)
                    }
                    return ThirdPartyValue.of(wire.token, wire.version)
                }
            }
        val adapterV2 =
            object : PortalTypeAdapter<ThirdPartyValue, WireRecord> by adapter {
                override val id: String = "third-party-v2"
            }

        val schemaV1 = RuntimeSchemaCompiler.compile(AdaptedService::class.java, listOf(adapter))
        val schemaV2 = RuntimeSchemaCompiler.compile(AdaptedService::class.java, listOf(adapterV2))
        assertNotEquals(schemaV1.fingerprint, schemaV2.fingerprint)

        // Mismatched fingerprint fails closed.
        assertThrows(IllegalArgumentException::class.java) {
            RuntimePortalSynthesizer.synthesizeDispatcher(AdaptedService::class.java, schemaV2.fingerprint, listOf(adapter))
        }

        val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(AdaptedService::class.java, schemaV1.fingerprint, listOf(adapter))
        val budget = PortalReplyBudget(groupLimit = 1024L * 1024L, runtimeLimit = 1024L * 1024L).group()
        val stub = RuntimeCodecClassGenerator.instantiateStub(
            AdaptedService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schemaV1),
            MeteredLoopbackBroker(dispatcher, AdaptedServiceImpl(), budget),
        )

        val input = ThirdPartyValue.of("tok", 42)
        meterSeen.set(false)
        val echoed = stub.echo(input)
        assertEquals(input, echoed)
        assertTrue(meterSeen.get(), "adapter.fromWire must execute inside PortalReplyBudget ScopedValue<Meter>")

        meterSeen.set(false)
        assertEquals(listOf(input), stub.echoList(listOf(input)))
        assertTrue(meterSeen.get())

        assertEquals(Optional.of(input), stub.echoOptional(Optional.of(input)))
        assertEquals(Optional.empty<ThirdPartyValue>(), stub.echoOptional(Optional.empty()))
        assertNull(stub.echoNullable(null))
        assertEquals(input, stub.echoNullable(input))
        assertEquals(AdaptedEnvelope("hdr", input), stub.echoEnvelope(AdaptedEnvelope("hdr", input)))

        // Exhausted reply meter rejects adapter materialization fail-closed.
        val tinyBudget = PortalReplyBudget(groupLimit = 512L, runtimeLimit = 512L).group()
        val tinyStub = RuntimeCodecClassGenerator.instantiateStub(
            AdaptedService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schemaV1),
            MeteredLoopbackBroker(dispatcher, AdaptedServiceImpl(), tinyBudget, reserveBytes = 64),
        )
        assertThrows(PortalMalformedPayloadException::class.java) {
            tinyStub.echo(input)
        }
        // Direct meter exhaustion right before PortalTypeAdapterBridge.fromWire must also fail closed.
        assertThrows(PortalMalformedPayloadException::class.java) {
            tinyBudget.withReservation(maxResponseBytes = 100, profile = ReplyBudgetProfile.RAW) {
                val meter = checkNotNull(PortalReplyBudget.current())
                assertTrue(meter.tryCharge(bytes = 60L, work = 60L))
                @Suppress("UNCHECKED_CAST")
                dev.mazewall.portal.wire.PortalTypeAdapterBridge.fromWire(
                    adapter as PortalTypeAdapter<Any, Any>,
                    WireRecord("tok", 1),
                )
            }
        }
        assertNotNull(fromWireCalls.get())

        // Invalid adapter registrations fail closed.
        val blankIdAdapter =
            object : PortalTypeAdapter<ThirdPartyValue, WireRecord> by adapter {
                override val id: String = "   "
            }
        assertThrows(IllegalArgumentException::class.java) {
            RuntimeSchemaCompiler.compile(AdaptedService::class.java, listOf(blankIdAdapter))
        }
        assertThrows(IllegalArgumentException::class.java) {
            RuntimeSchemaCompiler.compile(AdaptedService::class.java, listOf(adapter, adapter))
        }
        // Built-in scalar and generic container types must be rejected instead of silently shadowed.
        val shadowedTypes: List<Class<*>> =
            listOf(
                String::class.java,
                java.time.Instant::class.java,
                List::class.java,
                Set::class.java,
                Optional::class.java,
                Map::class.java,
            )
        for (shadowed in shadowedTypes) {
            @Suppress("UNCHECKED_CAST")
            val invalid =
                object : PortalTypeAdapter<Any, WireRecord> {
                    override val id: String = "shadow-${shadowed.simpleName}"
                    override val externalType: Class<Any> = shadowed as Class<Any>
                    override val wireType: Class<WireRecord> = WireRecord::class.java

                    override fun toWire(value: Any): WireRecord = WireRecord(value.toString(), 0)

                    override fun fromWire(wire: WireRecord): Any = wire.token
                }
            val rejected =
                assertThrows(IllegalArgumentException::class.java, {
                    RuntimeSchemaCompiler.compile(AdaptedService::class.java, listOf(invalid))
                }, "expected built-in type ${shadowed.name} to be rejected by PortalTypeAdapterRegistry")
            assertTrue(
                rejected.message.orEmpty().contains("built-in"),
                "expected built-in rejection message for ${shadowed.name}, got: ${rejected.message}",
            )
        }
    }

    public class ValidTopLevelStaticAdapter : PortalTypeAdapter<ThirdPartyValue, WireRecord> {
        override val id: String = "valid-static-v1"
        override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
        override val wireType: Class<WireRecord> = WireRecord::class.java

        override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(value.rawToken, value.version)

        override fun fromWire(wire: WireRecord): ThirdPartyValue = ThirdPartyValue.of(wire.token, wire.version)
    }

    public inner class NonStaticInnerAdapter : PortalTypeAdapter<ThirdPartyValue, WireRecord> {
        override val id: String = "inner-v1"
        override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
        override val wireType: Class<WireRecord> = WireRecord::class.java

        override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(value.rawToken, value.version)

        override fun fromWire(wire: WireRecord): ThirdPartyValue = ThirdPartyValue.of(wire.token, wire.version)
    }

    public class MissingNoArgAdapter(
        private val prefix: String,
    ) : PortalTypeAdapter<ThirdPartyValue, WireRecord> {
        override val id: String = "no-default-ctor-v1"
        override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
        override val wireType: Class<WireRecord> = WireRecord::class.java

        override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(prefix + value.rawToken, value.version)

        override fun fromWire(wire: WireRecord): ThirdPartyValue = ThirdPartyValue.of(wire.token, wire.version)
    }

    private class PrivateAdapter : PortalTypeAdapter<ThirdPartyValue, WireRecord> {
        override val id: String = "private-v1"
        override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
        override val wireType: Class<WireRecord> = WireRecord::class.java

        override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(value.rawToken, value.version)

        override fun fromWire(wire: WireRecord): ThirdPartyValue = ThirdPartyValue.of(wire.token, wire.version)
    }

    @Test
    fun `validateLaunchableAdapterClasses requires public concrete top-level or static class with public no-arg constructor`() {
        val valid = unit.adapter.PublicThirdPartyAdapter()
        assertEquals(
            listOf(unit.adapter.PublicThirdPartyAdapter::class.java.name),
            PortalTypeAdapterRegistry.validateLaunchableAdapterClasses(listOf(valid)),
        )

        val anonymous =
            object : PortalTypeAdapter<ThirdPartyValue, WireRecord> {
                override val id: String = "anon-v1"
                override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
                override val wireType: Class<WireRecord> = WireRecord::class.java

                override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(value.rawToken, value.version)

                override fun fromWire(wire: WireRecord): ThirdPartyValue = ThirdPartyValue.of(wire.token, wire.version)
            }

        class LocalAdapter : PortalTypeAdapter<ThirdPartyValue, WireRecord> {
            override val id: String = "local-v1"
            override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
            override val wireType: Class<WireRecord> = WireRecord::class.java

            override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(value.rawToken, value.version)

            override fun fromWire(wire: WireRecord): ThirdPartyValue = ThirdPartyValue.of(wire.token, wire.version)
        }

        // Non-public enclosing class (PortalTypeAdapterAndExceptionTest is internal) fails closed.
        assertThrows(IllegalArgumentException::class.java) {
            PortalTypeAdapterRegistry.validateLaunchableAdapterClasses(listOf(ValidTopLevelStaticAdapter()))
        }
        // Anonymous, local, non-static inner, private, and missing-no-arg adapters all fail closed.
        for (bad in listOf(anonymous, LocalAdapter(), NonStaticInnerAdapter(), MissingNoArgAdapter("p:"), PrivateAdapter())) {
            assertThrows(IllegalArgumentException::class.java, {
                PortalTypeAdapterRegistry.validateLaunchableAdapterClasses(listOf(bad))
            }, "expected launchable adapter validation failure for ${bad.javaClass.name}")
        }
    }

    private fun <T> runBlockingSimple(block: suspend () -> T): T {
        val future = CompletableFuture<T>()
        block.startCoroutine(
            object : Continuation<T> {
                override val context: CoroutineContext = EmptyCoroutineContext

                override fun resumeWith(result: Result<T>) {
                    if (result.isSuccess) {
                        future.complete(result.getOrThrow())
                    } else {
                        future.completeExceptionally(result.exceptionOrNull())
                    }
                }
            },
        )
        return try {
            future.get(5, TimeUnit.SECONDS)
        } catch (wrapped: java.util.concurrent.ExecutionException) {
            throw wrapped.cause ?: wrapped
        }
    }

    private class ErrorTranslatingLoopbackBroker(
        private val dispatcher: RuntimePortalSynthesizer.SynthesizedDispatcher,
        private val impl: Any,
        private val beforeDispatch: () -> Unit = {},
    ) : PortalWireBroker {
        private fun dispatchOrTranslate(
            method: PortalMethod,
            payload: ByteArray,
            granted: List<Capability.ReadFd>,
        ): ByteArray {
            beforeDispatch()
            return try {
                dispatcher.dispatch(impl, method.wire, payload, granted)
            } catch (declared: PortalDeclaredExceptionMapper.DeclaredFailure) {
                val wire =
                    PortalRemoteFailureCodec.encode(
                        PortalRemoteFailure(
                            declared.cause::class.java.name,
                            declared.cause.message ?: declared.cause::class.java.simpleName,
                            emptyList(),
                            declared.declaredIndex,
                        ),
                    )
                val decoded = PortalRemoteFailureCodec.decode(wire)
                throw PortalRemoteCallException(decoded.type, decoded.message, decoded.stackSummary, decoded.declaredIndex)
            } catch (other: Exception) {
                val wire =
                    PortalRemoteFailureCodec.encode(
                        PortalRemoteFailure(other::class.java.name, other.message ?: other::class.java.simpleName),
                    )
                val decoded = PortalRemoteFailureCodec.decode(wire)
                throw PortalRemoteCallException(decoded.type, decoded.message, decoded.stackSummary, decoded.declaredIndex)
            }
        }

        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T = decodeReply(dispatchOrTranslate(method, payload, granted.toList()))

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T {
            val writer = PortalRequestWriter()
            encode(writer)
            return decodeReply(dispatchOrTranslate(method, writer.toByteArray(), granted.toList()))
        }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T {
            val payload = if (encode == null) ByteArray(0) else PortalRequestWriter().apply(encode).toByteArray()
            return decodeReply(dispatchOrTranslate(method, payload, granted.toList()))()
        }
    }

    private class MeteredLoopbackBroker(
        private val dispatcher: RuntimePortalSynthesizer.SynthesizedDispatcher,
        private val impl: Any,
        private val budget: PortalReplyBudget.Group,
        private val reserveBytes: Int? = null,
    ) : PortalWireBroker {
        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T {
            val reply = dispatcher.dispatch(impl, method.wire, payload, granted.toList())
            val profile = if (reserveBytes != null) ReplyBudgetProfile.RAW else ReplyBudgetProfile.STRUCTURED
            return budget.withReservation(reserveBytes ?: reply.size, profile = profile) {
                decodeReply(reply)
            }
        }

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T {
            val writer = PortalRequestWriter()
            encode(writer)
            val reply = dispatcher.dispatch(impl, method.wire, writer.toByteArray(), granted.toList())
            val profile = if (reserveBytes != null) ReplyBudgetProfile.RAW else ReplyBudgetProfile.STRUCTURED
            return budget.withReservation(reserveBytes ?: reply.size, profile = profile) {
                decodeReply(reply)
            }
        }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T {
            val payload = if (encode == null) ByteArray(0) else PortalRequestWriter().apply(encode).toByteArray()
            val reply = dispatcher.dispatch(impl, method.wire, payload, granted.toList())
            val profile = if (reserveBytes != null) ReplyBudgetProfile.RAW else ReplyBudgetProfile.STRUCTURED
            return budget.withReservation(reserveBytes ?: reply.size, profile = profile) {
                decodeReply(reply)()
            }
        }
    }

    private fun checkedExceptionSources(): Map<String, String> =
        mapOf(
            "unit.exc.ParserService" to
                """
                package unit.exc;
                import java.io.FileNotFoundException;
                import java.io.IOException;
                import java.text.ParseException;
                public interface ParserService {
                    String parse(String input) throws ParseException;
                    String readFile(String name) throws IOException, FileNotFoundException;
                }
                """.trimIndent(),
            "unit.exc.ParserServiceImpl" to
                """
                package unit.exc;
                import java.io.FileNotFoundException;
                import java.io.IOException;
                import java.text.ParseException;
                public class ParserServiceImpl implements ParserService {
                    @Override public String parse(String input) throws ParseException {
                        if ("undeclared".equals(input)) throw new IllegalStateException("boom");
                        throw new ParseException("unexpected " + input, 4);
                    }
                    @Override public String readFile(String name) throws IOException, FileNotFoundException {
                        if ("missing".equals(name)) throw new FileNotFoundException("missing file");
                        throw new IOException("disk error");
                    }
                }
                """.trimIndent(),
        )

    private fun compileJavaJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "unit-exc-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val files =
            sources.map { (fqcn, code) ->
                val file = srcDir.resolve(fqcn.replace('.', '/') + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        null,
                        listOf("-d", outDir.toString(), "-parameters", "-classpath", System.getProperty("java.class.path")),
                        null,
                        fm.getJavaFileObjectsFromPaths(files),
                    ).call()
            assertTrue(ok, "javac failed for $jarName")
        }
        val entries = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                entries[outDir.relativize(file).toString().replace(java.io.File.separatorChar, '/')] = Files.readAllBytes(file)
            }
        }
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        Files.setPosixFilePermissions(jarPath, PosixFilePermissions.fromString("rw-r--r--"))
        return jarPath
    }
}
