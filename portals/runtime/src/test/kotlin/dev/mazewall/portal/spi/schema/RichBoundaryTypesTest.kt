package dev.mazewall.portal.spi.schema

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.ReplyBudgetProfile
import dev.mazewall.portal.wire.bigInteger
import dev.mazewall.portal.wire.doubleArray
import dev.mazewall.portal.wire.duration
import dev.mazewall.portal.wire.floatArray
import dev.mazewall.portal.wire.intArray
import dev.mazewall.portal.wire.localDate
import dev.mazewall.portal.wire.localDateTime
import dev.mazewall.portal.wire.localTime
import dev.mazewall.portal.wire.longArray
import dev.mazewall.portal.wire.offsetDateTime
import dev.mazewall.portal.wire.period
import dev.mazewall.portal.wire.uri
import dev.mazewall.portal.wire.zonedDateTime
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import unit.rich.KotlinChildDto
import unit.rich.KotlinNullableDto
import unit.rich.KotlinOutcome
import unit.rich.KotlinRichService
import unit.rich.KotlinRichServiceImpl
import unit.rich.KotlinRichSummary
import unit.rich.RichMode
import unit.rich.StandaloneMarker
import java.math.BigInteger
import java.net.URI
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.LocalTime
import java.time.OffsetDateTime
import java.time.Period
import java.time.ZoneId
import java.time.ZonedDateTime
import java.util.Optional
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

@OptIn(MazewallInternal::class)
internal class RichBoundaryTypesTest {
    @Test
    fun `round trips Kotlin sealed ADT, nullables, Optional, Set, java time, URI, BigInteger, primitive arrays, enum map keys, and data object`() {
        val schema = RuntimeSchemaCompiler.compile(KotlinRichService::class.java)
        val desc = PortalWireSchema.describe(schema.descriptor, workerEnabled = true)
        assertTrue(desc.contains("shape=SealedT"), desc)
        assertTrue(desc.contains("shape=NullableT"), desc)
        assertTrue(desc.contains("shape=OptionalT"), desc)
        assertTrue(desc.contains("shape=SetT"), desc)
        assertTrue(desc.contains("shape=LocalDateT"), desc)
        assertTrue(desc.contains("shape=LocalTimeT"), desc)
        assertTrue(desc.contains("shape=LocalDateTimeT"), desc)
        assertTrue(desc.contains("shape=OffsetDateTimeT"), desc)
        assertTrue(desc.contains("shape=ZonedDateTimeT"), desc)
        assertTrue(desc.contains("shape=DurationT"), desc)
        assertTrue(desc.contains("shape=PeriodT"), desc)
        assertTrue(desc.contains("shape=UriT"), desc)
        assertTrue(desc.contains("shape=BigIntegerT"), desc)
        assertTrue(desc.contains("shape=IntArrayT"), desc)
        assertTrue(desc.contains("shape=LongArrayT"), desc)
        assertTrue(desc.contains("shape=FloatArrayT"), desc)
        assertTrue(desc.contains("shape=DoubleArrayT"), desc)
        assertTrue(desc.contains("shape=EmptyObjectT"), desc)

        val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(KotlinRichService::class.java, schema.fingerprint)
        val impl = KotlinRichServiceImpl()
        val capturedReplies = ArrayList<ByteArray>()
        val broker = RecordingLoopbackBroker(dispatcher, impl, capturedReplies)
        val stub = RuntimeCodecClassGenerator.instantiateStub(
            KotlinRichService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            broker,
        )

        // Sealed ADT sorted FQN order: BigNum (0), Empty (1), Ok (2)
        val sealedKind = BoundaryTypes.kindOfValue(KotlinOutcome::class.java) as Kind.SealedT
        assertEquals(listOf(0, 1, 2), sealedKind.subtypes.map { it.tag })
        assertTrue(sealedKind.subtypes[0].kind is Kind.RecordT)
        assertTrue(sealedKind.subtypes[1].kind is Kind.EmptyObjectT)
        assertTrue(sealedKind.subtypes[2].kind is Kind.RecordT)

        capturedReplies.clear()
        assertEquals(KotlinOutcome.Empty, stub.outcome(0))
        val emptyBytes = capturedReplies.single()
        assertArrayEquals(byteArrayOf(1), emptyBytes)

        capturedReplies.clear()
        val okResult = stub.outcome(1)
        assertEquals(KotlinOutcome.Ok("hello"), okResult)
        val okWireText = String(capturedReplies.single(), StandardCharsets.ISO_8859_1)
        assertEquals(2, capturedReplies.single()[0].toInt())
        assertFalse(okWireText.contains("KotlinOutcome"), "wire bytes leaked sealed interface name")
        assertFalse(okWireText.contains("Ok"), "wire bytes leaked subtype name")
        assertFalse(okWireText.contains("unit.rich"), "wire bytes leaked package name")

        capturedReplies.clear()
        assertEquals(KotlinOutcome.BigNum(BigInteger("123456789012345678901234567890")), stub.outcome(2))
        assertEquals(0, capturedReplies.single()[0].toInt())

        // Kotlin nullable DTO fields (CLASS-retention org.jetbrains.annotations.Nullable detected via Class-File API!)
        val allNull = KotlinNullableDto(null, null, null)
        assertEquals(allNull, stub.nullableDto(allNull))
        val populated = KotlinNullableDto("abc", 42, KotlinChildDto("Z"))
        assertEquals(populated, stub.nullableDto(populated))

        // Kotlin method parameter/return nullability (RuntimeInvisibleParameterAnnotations / RuntimeInvisibleAnnotations)
        val maybeMethod = KotlinRichService::class.java.getMethod("maybeText", String::class.java)
        assertTrue(BoundaryTypes.isMethodParameterNullable(maybeMethod, 0))
        assertTrue(BoundaryTypes.isMethodReturnNullable(maybeMethod))
        assertNull(stub.maybeText(null))
        assertEquals("hi", stub.maybeText("hi"))

        // All rich JDK types, primitive arrays, Set, Optional, Enum map keys, data object
        val expected = KotlinRichSummary(
            date = LocalDate.of(2026, 12, 25),
            time = LocalTime.of(13, 45, 59, 123_456_789),
            dateTime = LocalDateTime.of(2026, 12, 25, 13, 45, 59),
            offsetDateTime = OffsetDateTime.parse("2026-12-25T13:45:59+02:00"),
            zonedDateTime = ZonedDateTime.of(2026, 12, 25, 13, 45, 59, 0, ZoneId.of("UTC")),
            duration = Duration.ofHours(3).plusMinutes(15),
            period = Period.of(1, 2, 3),
            uri = URI.create("https://example.org/resource?x=1#frag"),
            bigInt = BigInteger("-123456789098765432101234567890"),
            ints = intArrayOf(Int.MIN_VALUE, -1, 0, 1, Int.MAX_VALUE),
            longs = longArrayOf(Long.MIN_VALUE, 0L, Long.MAX_VALUE),
            floats = floatArrayOf(-0.0f, 1.5f, Float.POSITIVE_INFINITY),
            doubles = doubleArrayOf(-0.0, 2.25, Double.NEGATIVE_INFINITY),
            tags = setOf("one", "two"),
            opt = Optional.of("present"),
            optChild = Optional.of(KotlinChildDto("C1")),
            byMode = mapOf(RichMode.ALPHA to "a", RichMode.BETA to "b"),
            marker = StandaloneMarker,
            children = setOf(KotlinChildDto("A"), KotlinChildDto("B")),
        )
        val actual = stub.echoRich(
            expected.date,
            expected.time,
            expected.dateTime,
            expected.offsetDateTime,
            expected.zonedDateTime,
            expected.duration,
            expected.period,
            expected.uri,
            expected.bigInt,
            expected.ints,
            expected.longs,
            expected.floats,
            expected.doubles,
            expected.tags,
            expected.opt,
            expected.optChild,
            expected.byMode,
            expected.marker,
            expected.children,
        )
        assertEquals(expected, actual)

        // Empty Optional and empty primitive arrays
        val emptyCase = stub.echoRich(
            expected.date,
            expected.time,
            expected.dateTime,
            expected.offsetDateTime,
            expected.zonedDateTime,
            Duration.ZERO,
            Period.ZERO,
            URI.create("/relative"),
            BigInteger.ZERO,
            IntArray(0),
            LongArray(0),
            FloatArray(0),
            DoubleArray(0),
            emptySet(),
            Optional.empty(),
            Optional.empty(),
            emptyMap(),
            StandaloneMarker,
            emptySet(),
        )
        assertEquals(Optional.empty<String>(), emptyCase.opt)
        assertEquals(Optional.empty<KotlinChildDto>(), emptyCase.optChild)
        assertEquals(BigInteger.ZERO, emptyCase.bigInt)
        assertEquals(0, emptyCase.ints.size)
        assertEquals(0, emptyCase.children.size)
    }

    @Test
    fun `rejects tampered sealed ordinal tags, noncanonical varints, duplicate Set elements, and malformed values`() {
        val schema = RuntimeSchemaCompiler.compile(KotlinRichService::class.java)
        val outcomeMethod = schema.methods.single { it.method.name == "outcome" }
        val stub = RuntimeCodecClassGenerator.instantiateStub(
            KotlinRichService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            FixedReplyBroker(byteArrayOf(3)), // out-of-range ordinal (valid: 0..2)
        )
        assertThrows(PortalMalformedPayloadException::class.java) { stub.outcome(0) }

        val overlongTagStub = RuntimeCodecClassGenerator.instantiateStub(
            KotlinRichService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            FixedReplyBroker(byteArrayOf(0x80.toByte(), 0x00)), // noncanonical varint for 0
        )
        assertThrows(PortalMalformedPayloadException::class.java) { overlongTagStub.outcome(0) }
        assertTrue(outcomeMethod.id > 0)

        // Tampered nullable DTO presence byte (2)
        val badNullableDtoStub = RuntimeCodecClassGenerator.instantiateStub(
            KotlinRichService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            FixedReplyBroker(byteArrayOf(2)),
        )
        assertThrows(PortalMalformedPayloadException::class.java) {
            badNullableDtoStub.nullableDto(KotlinNullableDto(null, null, null))
        }

        // Varint canonical round-trip & rejection
        for (v in listOf(0, 1, 127, 128, 16_383, 16_384, Int.MAX_VALUE)) {
            val w = PortalRequestWriter()
            w.varint(v)
            val r = PortalCodec.Reader(w.toByteArray())
            assertEquals(v, r.varint())
            r.requireExhausted()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(byteArrayOf(0x80.toByte(), 0x00)).varint()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(byteArrayOf(0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x08)).varint()
        }
        assertThrows(PortalCallException::class.java) {
            PortalRequestWriter().varint(-1)
        }

        // Duplicate Set<String> rejection
        val dupWriter = PortalRequestWriter()
        dupWriter.list(listOf("dup", "dup")) { dupWriter.string(it) }
        val dupReader = PortalCodec.Reader(dupWriter.toByteArray())
        assertThrows(PortalMalformedPayloadException::class.java) {
            dupReader.set { dupReader.string() }
        }

        // Duplicate deferred Set<Record> rejection via buildUniqueSet
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.buildUniqueSet(listOf({ KotlinChildDto("same") }, { KotlinChildDto("same") }), "test")
        }

        // Malformed java.time.* and URI
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("not-a-date")).localDate()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("not-a-time")).localTime()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("not-a-dt")).localDateTime()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("not-an-odt")).offsetDateTime()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("not-a-zdt")).zonedDateTime()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("not-a-dur")).duration()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("not-a-per")).period()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeString("ht tp://bad uri")).uri()
        }

        // BigInteger canonical & boundary checks
        for (bi in listOf(BigInteger.ZERO, BigInteger.ONE, BigInteger.valueOf(127), BigInteger.valueOf(128), BigInteger.valueOf(-128), BigInteger.valueOf(-129))) {
            val w = PortalRequestWriter()
            w.bigInteger(bi)
            val r = PortalCodec.Reader(w.toByteArray())
            assertEquals(bi, r.bigInteger())
            r.requireExhausted()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeBytes(byteArrayOf())).bigInteger()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeBytes(byteArrayOf(0x00, 0x7f))).bigInteger()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(PortalCodec.encodeBytes(byteArrayOf(0xff.toByte(), 0x80.toByte()))).bigInteger()
        }

        // Primitive array bounds checks
        val tooManyInts = IntArray(PortalCodec.MAX_COLLECTION_ELEMENTS + 1)
        assertThrows(PortalCallException::class.java) {
            PortalRequestWriter().intArray(tooManyInts)
        }
        val badCountBytes = PortalCodec.encodeInt(PortalCodec.MAX_COLLECTION_ELEMENTS + 1)
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(badCountBytes).intArray()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(badCountBytes).longArray()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(badCountBytes).floatArray()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(badCountBytes).doubleArray()
        }
    }

    @Test
    fun `rejects oversized BigInteger inside nullable and sealed branches via PortalReplyBudget`() {
        val schema = RuntimeSchemaCompiler.compile(KotlinRichService::class.java)
        val oversizedRaw = ByteArray(PortalCodec.MAX_BIG_INTEGER_BYTES + 1) { 0x11 }
        // Hard wire bound inside sealed branch (tag 0 = BigNum)
        val sealedOversized = PortalCodec.concat(listOf(byteArrayOf(0), PortalCodec.encodeBytes(oversizedRaw)))
        val sealedStub = RuntimeCodecClassGenerator.instantiateStub(
            KotlinRichService::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            FixedReplyBroker(sealedOversized),
        )
        assertThrows(PortalMalformedPayloadException::class.java) { sealedStub.outcome(2) }

        // Writer hard bound
        val hugeBigInt = BigInteger(ByteArray(PortalCodec.MAX_BIG_INTEGER_BYTES + 1) { 0x22 })
        assertThrows(PortalCallException::class.java) {
            PortalRequestWriter().bigInteger(hugeBigInt)
        }

        // Metered PortalReplyBudget bound inside sealed branch (under MAX_BIG_INTEGER_BYTES, exceeds tight budget)
        val budgetPayload = PortalCodec.concat(listOf(byteArrayOf(0), PortalCodec.encodeBytes(ByteArray(1_024) { 0x11 })))
        val budget = PortalReplyBudget(groupLimit = 100L * 1024L, runtimeLimit = 100L * 1024L)
        assertThrows(PortalMalformedPayloadException::class.java) {
            budget.group().withReservation(maxResponseBytes = 16, profile = ReplyBudgetProfile.RAW) {
                val r = PortalCodec.Reader(budgetPayload)
                assertEquals(0, r.varint())
                r.bigInteger()
            }
        }

        // Nullable BigInteger inside sealed/nullable branch
        val nullableOversized = PortalCodec.concat(listOf(byteArrayOf(1), PortalCodec.encodeBytes(oversizedRaw)))
        assertThrows(PortalMalformedPayloadException::class.java) {
            val r = PortalCodec.Reader(nullableOversized)
            assertTrue(r.boolean())
            r.bigInteger()
        }
    }

    @Test
    fun `detects CLASS-retention annotations, nested Java sealed hierarchies, and fingerprint drift on subtype changes`(
        @TempDir tempDir: Path,
    ) {
        val jarV1 = compileJar(
            tempDir,
            "sealed-v1.jar",
            mapOf(
                "org.jetbrains.annotations.Nullable" to
                    """
                    package org.jetbrains.annotations;
                    import java.lang.annotation.*;
                    @Retention(RetentionPolicy.CLASS)
                    @Target({ElementType.METHOD, ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT, ElementType.TYPE_USE})
                    public @interface Nullable {}
                    """.trimIndent(),
                "unit.rich.ClassRetainedDto" to
                    """
                    package unit.rich;
                    import org.jetbrains.annotations.Nullable;
                    public record ClassRetainedDto(@Nullable String note) {}
                    """.trimIndent(),
                "unit.rich.ClassRetainedPojo" to
                    """
                    package unit.rich;
                    import org.jetbrains.annotations.Nullable;
                    public class ClassRetainedPojo {
                        private final String note;
                        public ClassRetainedPojo(@Nullable String note) { this.note = note; }
                        @Nullable public String getNote() { return note; }
                    }
                    """.trimIndent(),
                "unit.rich.PrimitiveNullableRecord" to
                    """
                    package unit.rich;
                    import org.jetbrains.annotations.Nullable;
                    public record PrimitiveNullableRecord(@Nullable int x) {}
                    """.trimIndent(),
                "unit.rich.Shape" to
                    """
                    package unit.rich;
                    public sealed interface Shape permits Circle, Rect, KindEnum, Nested {
                    }
                    """.trimIndent(),
                "unit.rich.Circle" to "package unit.rich; public record Circle(double radius) implements Shape {}",
                "unit.rich.Rect" to "package unit.rich; public record Rect(int w, int h) implements Shape {}",
                "unit.rich.KindEnum" to "package unit.rich; public enum KindEnum implements Shape { POINT }",
                "unit.rich.Nested" to "package unit.rich; public sealed interface Nested extends Shape permits Leaf {}",
                "unit.rich.Leaf" to "package unit.rich; public record Leaf(String id) implements Nested {}",
                "unit.rich.OpenBase" to "package unit.rich; public sealed interface OpenBase permits OpenChild {}",
                "unit.rich.OpenChild" to "package unit.rich; public non-sealed class OpenChild implements OpenBase {}",
                "unit.rich.ShapeService" to "package unit.rich; public interface ShapeService { Shape get(); }",
                "unit.rich.ShapeServiceImpl" to
                    """
                    package unit.rich;
                    public class ShapeServiceImpl implements ShapeService {
                        @Override public Shape get() { return new Leaf("leaf-1"); }
                    }
                    """.trimIndent(),
            ),
        )
        val jarV2 = compileJar(
            tempDir,
            "sealed-v2.jar",
            mapOf(
                "unit.rich.Shape" to
                    """
                    package unit.rich;
                    public sealed interface Shape permits Circle, Rect, Triangle {
                    }
                    """.trimIndent(),
                "unit.rich.Circle" to "package unit.rich; public record Circle(double radius) implements Shape {}",
                "unit.rich.Rect" to "package unit.rich; public record Rect(int w, int h) implements Shape {}",
                "unit.rich.Triangle" to "package unit.rich; public record Triangle(int base) implements Shape {}",
                "unit.rich.ShapeService" to "package unit.rich; public interface ShapeService { Shape get(); }",
            ),
        )

        val fpV1: String
        URLClassLoader(arrayOf(jarV1.toUri().toURL()), RichBoundaryTypesTest::class.java.classLoader).use { loader ->
            val recKind = BoundaryTypes.kindOfValue(loader.loadClass("unit.rich.ClassRetainedDto")) as Kind.RecordT
            assertEquals(Kind.NullableT(Kind.StringT), recKind.components.single().kind)

            val pojoKind = BoundaryTypes.kindOfValue(loader.loadClass("unit.rich.ClassRetainedPojo")) as Kind.RecordT
            assertEquals(Kind.NullableT(Kind.StringT), pojoKind.components.single().kind)

            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(loader.loadClass("unit.rich.PrimitiveNullableRecord"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(loader.loadClass("unit.rich.OpenBase"))
            }

            val svc = loader.loadClass("unit.rich.ShapeService")
            val schema = RuntimeSchemaCompiler.compile(svc)
            fpV1 = schema.fingerprint
            val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(svc, fpV1)
            val impl = loader.loadClass("unit.rich.ShapeServiceImpl").getConstructor().newInstance()
            val replies = ArrayList<ByteArray>()
            val stub = RuntimeCodecClassGenerator.instantiateStub(
                svc,
                RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
                RecordingLoopbackBroker(dispatcher, impl, replies),
            )
            val leaf = svc.getMethod("get").invoke(stub)
            assertEquals("Leaf[id=leaf-1]", leaf.toString())
            val wire = String(replies.single(), StandardCharsets.ISO_8859_1)
            assertFalse(wire.contains("unit.rich"), "wire bytes leaked package name")
            assertFalse(wire.contains("Nested"), "wire bytes leaked nested sealed name")
            assertFalse(wire.contains("Leaf"), "wire bytes leaked leaf subtype name")
        }

        val fpV2: String
        URLClassLoader(arrayOf(jarV2.toUri().toURL()), RichBoundaryTypesTest::class.java.classLoader).use { loader ->
            fpV2 = RuntimeSchemaCompiler.compile(loader.loadClass("unit.rich.ShapeService")).fingerprint
        }
        assertNotEquals(fpV1, fpV2, "changing sealed subtypes must alter schema fingerprint")
    }

    private class RecordingLoopbackBroker(
        private val dispatcher: RuntimePortalSynthesizer.SynthesizedDispatcher,
        private val impl: Any,
        private val replies: MutableList<ByteArray>,
    ) : PortalWireBroker {
        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T {
            val reply = dispatcher.dispatch(impl, method.wire, payload, granted.toList())
            replies.add(reply)
            return decodeReply(reply)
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
            replies.add(reply)
            return decodeReply(reply)
        }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T {
            val payload = if (encode == null) ByteArray(0) else PortalRequestWriter().apply(encode).toByteArray()
            val reply = dispatcher.dispatch(impl, method.wire, payload, granted.toList())
            replies.add(reply)
            return decodeReply(reply)()
        }
    }

    private class FixedReplyBroker(
        private val reply: ByteArray,
    ) : PortalWireBroker {
        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T = decodeReply(reply)

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T = decodeReply(reply)

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T = decodeReply(reply)()
    }

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "rich-portal-")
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
        val path = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        return path
    }
}
