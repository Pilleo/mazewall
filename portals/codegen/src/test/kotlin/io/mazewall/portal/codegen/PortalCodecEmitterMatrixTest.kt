package io.mazewall.portal.codegen

import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.NameAllocator
import io.mazewall.portal.spi.schema.BoundaryTypeName
import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalCodecEmitterMatrixTest {
    private val writer = CodeBlock.of("out")
    private val reader = CodeBlock.of("inp")
    private val expr = CodeBlock.of("value")

    @ParameterizedTest(name = "writeEncoded[{0}, nullable={1}]")
    @MethodSource("encodableMatrix")
    internal fun `writeEncoded emits expected writer call for all encodable kinds and nullability`(
        kind: Kind,
        nullable: Boolean,
        expectedToken: String,
    ) {
        val code = PortalCodecEmitter
            .writeEncoded(
            kind = kind,
            writer = writer,
            expression = expr,
            nullable = nullable,
            names = NameAllocator(),
            isLocalVariable = false,
        ).toString()
        if (nullable) {
            assertTrue(code.contains("out.nullable(value)"), "Expected nullable wrapper, got: $code")
        }
        assertTrue(code.contains(expectedToken), "Expected '$expectedToken' in: $code")
    }

    @ParameterizedTest(name = "decode[{0}, nullable={1}]")
    @MethodSource("decodableMatrix")
    internal fun `decode emits expected reader call for all decodable kinds and nullability`(
        kind: Kind,
        nullable: Boolean,
        expectedToken: String,
    ) {
        val code = PortalCodecEmitter
            .decode(
            kind = kind,
            reader = reader,
            nullable = nullable,
        ).toString()
        if (nullable) {
            assertTrue(code.contains("if (!inp.boolean()) null else "), "Expected nullable prefix, got: $code")
        }
        assertTrue(code.contains(expectedToken), "Expected '$expectedToken' in: $code")
    }

    @ParameterizedTest(name = "decodeDeferred[{0}, nullable={1}]")
    @MethodSource("deferredMatrix")
    internal fun `decodeDeferred emits deferred builders for records and record collections`(
        kind: Kind,
        nullable: Boolean,
        expectedToken: String,
    ) {
        val code = PortalCodecEmitter
            .decodeDeferred(
            kind = kind,
            reader = reader,
            nullable = nullable,
            names = NameAllocator(),
        ).toString()
        if (nullable) {
            assertTrue(code.contains("if (!inp.boolean())"), "Expected nullable guard, got: $code")
        }
        assertTrue(code.contains(expectedToken), "Expected '$expectedToken' in: $code")
    }

    @Test
    fun `writeEncoded and decode fail closed on unsupported combinations`() {
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.writeEncoded(Kind.ReadFd, writer, expr, names = NameAllocator())
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decode(Kind.ReadFd, reader)
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decode(sampleRecord(), reader)
        }
        for ((scalarKind, _, _) in scalarPairs) {
            assertFailsWith<IllegalStateException> {
                PortalCodecEmitter.decodeDeferred(scalarKind, reader, names = NameAllocator())
            }
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decodeDeferred(Kind.ReadFd, reader, names = NameAllocator())
        }
    }

    @Test
    fun `containsRecord handles scalars records nested lists and maps`() {
        val record = sampleRecord()
        assertFalse(PortalCodecEmitter.containsRecord(Kind.IntT))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.StringT))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.UnitT))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.ReadFd))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.InputSnapshot(64)))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.ListT(Kind.IntT)))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.SetT(Kind.IntT)))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.OptionalT(Kind.IntT)))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.NullableT(Kind.IntT)))
        assertFalse(PortalCodecEmitter.containsRecord(Kind.MapT(Kind.StringT, Kind.IntT)))
        assertFalse(PortalCodecEmitter.containsRecord(SAMPLE_EMPTY))
        assertTrue(PortalCodecEmitter.containsRecord(record))
        assertTrue(PortalCodecEmitter.containsRecord(SAMPLE_SEALED))
        assertTrue(PortalCodecEmitter.containsRecord(Kind.NullableT(record)))
        assertTrue(PortalCodecEmitter.containsRecord(Kind.OptionalT(record)))
        assertTrue(PortalCodecEmitter.containsRecord(Kind.SetT(record)))
        assertTrue(PortalCodecEmitter.containsRecord(Kind.ListT(record)))
        assertTrue(PortalCodecEmitter.containsRecord(Kind.MapT(Kind.StringT, record)))
        assertTrue(PortalCodecEmitter.containsRecord(Kind.MapT(record, Kind.IntT)))
    }

    @Test
    fun `resolveKotlinType returns null for null input`() {
        assertEquals(null, PortalCodecEmitter.resolveKotlinType(null, emptyMap()))
        assertFalse(PortalCodecEmitter.isMutableKotlinCollection(null, "kotlin.collections.MutableList"))
    }

    companion object {
        private val SAMPLE_ENUM = Kind.EnumT(BoundaryTypeName("com.example", listOf("Mode")), listOf("A", "B"))
        private val SAMPLE_EMPTY = Kind.EmptyObjectT(BoundaryTypeName("com.example", listOf("EmptyObj")))
        private val SAMPLE_SEALED =
            Kind.SealedT(
                BoundaryTypeName("com.example", listOf("Outcome")),
                listOf(
                    Kind.Subtype(0, SAMPLE_EMPTY),
                    Kind.Subtype(1, sampleRecord()),
                ),
            )
        private val SAMPLE_NON_RECORD_SEALED =
            Kind.SealedT(
                BoundaryTypeName("com.example", listOf("Simple")),
                listOf(
                    Kind.Subtype(0, SAMPLE_EMPTY),
                    Kind.Subtype(1, SAMPLE_ENUM),
                ),
            )

        private fun sampleRecord(): Kind.RecordT =
            Kind.RecordT(
                BoundaryTypeName("com.example", listOf("Payload")),
                listOf(
                    Kind.Component("flag", Kind.BooleanT, Kind.Reader.KotlinProperty("flag")),
                    Kind.Component("count", Kind.IntT, Kind.Reader.Field("count")),
                    Kind.Component("label", Kind.StringT, Kind.Reader.Method("getLabel")),
                ),
            )

        private val scalarPairs = listOf(
            Triple(Kind.BooleanT, ".boolean(", ".boolean()"),
            Triple(Kind.ByteT, ".byte(", ".byte()"),
            Triple(Kind.ShortT, ".short(", ".short()"),
            Triple(Kind.IntT, ".int(", ".int()"),
            Triple(Kind.LongT, ".long(", ".long()"),
            Triple(Kind.FloatT, ".float(", ".float()"),
            Triple(Kind.DoubleT, ".double(", ".double()"),
            Triple(Kind.CharT, ".char(", ".char()"),
            Triple(Kind.StringT, ".string(", ".string()"),
            Triple(Kind.BytesT, ".bytes(", ".bytes()"),
            Triple(Kind.UuidT, ".uuid(", ".uuid()"),
            Triple(Kind.InstantT, ".instant(", ".instant()"),
            Triple(Kind.LocalDateT, ".string(", "localDate()"),
            Triple(Kind.LocalTimeT, ".string(", "localTime()"),
            Triple(Kind.LocalDateTimeT, ".string(", "localDateTime()"),
            Triple(Kind.OffsetDateTimeT, ".string(", "offsetDateTime()"),
            Triple(Kind.ZonedDateTimeT, ".string(", "zonedDateTime()"),
            Triple(Kind.DurationT, ".string(", "duration()"),
            Triple(Kind.PeriodT, ".string(", "period()"),
            Triple(Kind.UriT, ".string(", "uri()"),
            Triple(Kind.BigDecimalT, ".string(", ".bigDecimal()"),
            Triple(Kind.BigIntegerT, ".bigInteger(", "bigInteger()"),
            Triple(Kind.IntArrayT, ".intArray(", "intArray()"),
            Triple(Kind.LongArrayT, ".longArray(", "longArray()"),
            Triple(Kind.FloatArrayT, ".floatArray(", "floatArray()"),
            Triple(Kind.DoubleArrayT, ".doubleArray(", "doubleArray()"),
            Triple(SAMPLE_ENUM, ".enumValue(", ".enumValue("),
            Triple(SAMPLE_EMPTY, "", "EmptyObj"),
            Triple(Kind.InputSnapshot(128), ".inputSnapshot(", ".bytes().inputStream()"),
            Triple(Kind.UnitT, "", "Unit"),
        )

        @JvmStatic
        fun encodableMatrix(): Stream<Arguments> {
            val all =
                scalarPairs.map { (k, enc, _) -> k to enc } +
                    listOf(
                        sampleRecord() to ".getLabel()",
                        SAMPLE_SEALED to ".varint(1)",
                        Kind.NullableT(Kind.StringT) to ".nullable(",
                        Kind.OptionalT(Kind.StringT) to ".optional(",
                        Kind.SetT(Kind.IntT) to ".set(",
                        Kind.ListT(Kind.IntT) to ".list(",
                        Kind.MapT(Kind.StringT, Kind.IntT) to ".map(",
                    )
            return all
                .flatMap { (kind, token) ->
                    listOf(false, true).map { nullable -> Arguments.of(kind, nullable, token) }
                }.stream()
        }

        @JvmStatic
        fun decodableMatrix(): Stream<Arguments> {
            val all =
                scalarPairs.map { (k, _, dec) -> k to dec } +
                    listOf(
                        SAMPLE_NON_RECORD_SEALED to ".varint()",
                        Kind.NullableT(Kind.StringT) to "if (!inp.boolean()) null else inp.string()",
                        Kind.OptionalT(Kind.StringT) to "Optional.empty()",
                        Kind.SetT(Kind.IntT) to "inp.set {",
                        Kind.ListT(Kind.IntT) to "collectionCount()",
                        Kind.MapT(Kind.StringT, Kind.IntT) to "inp.map(",
                    )
            return all
                .flatMap { (kind, token) ->
                    listOf(false, true).map { nullable -> Arguments.of(kind, nullable, token) }
                }.stream()
        }

        @JvmStatic
        fun deferredMatrix(): Stream<Arguments> {
            val record = sampleRecord()
            val nested =
                Kind.RecordT(
                    BoundaryTypeName("com.example", listOf("Outer")),
                    listOf(Kind.Component("inner", record, Kind.Reader.KotlinProperty("inner"))),
                )
            val all =
                listOf(
                    record to "inContext(\"label\")",
                    nested to "inner_()",
                    SAMPLE_SEALED to ".varint()",
                    Kind.NullableT(record) to "if (!inp.boolean())",
                    Kind.OptionalT(record) to "Optional.of(",
                    Kind.SetT(record) to "buildUniqueSet(",
                    Kind.ListT(record) to "collectionCount()",
                    Kind.MapT(Kind.StringT, record) to "buildMap",
                    Kind.MapT(Kind.StringT, Kind.IntT) to "inp.map(",
                )
            return all
                .flatMap { (kind, token) ->
                    listOf(false, true).map { nullable -> Arguments.of(kind, nullable, token) }
                }.stream()
        }
    }
}
