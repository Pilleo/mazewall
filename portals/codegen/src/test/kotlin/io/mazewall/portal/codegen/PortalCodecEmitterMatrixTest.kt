package io.mazewall.portal.codegen

import com.squareup.kotlinpoet.ClassName
import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.NameAllocator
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
        kind: BoundaryTypes.Kind,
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
        kind: BoundaryTypes.Kind,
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
        kind: BoundaryTypes.Kind,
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
            PortalCodecEmitter.writeEncoded(BoundaryTypes.Kind.ReadFd, writer, expr, names = NameAllocator())
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decode(BoundaryTypes.Kind.ReadFd, reader)
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decode(sampleRecord(), reader)
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decodeDeferred(BoundaryTypes.Kind.IntT, reader, names = NameAllocator())
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decodeDeferred(BoundaryTypes.Kind.ReadFd, reader, names = NameAllocator())
        }
        assertFailsWith<IllegalStateException> {
            PortalCodecEmitter.decodeDeferred(BoundaryTypes.Kind.UnitT, reader, names = NameAllocator())
        }
    }

    @Test
    fun `containsRecord handles scalars records nested lists and maps`() {
        val record = sampleRecord()
        assertFalse(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.IntT))
        assertFalse(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.StringT))
        assertFalse(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.UnitT))
        assertFalse(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.ReadFd))
        assertFalse(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.InputSnapshot(64)))
        assertFalse(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.ListT(BoundaryTypes.Kind.IntT)))
        assertFalse(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.MapT(BoundaryTypes.Kind.StringT, BoundaryTypes.Kind.IntT)))
        assertTrue(PortalCodecEmitter.containsRecord(record))
        assertTrue(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.ListT(record)))
        assertTrue(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.MapT(BoundaryTypes.Kind.StringT, record)))
        assertTrue(PortalCodecEmitter.containsRecord(BoundaryTypes.Kind.MapT(record, BoundaryTypes.Kind.IntT)))
    }

    @Test
    fun `resolveKotlinType returns null for null input`() {
        assertEquals(null, PortalCodecEmitter.resolveKotlinType(null, emptyMap()))
        assertFalse(PortalCodecEmitter.isMutableKotlinCollection(null, "kotlin.collections.MutableList"))
    }

    companion object {
        private val SAMPLE_ENUM = BoundaryTypes.Kind.EnumT(ClassName("com.example", "Mode"), listOf("A", "B"))

        private fun sampleRecord(): BoundaryTypes.Kind.RecordT =
            BoundaryTypes.Kind.RecordT(
                ClassName("com.example", "Payload"),
                listOf(
                    BoundaryTypes.Kind.Component("flag", BoundaryTypes.Kind.BooleanT, BoundaryTypes.Kind.Reader.KotlinProperty("flag")),
                    BoundaryTypes.Kind.Component("count", BoundaryTypes.Kind.IntT, BoundaryTypes.Kind.Reader.Field("count")),
                    BoundaryTypes.Kind.Component("label", BoundaryTypes.Kind.StringT, BoundaryTypes.Kind.Reader.Method("getLabel")),
                ),
            )

        private val scalarPairs = listOf(
            Triple(BoundaryTypes.Kind.BooleanT, ".boolean(", ".boolean()"),
            Triple(BoundaryTypes.Kind.ByteT, ".byte(", ".byte()"),
            Triple(BoundaryTypes.Kind.ShortT, ".short(", ".short()"),
            Triple(BoundaryTypes.Kind.IntT, ".int(", ".int()"),
            Triple(BoundaryTypes.Kind.LongT, ".long(", ".long()"),
            Triple(BoundaryTypes.Kind.FloatT, ".float(", ".float()"),
            Triple(BoundaryTypes.Kind.DoubleT, ".double(", ".double()"),
            Triple(BoundaryTypes.Kind.CharT, ".char(", ".char()"),
            Triple(BoundaryTypes.Kind.StringT, ".string(", ".string()"),
            Triple(BoundaryTypes.Kind.BytesT, ".bytes(", ".bytes()"),
            Triple(BoundaryTypes.Kind.UuidT, ".string(", ".uuid()"),
            Triple(BoundaryTypes.Kind.InstantT, ".string(", ".instant()"),
            Triple(BoundaryTypes.Kind.BigDecimalT, ".string(", ".bigDecimal()"),
            Triple(SAMPLE_ENUM, ".name)", ".enumValue("),
            Triple(BoundaryTypes.Kind.InputSnapshot(128), ".inputSnapshot(", ".bytes().inputStream()"),
            Triple(BoundaryTypes.Kind.UnitT, "", "Unit"),
        )

        @JvmStatic
        fun encodableMatrix(): Stream<Arguments> {
            val all = scalarPairs.map { (k, enc, _) -> k to enc } + listOf(
                sampleRecord() to ".getLabel()",
                BoundaryTypes.Kind.ListT(BoundaryTypes.Kind.IntT) to ".list(",
                BoundaryTypes.Kind.MapT(BoundaryTypes.Kind.StringT, BoundaryTypes.Kind.IntT) to ".map(",
            )
            return all
                .flatMap { (kind, token) ->
                listOf(false, true).map { nullable -> Arguments.of(kind, nullable, token) }
            }.stream()
        }

        @JvmStatic
        fun decodableMatrix(): Stream<Arguments> {
            val all = scalarPairs.map { (k, _, dec) -> k to dec } + listOf(
                BoundaryTypes.Kind.ListT(BoundaryTypes.Kind.IntT) to "collectionCount()",
                BoundaryTypes.Kind.MapT(BoundaryTypes.Kind.StringT, BoundaryTypes.Kind.IntT) to "inp.map(",
            )
            return all
                .flatMap { (kind, token) ->
                listOf(false, true).map { nullable -> Arguments.of(kind, nullable, token) }
            }.stream()
        }

        @JvmStatic
        fun deferredMatrix(): Stream<Arguments> {
            val record = sampleRecord()
            val nested = BoundaryTypes.Kind.RecordT(
                ClassName("com.example", "Outer"),
                listOf(BoundaryTypes.Kind.Component("inner", record, BoundaryTypes.Kind.Reader.KotlinProperty("inner"))),
            )
            val all = listOf(
                record to "inContext(\"label\")",
                nested to "inner_()",
                BoundaryTypes.Kind.ListT(record) to "collectionCount()",
                BoundaryTypes.Kind.MapT(BoundaryTypes.Kind.StringT, record) to "buildMap",
                BoundaryTypes.Kind.MapT(BoundaryTypes.Kind.StringT, BoundaryTypes.Kind.IntT) to "inp.map(",
            )
            return all
                .flatMap { (kind, token) ->
                listOf(false, true).map { nullable -> Arguments.of(kind, nullable, token) }
            }.stream()
        }
    }
}
