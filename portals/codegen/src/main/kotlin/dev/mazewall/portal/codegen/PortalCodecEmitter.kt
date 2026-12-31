package dev.mazewall.portal.codegen

import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.MemberName
import com.squareup.kotlinpoet.NameAllocator
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import kotlin.reflect.KType
import kotlin.reflect.KTypeParameter

internal object PortalCodecEmitter {
    private val SCALAR_WRITE_METHODS: Map<Kind, String> =
        mapOf(
            Kind.BooleanT to "boolean",
            Kind.ByteT to "byte",
            Kind.ShortT to "short",
            Kind.IntT to "int",
            Kind.LongT to "long",
            Kind.FloatT to "float",
            Kind.DoubleT to "double",
            Kind.CharT to "char",
            Kind.StringT to "string",
            Kind.BytesT to "bytes",
            Kind.UuidT to "uuid",
            Kind.InstantT to "instant",
            Kind.BigIntegerT to "bigInteger",
            Kind.IntArrayT to "intArray",
            Kind.LongArrayT to "longArray",
            Kind.FloatArrayT to "floatArray",
            Kind.DoubleArrayT to "doubleArray",
        )

    fun resolveKotlinType(
        kotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): KType? {
        var current = kotlinType
        val seen = mutableSetOf<KTypeParameter>()
        var next = (current?.classifier as? KTypeParameter)?.takeIf(seen::add)?.let(bindings::get)
        while (next != null) {
            current = next
            next = (current.classifier as? KTypeParameter)?.takeIf(seen::add)?.let(bindings::get)
        }
        return current
    }

    fun isMutableKotlinCollection(
        kotlinType: KType?,
        expectedRawName: String,
    ): Boolean = kotlinType?.toString()?.substringBefore('<')?.removeSuffix("?") == expectedRawName

    fun writeEncoded(
        kind: Kind,
        writer: CodeBlock,
        expression: CodeBlock,
        nullable: Boolean = false,
        names: NameAllocator,
        isLocalVariable: Boolean = true,
    ): CodeBlock =
        if (nullable) {
            val nonNullName = names.newName("nonNull", Any())
            CodeBlock
                .builder()
                .add("%L.nullable(%L) { %N ->\n", writer, expression, nonNullName)
                .indent()
                .add(writeEncoded(kind, writer, CodeBlock.of("%N", nonNullName), nullable = false, names = names, isLocalVariable = true))
                .unindent()
                .add("}\n")
                .build()
        } else if (kind is Kind.NullableT) {
            writeEncoded(kind.element, writer, expression, nullable = true, names = names, isLocalVariable = isLocalVariable)
        } else {
            writeEncodedScalarOrStructured(kind, writer, expression, names, isLocalVariable)
        }

    private fun writeEncodedScalarOrStructured(
        kind: Kind,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
        isLocalVariable: Boolean,
    ): CodeBlock =
        when (kind) {
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT,
            Kind.BigIntegerT, Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            -> CodeBlock.of("%L.${SCALAR_WRITE_METHODS.getValue(kind)}(%L)\n", writer, expression)
            Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT, Kind.UriT,
            -> CodeBlock.of("%L.string(%L.toString())\n", writer, expression)
            is Kind.EnumT -> CodeBlock.of("%L.enumValue(%L)\n", writer, expression)
            is Kind.EmptyObjectT, Kind.UnitT -> CodeBlock.of("")
            Kind.Blob, is Kind.InputSnapshot -> writeEncodedAuxiliary(kind as Kind.Parameter, writer, expression)
            is Kind.RecordT -> writeEncodedRecord(kind, writer, expression, names, isLocalVariable)
            Kind.ReadFd, is Kind.CallbackT, is Kind.HandleT, is Kind.AdaptedT ->
                error("unsupported codegen encode kind (requires granted FD, callback sink, handle open, or Portals.isolate runtime synthesis): $kind")
            is Kind.SealedT -> writeEncodedSealed(kind, writer, expression, names, isLocalVariable)
            is Kind.NullableT -> writeEncoded(kind.element, writer, expression, nullable = true, names = names, isLocalVariable = isLocalVariable)
            is Kind.OptionalT -> writeEncodedOptional(kind, writer, expression, names)
            is Kind.ListT -> writeEncodedCollection("list", kind.element, writer, expression, names)
            is Kind.SetT -> writeEncodedCollection("set", kind.element, writer, expression, names)
            is Kind.MapT -> writeEncodedMap(kind, writer, expression, names)
        }

    private fun writeEncodedAuxiliary(
        kind: Kind.Parameter,
        writer: CodeBlock,
        expression: CodeBlock,
    ): CodeBlock =
        when (kind) {
            Kind.Blob -> CodeBlock.of("%L.%M(%L)\n", writer, MemberName("dev.mazewall.portal.wire", "blob"), expression)
            is Kind.InputSnapshot -> CodeBlock.of("%L.inputSnapshot(%L, %L)\n", writer, expression, kind.maximumBytes)
            Kind.ReadFd -> error("ReadFd is not encoded in the payload")
            is Kind.CallbackT -> error("@PortalCallback codegen is not enabled yet")
            is Kind.Value -> error("value kind passed to writeEncodedAuxiliary: $kind")
        }

    private fun writeEncodedRecord(
        kind: Kind.RecordT,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
        isLocalVariable: Boolean,
    ): CodeBlock {
        val builder = CodeBlock.builder()
        val receiver =
            if (isLocalVariable) {
                expression
            } else {
                val recordName = names.newName("record", Any())
                builder.add("val %N = %L\n", recordName, expression)
                CodeBlock.of("%N", recordName)
            }
        kind.components.forEach { component ->
            builder.add(
                writeEncoded(
                    kind = component.kind,
                    writer = writer,
                    expression = propertyRead(receiver, component),
                    nullable = false,
                    names = names,
                    isLocalVariable = false,
                ),
            )
        }
        return builder.build()
    }

    private fun writeEncodedSealed(
        kind: Kind.SealedT,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
        isLocalVariable: Boolean,
    ): CodeBlock {
        val builder = CodeBlock.builder()
        val target =
            if (isLocalVariable) {
                expression
            } else {
                val varName = names.newName("sealedValue", Any())
                builder.add("val %N = %L\n", varName, expression)
                CodeBlock.of("%N", varName)
            }
        builder.add("when (%L) {\n", target).indent()
        kind.subtypes.forEach { subtype ->
            val subClass =
                dev.mazewall.portal.spi.schema.BoundaryTypes
                    .sealedSubtypeTypeName(subtype.kind)
                    .toKotlinPoetClassName()
            builder.add("is %T -> {\n", subClass).indent()
            builder.add("%L.varint(%L)\n", writer, subtype.tag)
            builder.add(writeEncoded(subtype.kind, writer, target, nullable = false, names = names, isLocalVariable = true))
            builder.unindent().add("}\n")
        }
        builder.unindent().add("}\n")
        return builder.build()
    }

    private fun writeEncodedOptional(
        kind: Kind.OptionalT,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
    ): CodeBlock {
        val itemName = names.newName("optValue", Any())
        return CodeBlock
            .builder()
            .add("%L.optional(%L) { %N ->\n", writer, expression, itemName)
            .indent()
            .add(writeEncoded(kind.element, writer, CodeBlock.of("%N", itemName), nullable = false, names = names, isLocalVariable = true))
            .unindent()
            .add("}\n")
            .build()
    }

    private fun writeEncodedCollection(
        methodName: String,
        elementKind: Kind,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
    ): CodeBlock {
        val itemName = names.newName("item", Any())
        return CodeBlock
            .builder()
            .add("%L.$methodName(%L) { %N ->\n", writer, expression, itemName)
            .indent()
            .add(writeEncoded(elementKind, writer, CodeBlock.of("%N", itemName), nullable = false, names = names, isLocalVariable = true))
            .unindent()
            .add("}\n")
            .build()
    }

    private fun writeEncodedMap(
        kind: Kind.MapT,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
    ): CodeBlock {
        val keyName = names.newName("key", Any())
        val valueName = names.newName("value", Any())
        return CodeBlock
            .builder()
            .add("%L.map(%L, { %N ->\n", writer, expression, keyName)
            .indent()
            .add(writeEncoded(kind.key, writer, CodeBlock.of("%N", keyName), nullable = false, names = names, isLocalVariable = true))
            .unindent()
            .add("}, { %N ->\n", valueName)
            .indent()
            .add(writeEncoded(kind.value, writer, CodeBlock.of("%N", valueName), nullable = false, names = names, isLocalVariable = true))
            .unindent()
            .add("})\n")
            .build()
    }

    private fun propertyRead(
        receiver: CodeBlock,
        component: Kind.Component,
    ): CodeBlock =
        when (component.reader) {
            is Kind.Reader.KotlinProperty -> CodeBlock.of("%L.%N", receiver, component.reader.name)
            is Kind.Reader.Field -> CodeBlock.of("%L.%N", receiver, component.reader.name)
            is Kind.Reader.Method -> CodeBlock.of("%L.%N()", receiver, component.reader.name)
        }

    fun containsRecord(kind: Kind): Boolean =
        dev.mazewall.portal.spi.schema.BoundaryTypes
            .containsRecord(kind)

    fun decodeDeferred(
        kind: Kind,
        reader: CodeBlock,
        nullable: Boolean = false,
        kotlinType: KType? = null,
        bindings: Map<KTypeParameter, KType> = emptyMap(),
        names: NameAllocator,
    ): CodeBlock = PortalCodecDecodeEmitter.decodeDeferred(kind, reader, nullable, kotlinType, bindings, names)

    fun decode(
        kind: Kind,
        reader: CodeBlock,
        nullable: Boolean = false,
        kotlinType: KType? = null,
        bindings: Map<KTypeParameter, KType> = emptyMap(),
    ): CodeBlock = PortalCodecDecodeEmitter.decode(kind, reader, nullable, kotlinType, bindings)
}

internal fun List<CodeBlock>.joinToCode(): CodeBlock {
    val builder = CodeBlock.builder()
    forEachIndexed { index, block ->
        if (index > 0) builder.add(", ")
        builder.add("%L", block)
    }
    return builder.build()
}
