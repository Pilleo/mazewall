package io.mazewall.portal.codegen

import com.squareup.kotlinpoet.ClassName
import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.MemberName
import com.squareup.kotlinpoet.NameAllocator
import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import java.util.Optional
import kotlin.reflect.KClass
import kotlin.reflect.KParameter
import kotlin.reflect.KType
import kotlin.reflect.KTypeParameter
import kotlin.reflect.full.primaryConstructor

internal object PortalCodecEmitter {
    private val portalCodecClass = ClassName("io.mazewall.portal.wire", "PortalCodec")
    private val malformedExceptionClass = ClassName("io.mazewall.portal", "PortalMalformedPayloadException")
    private val optionalClass = Optional::class.java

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

    private val MEMBER_READ_METHODS: Map<Kind, String> =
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
            Kind.BigDecimalT to "bigDecimal",
        )

    private val RICH_EXT_READ_METHODS: Map<Kind, MemberName> =
        listOf(
            Kind.LocalDateT to "localDate",
            Kind.LocalTimeT to "localTime",
            Kind.LocalDateTimeT to "localDateTime",
            Kind.OffsetDateTimeT to "offsetDateTime",
            Kind.ZonedDateTimeT to "zonedDateTime",
            Kind.DurationT to "duration",
            Kind.PeriodT to "period",
            Kind.UriT to "uri",
            Kind.BigIntegerT to "bigInteger",
            Kind.IntArrayT to "intArray",
            Kind.LongArrayT to "longArray",
            Kind.FloatArrayT to "floatArray",
            Kind.DoubleArrayT to "doubleArray",
        ).associate { (kind, name) -> kind to MemberName("io.mazewall.portal.wire", name) }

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
            Kind.ReadFd -> error("ReadFd is not encoded in the payload")
            Kind.Blob, is Kind.InputSnapshot -> writeEncodedAuxiliary(kind as Kind.Parameter, writer, expression)
            is Kind.RecordT -> writeEncodedRecord(kind, writer, expression, names, isLocalVariable)
            is Kind.AdaptedT -> error("PortalTypeAdapter is supported only by Portals.isolate runtime synthesis")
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
            Kind.Blob -> CodeBlock.of("%L.%M(%L)\n", writer, MemberName("io.mazewall.portal.wire", "blob"), expression)
            is Kind.InputSnapshot -> CodeBlock.of("%L.inputSnapshot(%L, %L)\n", writer, expression, kind.maximumBytes)
            Kind.ReadFd -> error("ReadFd is not encoded in the payload")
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
                io.mazewall.portal.spi.schema.BoundaryTypes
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
        io.mazewall.portal.spi.schema.BoundaryTypes
            .containsRecord(kind)

    fun decodeDeferred(
        kind: Kind,
        reader: CodeBlock,
        nullable: Boolean = false,
        kotlinType: KType? = null,
        bindings: Map<KTypeParameter, KType> = emptyMap(),
        names: NameAllocator,
    ): CodeBlock {
        val resolvedKotlinType = resolveKotlinType(kotlinType, bindings)
        if (nullable) {
            return CodeBlock
                .builder()
                .add("if (!%L.boolean()) {\n", reader)
                .indent()
                .add("({ null })\n")
                .unindent()
                .add("} else {\n")
                .indent()
                .add("%L\n", decodeDeferred(kind, reader, nullable = false, kotlinType = resolvedKotlinType, bindings = bindings, names = names))
                .unindent()
                .add("}")
                .build()
        }
        if (kind is Kind.NullableT) {
            return decodeDeferred(kind.element, reader, nullable = true, kotlinType = resolvedKotlinType, bindings = bindings, names = names)
        }
        return when (kind) {
            is Kind.RecordT -> decodeDeferredRecord(kind, reader, resolvedKotlinType, names)
            is Kind.AdaptedT -> error("PortalTypeAdapter is supported only by Portals.isolate runtime synthesis")
            is Kind.SealedT -> decodeDeferredSealed(kind, reader, resolvedKotlinType, bindings, names)
            is Kind.NullableT -> decodeDeferred(kind.element, reader, nullable = true, kotlinType = resolvedKotlinType, bindings = bindings, names = names)
            is Kind.OptionalT -> decodeDeferredOptional(kind, reader, resolvedKotlinType, bindings, names)
            is Kind.ListT -> decodeDeferredList(kind, reader, resolvedKotlinType, bindings, names)
            is Kind.SetT -> decodeDeferredSet(kind, reader, resolvedKotlinType, bindings, names)
            is Kind.MapT -> decodeDeferredMap(kind, reader, resolvedKotlinType, bindings, names)
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            is Kind.EmptyObjectT, is Kind.EnumT,
            Kind.ReadFd, Kind.Blob, is Kind.InputSnapshot, Kind.UnitT,
            -> error("deferred decode requested for non-record portal boundary kind: $kind")
        }
    }

    private fun decodeDeferredList(
        kind: Kind.ListT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
        names: NameAllocator,
    ): CodeBlock {
        val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
        val itemsName = names.newName("items", Any())
        val itemVar = names.newName("item", Any())
        val toMutable = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableList")) ".toMutableList()" else ""
        return CodeBlock
            .builder()
            .add("run {\n")
            .indent()
            .add(
                "val %N = buildList { repeat(%L.collectionCount()) { add(%L) } }\n",
                itemsName,
                reader,
                decodeDeferred(kind.element, reader, kotlinType = elementKotlinType, bindings = bindings, names = names),
            ).add("({ %N.map { %N -> %N() }$toMutable })\n", itemsName, itemVar, itemVar)
            .unindent()
            .add("}")
            .build()
    }

    private fun decodeDeferredSealed(
        kind: Kind.SealedT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
        names: NameAllocator,
    ): CodeBlock {
        val tagName = names.newName("sealedTag", Any())
        val builder = CodeBlock.builder().add("when (val %N = %L.varint()) {\n", tagName, reader).indent()
        kind.subtypes.forEach { subtype ->
            val branchExpr =
                if (containsRecord(subtype.kind)) {
                    decodeDeferred(subtype.kind, reader, kotlinType = resolvedKotlinType, bindings = bindings, names = names)
                } else {
                    val vName = names.newName("sealedVal", Any())
                    CodeBlock.of(
                        "run { val %N = %L; ({ %N }) }",
                        vName,
                        decode(subtype.kind, reader, kotlinType = resolvedKotlinType, bindings = bindings),
                        vName,
                    )
                }
            builder.add("%L -> %L\n", subtype.tag, branchExpr)
        }
        builder.add("else -> throw %T(%S)\n", malformedExceptionClass, "sealed subtype tag out of range for ${kind.typeName.canonicalName}")
        builder.unindent().add("}")
        return builder.build()
    }

    private fun decodeDeferredOptional(
        kind: Kind.OptionalT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
        names: NameAllocator,
    ): CodeBlock {
        val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
        val itemName = names.newName("optDeferred", Any())
        return CodeBlock
            .builder()
            .add("if (!%L.boolean()) {\n", reader)
            .indent()
            .add("({ %T.empty() })\n", optionalClass)
            .unindent()
            .add("} else {\n")
            .indent()
            .add("val %N = %L\n", itemName, decodeDeferred(kind.element, reader, kotlinType = elementKotlinType, bindings = bindings, names = names))
            .add("({ %T.of(%N()) })\n", optionalClass, itemName)
            .unindent()
            .add("}")
            .build()
    }

    private fun decodeDeferredSet(
        kind: Kind.SetT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
        names: NameAllocator,
    ): CodeBlock {
        val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
        val itemsName = names.newName("items", Any())
        val toMutable = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableSet")) ".toMutableSet()" else ""
        return CodeBlock
            .builder()
            .add("run {\n")
            .indent()
            .add(
                "val %N = buildList { repeat(%L.collectionCount()) { add(%L) } }\n",
                itemsName,
                reader,
                decodeDeferred(kind.element, reader, kotlinType = elementKotlinType, bindings = bindings, names = names),
            ).add("({ %T.buildUniqueSet(%N)$toMutable })\n", portalCodecClass, itemsName)
            .unindent()
            .add("}")
            .build()
    }

    private fun decodeDeferredRecord(
        kind: Kind.RecordT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        names: NameAllocator,
    ): CodeBlock {
        val componentVars = kind.components.associateWith { component -> names.newName(component.name) }
        val compKotlinTypes = resolveComponentKotlinTypes(resolvedKotlinType)
        return CodeBlock
            .builder()
            .add("run {\n")
            .indent()
            .apply {
                kind.components.forEach { component ->
                    val compName = componentVars.getValue(component)
                    val compKotlinType = compKotlinTypes[component.name]
                    val rhs =
                        if (containsRecord(component.kind)) {
                            decodeDeferred(component.kind, reader, kotlinType = compKotlinType, names = names)
                        } else {
                            decode(component.kind, reader, kotlinType = compKotlinType)
                        }
                    add("val %N = %L.inContext(%S) { %L }\n", compName, reader, component.name, rhs)
                }
                val ctorArgs =
                    kind.components.map { component ->
                        val compName = componentVars.getValue(component)
                        if (containsRecord(component.kind)) CodeBlock.of("%N()", compName) else CodeBlock.of("%N", compName)
                    }
                add("({ %T(", kind.typeName.toKotlinPoetClassName())
                add(ctorArgs.joinToCode())
                add(") })\n")
            }.unindent()
            .add("}")
            .build()
    }

    private fun resolveComponentKotlinTypes(resolvedKotlinType: KType?): Map<String, KType> {
        val kClass = resolvedKotlinType?.classifier as? KClass<*> ?: return emptyMap()
        val ctor = kClass.primaryConstructor ?: kClass.constructors.singleOrNull { it.parameters.isNotEmpty() } ?: return emptyMap()
        return ctor.parameters
            .filter { it.kind == KParameter.Kind.VALUE }
            .mapNotNull { param -> param.name?.let { it to param.type } }
            .toMap()
    }

    private fun decodeDeferredMap(
        kind: Kind.MapT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
        names: NameAllocator,
    ): CodeBlock {
        val keyKotlinType = resolvedKotlinType?.arguments?.getOrNull(0)?.type
        val valueKotlinType = resolvedKotlinType?.arguments?.getOrNull(1)?.type
        val entriesName = names.newName("entries", Any())
        val keyVar = names.newName("entryKey", Any())
        val valVar = names.newName("entryValue", Any())
        val deferValue = containsRecord(kind.value)
        val toMutable = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableMap")) ".toMutableMap()" else ""
        val keyExpr = decode(kind.key, reader, kotlinType = keyKotlinType, bindings = bindings)
        val valExpr =
            if (deferValue) {
                decodeDeferred(kind.value, reader, kotlinType = valueKotlinType, bindings = bindings, names = names)
            } else {
                decode(kind.value, reader, kotlinType = valueKotlinType, bindings = bindings)
            }
        return CodeBlock
            .builder()
            .add("run {\n")
            .indent()
            .add("val %N = %L.map({ %L }, { %L })\n", entriesName, reader, keyExpr, valExpr)
            .apply {
                if (deferValue) {
                    add("({ buildMap { for ((%N, %N) in %N) put(%N, %N()) }$toMutable })\n", keyVar, valVar, entriesName, keyVar, valVar)
                } else {
                    add("({ %N$toMutable })\n", entriesName)
                }
            }.unindent()
            .add("}")
            .build()
    }

    fun decode(
        kind: Kind,
        reader: CodeBlock,
        nullable: Boolean = false,
        kotlinType: KType? = null,
        bindings: Map<KTypeParameter, KType> = emptyMap(),
    ): CodeBlock {
        val resolvedKotlinType = resolveKotlinType(kotlinType, bindings)
        return if (nullable) {
            CodeBlock.of("if (!%L.boolean()) null else %L", reader, decode(kind, reader, kotlinType = resolvedKotlinType, bindings = bindings))
        } else if (kind is Kind.NullableT) {
            decode(kind.element, reader, nullable = true, kotlinType = resolvedKotlinType, bindings = bindings)
        } else {
            decodeScalarOrStructured(kind, reader, resolvedKotlinType, bindings)
        }
    }

    private fun decodeScalarOrStructured(
        kind: Kind,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): CodeBlock =
        when (kind) {
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            -> CodeBlock.of("%L.${MEMBER_READ_METHODS.getValue(kind)}()", reader)
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            -> CodeBlock.of("%L.%M()", reader, RICH_EXT_READ_METHODS.getValue(kind))
            is Kind.EnumT -> CodeBlock.of("%L.enumValue(%T::class.java)", reader, kind.typeName.toKotlinPoetClassName())
            is Kind.EmptyObjectT -> CodeBlock.of("%T", kind.typeName.toKotlinPoetClassName())
            Kind.ReadFd -> error("ReadFd is taken from granted FDs")
            Kind.Blob, is Kind.InputSnapshot -> decodeAuxiliary(kind as Kind.Parameter, reader)
            Kind.UnitT -> CodeBlock.of("Unit")
            is Kind.RecordT, is Kind.AdaptedT -> error("unsupported codegen decode kind (requires deferred construction or runtime synthesis): $kind")
            is Kind.SealedT -> decodeSealed(kind, reader, resolvedKotlinType, bindings)
            is Kind.NullableT -> decode(kind.element, reader, nullable = true, kotlinType = resolvedKotlinType, bindings = bindings)
            is Kind.OptionalT -> decodeOptional(kind, reader, resolvedKotlinType, bindings)
            is Kind.ListT -> decodeList(kind, reader, resolvedKotlinType, bindings)
            is Kind.SetT -> decodeSet(kind, reader, resolvedKotlinType, bindings)
            is Kind.MapT -> decodeMap(kind, reader, resolvedKotlinType, bindings)
        }

    private fun decodeAuxiliary(
        kind: Kind.Parameter,
        reader: CodeBlock,
    ): CodeBlock =
        when (kind) {
            Kind.Blob -> CodeBlock.of("%L.%M()", reader, MemberName("io.mazewall.portal.wire", "portalBlob"))
            is Kind.InputSnapshot -> CodeBlock.of("%L.%M(%L)", reader, MemberName("io.mazewall.portal.wire", "inputSnapshot"), kind.maximumBytes)
            Kind.ReadFd -> error("ReadFd is taken from granted FDs")
            is Kind.Value -> error("value kind passed to decodeAuxiliary: $kind")
        }

    private fun decodeSealed(
        kind: Kind.SealedT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): CodeBlock {
        val builder = CodeBlock.builder().add("when (%L.varint()) {\n", reader).indent()
        kind.subtypes.forEach { subtype ->
            builder.add("%L -> %L\n", subtype.tag, decode(subtype.kind, reader, kotlinType = resolvedKotlinType, bindings = bindings))
        }
        builder.add("else -> throw %T(%S)\n", malformedExceptionClass, "sealed subtype tag out of range for ${kind.typeName.canonicalName}")
        return builder.unindent().add("}").build()
    }

    private fun decodeOptional(
        kind: Kind.OptionalT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): CodeBlock {
        val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
        return CodeBlock.of(
            "if (!%L.boolean()) %T.empty() else %T.of(%L)",
            reader,
            optionalClass,
            optionalClass,
            decode(kind.element, reader, kotlinType = elementKotlinType, bindings = bindings),
        )
    }

    private fun decodeList(
        kind: Kind.ListT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): CodeBlock {
        val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
        val suffix = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableList")) ".toMutableList()" else ""
        return CodeBlock.of(
            "buildList { repeat(%L.collectionCount()) { add(%L) } }$suffix",
            reader,
            decode(kind.element, reader, kotlinType = elementKotlinType, bindings = bindings),
        )
    }

    private fun decodeSet(
        kind: Kind.SetT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): CodeBlock {
        val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
        val method = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableSet")) "mutableSet" else "set"
        return CodeBlock.of(
            "%L.$method { %L }",
            reader,
            decode(kind.element, reader, kotlinType = elementKotlinType, bindings = bindings),
        )
    }

    private fun decodeMap(
        kind: Kind.MapT,
        reader: CodeBlock,
        resolvedKotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): CodeBlock {
        val keyKotlinType = resolvedKotlinType?.arguments?.getOrNull(0)?.type
        val valueKotlinType = resolvedKotlinType?.arguments?.getOrNull(1)?.type
        val method = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableMap")) "mutableMap" else "map"
        return CodeBlock.of(
            "%L.$method({ %L }, { %L })",
            reader,
            decode(kind.key, reader, kotlinType = keyKotlinType, bindings = bindings),
            decode(kind.value, reader, kotlinType = valueKotlinType, bindings = bindings),
        )
    }
}

internal fun List<CodeBlock>.joinToCode(): CodeBlock {
    val builder = CodeBlock.builder()
    forEachIndexed { index, block ->
        if (index > 0) builder.add(", ")
        builder.add("%L", block)
    }
    return builder.build()
}
