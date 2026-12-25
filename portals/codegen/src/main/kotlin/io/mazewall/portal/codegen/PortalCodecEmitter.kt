package io.mazewall.portal.codegen

import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.NameAllocator
import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import kotlin.reflect.KClass
import kotlin.reflect.KParameter
import kotlin.reflect.KType
import kotlin.reflect.KTypeParameter
import kotlin.reflect.full.primaryConstructor

internal object PortalCodecEmitter {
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
    ): CodeBlock {
        if (nullable) {
            val nonNullName = names.newName("nonNull", Any())
            return CodeBlock
                .builder()
                .add("%L.nullable(%L) { %N ->\n", writer, expression, nonNullName)
                .indent()
                .add(
                    writeEncoded(
                        kind = kind,
                        writer = writer,
                        expression = CodeBlock.of("%N", nonNullName),
                        nullable = false,
                        names = names,
                        isLocalVariable = true,
                    ),
                ).unindent()
                .add("}\n")
                .build()
        }
        return when (kind) {
            Kind.BooleanT,
            Kind.ByteT,
            Kind.ShortT,
            Kind.IntT,
            Kind.LongT,
            Kind.FloatT,
            Kind.DoubleT,
            Kind.CharT,
            Kind.StringT,
            Kind.BytesT,
            -> writeEncodedScalar(kind, writer, expression)
            Kind.UuidT,
            Kind.InstantT,
            Kind.BigDecimalT,
            -> CodeBlock.of("%L.string(%L.toString())\n", writer, expression)
            is Kind.EnumT -> CodeBlock.of("%L.string(%L.name)\n", writer, expression)
            Kind.ReadFd -> error("ReadFd is not encoded in the payload")
            is Kind.InputSnapshot -> CodeBlock.of("%L.inputSnapshot(%L, %L)\n", writer, expression, kind.maximumBytes)
            Kind.UnitT -> CodeBlock.of("")
            is Kind.RecordT -> writeEncodedRecord(kind, writer, expression, names, isLocalVariable)
            is Kind.ListT -> writeEncodedList(kind, writer, expression, names)
            is Kind.MapT -> writeEncodedMap(kind, writer, expression, names)
        }
    }

    private fun writeEncodedRecord(
        kind: Kind.RecordT,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
        isLocalVariable: Boolean,
    ): CodeBlock {
        val builder = CodeBlock.builder()
        val receiver = if (isLocalVariable) {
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

    private fun writeEncodedList(
        kind: Kind.ListT,
        writer: CodeBlock,
        expression: CodeBlock,
        names: NameAllocator,
    ): CodeBlock {
        val itemName = names.newName("item", Any())
        return CodeBlock
            .builder()
            .add("%L.list(%L) { %N ->\n", writer, expression, itemName)
            .indent()
            .add(
                writeEncoded(
                    kind = kind.element,
                    writer = writer,
                    expression = CodeBlock.of("%N", itemName),
                    nullable = false,
                    names = names,
                    isLocalVariable = true,
                ),
            ).unindent()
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
            .add(
                writeEncoded(
                    kind = kind.key,
                    writer = writer,
                    expression = CodeBlock.of("%N", keyName),
                    nullable = false,
                    names = names,
                    isLocalVariable = true,
                ),
            ).unindent()
            .add("}, { %N ->\n", valueName)
            .indent()
            .add(
                writeEncoded(
                    kind = kind.value,
                    writer = writer,
                    expression = CodeBlock.of("%N", valueName),
                    nullable = false,
                    names = names,
                    isLocalVariable = true,
                ),
            ).unindent()
            .add("})\n")
            .build()
    }

    private fun writeEncodedScalar(
        kind: Kind,
        writer: CodeBlock,
        expression: CodeBlock,
    ): CodeBlock =
        when (kind) {
            Kind.BooleanT -> CodeBlock.of("%L.boolean(%L)\n", writer, expression)
            Kind.ByteT -> CodeBlock.of("%L.byte(%L)\n", writer, expression)
            Kind.ShortT -> CodeBlock.of("%L.short(%L)\n", writer, expression)
            Kind.IntT -> CodeBlock.of("%L.int(%L)\n", writer, expression)
            Kind.LongT -> CodeBlock.of("%L.long(%L)\n", writer, expression)
            Kind.FloatT -> CodeBlock.of("%L.float(%L)\n", writer, expression)
            Kind.DoubleT -> CodeBlock.of("%L.double(%L)\n", writer, expression)
            Kind.CharT -> CodeBlock.of("%L.char(%L)\n", writer, expression)
            Kind.StringT -> CodeBlock.of("%L.string(%L)\n", writer, expression)
            Kind.BytesT -> CodeBlock.of("%L.bytes(%L)\n", writer, expression)
            is Kind.EnumT,
            Kind.ReadFd,
            is Kind.InputSnapshot,
            Kind.UuidT,
            Kind.InstantT,
            Kind.BigDecimalT,
            Kind.UnitT,
            is Kind.RecordT,
            is Kind.ListT,
            is Kind.MapT,
            -> error("non-scalar portal boundary kind: $kind")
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
        when (kind) {
            is Kind.RecordT -> true
            is Kind.ListT -> containsRecord(kind.element)
            is Kind.MapT -> containsRecord(kind.key) || containsRecord(kind.value)
            Kind.BooleanT,
            Kind.ByteT,
            Kind.ShortT,
            Kind.IntT,
            Kind.LongT,
            Kind.FloatT,
            Kind.DoubleT,
            Kind.CharT,
            Kind.StringT,
            Kind.BytesT,
            Kind.UuidT,
            Kind.InstantT,
            Kind.BigDecimalT,
            is Kind.EnumT,
            Kind.ReadFd,
            is Kind.InputSnapshot,
            Kind.UnitT,
            -> false
        }

    /**
     * Reads the value now and defers application DTO construction until the receiver validates
     * the entire message. The broker also releases healthy workers before invoking the closure.
     */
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
        return when (kind) {
            is Kind.RecordT -> decodeDeferredRecord(kind, reader, resolvedKotlinType, names)
            is Kind.ListT -> {
                val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
                val itemsName = names.newName("items", Any())
                val itemVar = names.newName("item", Any())
                val toMutable = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableList")) ".toMutableList()" else ""
                CodeBlock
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
            is Kind.MapT -> decodeDeferredMap(kind, reader, resolvedKotlinType, bindings, names)
            Kind.BooleanT,
            Kind.ByteT,
            Kind.ShortT,
            Kind.IntT,
            Kind.LongT,
            Kind.FloatT,
            Kind.DoubleT,
            Kind.CharT,
            Kind.StringT,
            Kind.BytesT,
            Kind.UuidT,
            Kind.InstantT,
            Kind.BigDecimalT,
            is Kind.EnumT,
            Kind.ReadFd,
            is Kind.InputSnapshot,
            Kind.UnitT,
            -> error("deferred decode requested for non-record portal boundary kind: $kind")
        }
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
                    val rhs = if (containsRecord(component.kind)) {
                        decodeDeferred(component.kind, reader, kotlinType = compKotlinType, names = names)
                    } else {
                        decode(component.kind, reader, kotlinType = compKotlinType)
                    }
                    add("val %N = %L.inContext(%S) { %L }\n", compName, reader, component.name, rhs)
                }
                val ctorArgs = kind.components.map { component ->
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
        val valExpr = if (deferValue) {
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
                    add(
                        "({ buildMap { for ((%N, %N) in %N) put(%N, %N()) }$toMutable })\n",
                        keyVar,
                        valVar,
                        entriesName,
                        keyVar,
                        valVar,
                    )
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
        if (nullable) {
            return CodeBlock.of(
                "if (!%L.boolean()) null else %L",
                reader,
                decode(kind, reader, kotlinType = resolvedKotlinType, bindings = bindings),
            )
        }
        return when (kind) {
            Kind.BooleanT,
            Kind.ByteT,
            Kind.ShortT,
            Kind.IntT,
            Kind.LongT,
            Kind.FloatT,
            Kind.DoubleT,
            Kind.CharT,
            Kind.StringT,
            Kind.BytesT,
            -> decodeScalar(kind, reader)
            Kind.UuidT -> CodeBlock.of("%L.uuid()", reader)
            Kind.InstantT -> CodeBlock.of("%L.instant()", reader)
            Kind.BigDecimalT -> CodeBlock.of("%L.bigDecimal()", reader)
            is Kind.EnumT -> CodeBlock.of("%L.enumValue(%T::class.java)", reader, kind.typeName.toKotlinPoetClassName())
            Kind.ReadFd -> error("ReadFd is taken from granted FDs")
            is Kind.InputSnapshot -> CodeBlock.of("%L.bytes().inputStream()", reader)
            Kind.UnitT -> CodeBlock.of("Unit")
            is Kind.RecordT -> error("record decoding requires deferred construction")
            is Kind.ListT -> {
                val elementKotlinType = resolvedKotlinType?.arguments?.singleOrNull()?.type
                val suffix = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableList")) ".toMutableList()" else ""
                CodeBlock.of(
                    "buildList { repeat(%L.collectionCount()) { add(%L) } }$suffix",
                    reader,
                    decode(kind.element, reader, kotlinType = elementKotlinType, bindings = bindings),
                )
            }
            is Kind.MapT -> {
                val keyKotlinType = resolvedKotlinType?.arguments?.getOrNull(0)?.type
                val valueKotlinType = resolvedKotlinType?.arguments?.getOrNull(1)?.type
                val method = if (isMutableKotlinCollection(resolvedKotlinType, "kotlin.collections.MutableMap")) "mutableMap" else "map"
                CodeBlock.of(
                    "%L.$method({ %L }, { %L })",
                    reader,
                    decode(kind.key, reader, kotlinType = keyKotlinType, bindings = bindings),
                    decode(kind.value, reader, kotlinType = valueKotlinType, bindings = bindings),
                )
            }
        }
    }

    private fun decodeScalar(
        kind: Kind,
        reader: CodeBlock,
    ): CodeBlock =
        when (kind) {
            Kind.BooleanT -> CodeBlock.of("%L.boolean()", reader)
            Kind.ByteT -> CodeBlock.of("%L.byte()", reader)
            Kind.ShortT -> CodeBlock.of("%L.short()", reader)
            Kind.IntT -> CodeBlock.of("%L.int()", reader)
            Kind.LongT -> CodeBlock.of("%L.long()", reader)
            Kind.FloatT -> CodeBlock.of("%L.float()", reader)
            Kind.DoubleT -> CodeBlock.of("%L.double()", reader)
            Kind.CharT -> CodeBlock.of("%L.char()", reader)
            Kind.StringT -> CodeBlock.of("%L.string()", reader)
            Kind.BytesT -> CodeBlock.of("%L.bytes()", reader)
            is Kind.EnumT,
            Kind.ReadFd,
            is Kind.InputSnapshot,
            Kind.UuidT,
            Kind.InstantT,
            Kind.BigDecimalT,
            Kind.UnitT,
            is Kind.RecordT,
            is Kind.ListT,
            is Kind.MapT,
            -> error("non-scalar portal boundary kind: $kind")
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
