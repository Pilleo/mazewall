// @ref: docs/architecture/portals.md
@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Contract analyzer inspects java.lang.reflect type, record, and constructor metadata.

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.spi.schema.BoundaryTypes.AdapterSpec
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.BoundaryTypes.NullableInspector
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.lang.reflect.Constructor
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Parameter
import java.lang.reflect.ParameterizedType
import java.lang.reflect.RecordComponent
import java.lang.reflect.Type
import java.lang.reflect.TypeVariable

/**
 * Internal implementation helpers extracted from [BoundaryTypes] to keep each schema file well
 * within the 800-line file budget while preserving exact [BoundaryTypes.Kind] binary compatibility.
 */
internal object BoundaryTypeKinds {
    private const val MAX_SCHEMA_DEPTH = 32

    fun isRecordComponentNullable(
        owner: Class<*>,
        index: Int,
        component: RecordComponent,
    ): Boolean {
        val field = owner.declaredFields.firstOrNull { it.name == component.name }
        val cf = ClassfileNullability.forClass(owner)
        val ctor = BoundaryTypes.findRecordCanonicalConstructor(owner)
        return BoundaryTypes.hasNullableAnnotation(component.annotations) ||
            BoundaryTypes.hasNullableAnnotation(component.annotatedType.annotations) ||
            BoundaryTypes.hasNullableAnnotation(component.accessor.annotations) ||
            BoundaryTypes.hasNullableAnnotation(component.accessor.annotatedReturnType.annotations) ||
            (
                field != null &&
                    (
                        BoundaryTypes.hasNullableAnnotation(field.annotations) ||
                            BoundaryTypes.hasNullableAnnotation(field.annotatedType.annotations)
                    )
            ) ||
            cf.isRecordComponentNullable(component.name) ||
            cf.isFieldNullable(component.name) ||
            cf.isMethodReturnNullable(component.accessor.name, component.accessor.descriptorString()) ||
            (ctor != null && cf.isMethodParamNullable("<init>", ctor.descriptorString(), index, ctor.parameterCount))
    }

    fun isPojoComponentNullable(
        owner: Class<*>,
        index: Int,
        parameter: Parameter,
        name: String,
    ): Boolean {
        val field = owner.declaredFields.firstOrNull { it.name == name }
        val getter = ClassfileNullability.findPojoGetter(owner, name)
        val cf = ClassfileNullability.forClass(owner)
        val ctor = parameter.declaringExecutable as? Constructor<*>
        return BoundaryTypes.hasNullableAnnotation(parameter.annotations) ||
            BoundaryTypes.hasNullableAnnotation(parameter.annotatedType.annotations) ||
            (
                field != null &&
                    (
                        BoundaryTypes.hasNullableAnnotation(field.annotations) ||
                            BoundaryTypes.hasNullableAnnotation(field.annotatedType.annotations)
                    )
            ) ||
            (
                getter != null &&
                    (
                        BoundaryTypes.hasNullableAnnotation(getter.annotations) ||
                            BoundaryTypes.hasNullableAnnotation(getter.annotatedReturnType.annotations)
                    )
            ) ||
            cf.isFieldNullable(name) ||
            (getter != null && cf.isMethodReturnNullable(getter.name, getter.descriptorString())) ||
            (ctor != null && cf.isMethodParamNullable("<init>", ctor.descriptorString(), index, ctor.parameterCount))
    }

    fun kindOfValue(
        type: Type,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.Value {
        require(context.fields.size <= MAX_SCHEMA_DEPTH) {
            "portal boundary ${context.path}: schema nesting exceeds $MAX_SCHEMA_DEPTH levels"
        }
        return when (type) {
            is Class<*> -> classValueKind(type, context, stack, nullableInspector, adapters)
            is ParameterizedType -> parameterizedValueKind(type, context, stack, nullableInspector, adapters)
            is TypeVariable<*> ->
                throw IllegalArgumentException("portal boundary ${context.path}: unresolved generic type variable $type")
            else ->
                throw IllegalArgumentException("portal boundary ${context.path}: forbids unresolved generic type $type")
        }
    }

    private fun classValueKind(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.Value {
        require(type != Void.TYPE && type != Void::class.java) {
            "portal boundary ${context.path}: Unit/Void is supported only as a method return type"
        }
        require(type.name != BoundaryTypes.READ_FD) {
            "portal boundary ${context.path}: Capability.ReadFd is supported only as a direct inbound parameter"
        }
        require(type.name != BoundaryTypes.PORTAL_BLOB) {
            "portal boundary ${context.path}: PortalBlob is supported only as a direct parameter or direct return type"
        }
        require(!type.isAnnotationPresent(PortalCallback::class.java)) {
            "portal boundary ${context.path}: @PortalCallback is supported only as a direct non-null method parameter"
        }
        require(!type.isAnnotationPresent(PortalHandle::class.java)) {
            "portal boundary ${context.path}: @PortalHandle is supported only as a direct non-null return type of a root service method"
        }
        BoundaryTypeTables.scalarValueKinds[type]?.let { return it }
        adapters[type]?.let { spec ->
            return Kind.AdaptedT(spec.id, BoundaryTypeName.fromClass(type), spec.wireKind)
        }
        return when {
            type.isEnum ->
                Kind.EnumT(
                    BoundaryTypeName.fromClass(type),
                    type.declaredFields
                        .filter { it.isEnumConstant }
                        .map { it.name }
                        .sorted(),
                )
            type.isSealed -> describeSealed(type, context, stack, nullableInspector, adapters)
            isEmptyObject(type) -> {
                BoundaryStructuredDescriptor.validateVisibility(type, context)
                Kind.EmptyObjectT(BoundaryTypeName.fromClass(type))
            }
            else -> structuredKind(type, context, stack, nullableInspector, adapters)
        }
    }

    private fun parameterizedValueKind(
        type: ParameterizedType,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.Value {
        val raw = type.rawType as? Class<*> ?: throw IllegalArgumentException(
            "portal boundary ${context.path}: raw generic type $type is not a class",
        )
        val arguments = type.actualTypeArguments
        return when (raw) {
            List::class.java -> {
                require(arguments.size == 1) { "portal boundary ${context.path}: list $type must have exactly one element type" }
                Kind.ListT(kindOfValue(arguments.single(), context.element(), stack, nullableInspector, adapters))
            }
            Set::class.java -> {
                require(arguments.size == 1) { "portal boundary ${context.path}: set $type must have exactly one element type" }
                Kind.SetT(kindOfValue(arguments.single(), context.element(), stack, nullableInspector, adapters))
            }
            java.util.Optional::class.java -> {
                require(arguments.size == 1) { "portal boundary ${context.path}: Optional $type must have exactly one element type" }
                Kind.OptionalT(kindOfValue(arguments.single(), context.field("value"), stack, nullableInspector, adapters))
            }
            Map::class.java -> {
                require(arguments.size == 2) { "portal boundary ${context.path}: map $type must have key and value types" }
                val key =
                    requireNotNull(mapKeyKind(arguments[0])) {
                        "portal boundary ${context.mapKey().path}: map key ${arguments[0].typeName} requires a built-in value scalar or enum"
                    }
                Kind.MapT(
                    key,
                    kindOfValue(arguments[1], context.mapValue(), stack, nullableInspector, adapters),
                )
            }
            else -> throw IllegalArgumentException(
                "portal boundary ${context.path}: forbids generic type $type; only List<T>, Set<T>, Optional<T>, and Map<K,V> are supported",
            )
        }
    }

    private fun mapKeyKind(type: Type): Kind.Value? {
        val clazz = type as? Class<*> ?: return null
        BoundaryTypeTables.scalarValueKinds[clazz]?.let { scalar ->
            return if (scalar in BoundaryTypeTables.MAP_KEY_EXCLUDED_SCALARS) null else scalar
        }
        return if (clazz.isEnum) {
            Kind.EnumT(
                BoundaryTypeName.fromClass(clazz),
                clazz.declaredFields
                    .filter { it.isEnumConstant }
                    .map { it.name }
                    .sorted(),
            )
        } else {
            null
        }
    }

    private fun isEmptyObject(type: Class<*>): Boolean {
        if (type.isInterface || type.isEnum || type.isRecord || type.isArray || type.isPrimitive) return false
        if (!Modifier.isPublic(type.modifiers) || !Modifier.isFinal(type.modifiers)) return false
        val hasInstance =
            type.declaredFields.any {
                it.name == "INSTANCE" &&
                    Modifier.isPublic(it.modifiers) &&
                    Modifier.isStatic(it.modifiers) &&
                    Modifier.isFinal(it.modifiers) &&
                    it.type == type
            }
        return hasInstance && type.declaredFields.all { Modifier.isStatic(it.modifiers) || it.isSynthetic }
    }

    private fun describeSealed(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.Value {
        BoundaryStructuredDescriptor.validateVisibility(type, context)
        require(stack.add(type.name)) { "portal boundary ${context.path}: forbids recursive type ${type.name}" }
        return try {
            val permitted = type.permittedSubclasses
            require(!permitted.isNullOrEmpty()) {
                "portal boundary ${context.path}: sealed type ${type.name} has no permitted subclasses"
            }
            val sorted = permitted.sortedBy { it.name }
            val seenLeaves = mutableSetOf<String>()
            val subtypes =
                sorted.mapIndexed { tag, sub ->
                    require(sub != type) { "portal boundary ${context.path}: sealed type ${type.name} cannot permit itself" }
                    require(sub.isSealed || sub.isEnum || Modifier.isFinal(sub.modifiers)) {
                        "portal boundary ${context.path}: sealed subtype ${sub.name} must be final, enum, or sealed"
                    }
                    val subKind = classValueKind(sub, context.field(sub.simpleName), stack, nullableInspector, adapters)
                    require(subKind is Kind.RecordT || subKind is Kind.EmptyObjectT || subKind is Kind.EnumT || subKind is Kind.SealedT) {
                        "portal boundary ${context.path}: unsupported sealed subtype kind $subKind for ${sub.name}"
                    }
                    for (leaf in leafTypeNames(subKind)) {
                        require(seenLeaves.add(leaf)) {
                            "portal boundary ${context.path}: sealed type ${type.name} has overlapping subtype $leaf"
                        }
                    }
                    Kind.Subtype(tag, subKind)
                }
            Kind.SealedT(BoundaryTypeName.fromClass(type), java.util.List.copyOf(subtypes))
        } finally {
            stack.remove(type.name)
        }
    }

    private fun leafTypeNames(kind: Kind.Value): List<String> =
        when (kind) {
            is Kind.RecordT -> listOf(kind.typeName.binaryName)
            is Kind.EmptyObjectT -> listOf(kind.typeName.binaryName)
            is Kind.EnumT -> listOf(kind.typeName.binaryName)
            is Kind.SealedT -> kind.subtypes.flatMap { leafTypeNames(it.kind) }
            is Kind.AdaptedT,
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            is Kind.NullableT, is Kind.OptionalT, is Kind.ListT, is Kind.SetT, is Kind.MapT,
            -> emptyList()
        }

    private fun structuredKind(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.Value {
        BoundaryStructuredDescriptor.validateStructuredType(type, context)
        require(stack.add(type.name)) { "portal boundary ${context.path}: forbids recursive type ${type.name}" }
        return try {
            if (type.isRecord) {
                BoundaryStructuredDescriptor.describeRecord(type, context, stack, nullableInspector, adapters)
            } else {
                BoundaryStructuredDescriptor.describePojo(type, context, stack, nullableInspector, adapters)
            }
        } finally {
            stack.remove(type.name)
        }
    }

    fun sameGenericBoundaryType(
        actual: Type,
        expected: Type,
    ): Boolean =
        when {
            actual is Class<*> && expected is Class<*> -> sameBoundaryType(actual, expected)
            actual is ParameterizedType && expected is ParameterizedType -> sameParameterizedType(actual, expected)
            else -> false
        }

    private fun sameParameterizedType(
        actual: ParameterizedType,
        expected: ParameterizedType,
    ): Boolean {
        val actualRaw = actual.rawType as? Class<*>
        val expectedRaw = expected.rawType as? Class<*>
        val actualArgs = actual.actualTypeArguments
        val expectedArgs = expected.actualTypeArguments
        return actualRaw != null &&
            expectedRaw != null &&
            sameBoundaryType(actualRaw, expectedRaw) &&
            actualArgs.size == expectedArgs.size &&
            actualArgs.indices.all { sameGenericBoundaryType(actualArgs[it], expectedArgs[it]) }
    }

    private fun sameBoundaryType(
        actual: Class<*>,
        expected: Class<*>,
    ): Boolean = BoundaryTypes.boxed(actual) == BoundaryTypes.boxed(expected)

    fun containsRecord(kind: Kind): Boolean =
        when (kind) {
            is Kind.RecordT -> true
            is Kind.AdaptedT -> containsRecord(kind.wireKind)
            is Kind.SealedT -> kind.subtypes.any { containsRecord(it.kind) }
            is Kind.NullableT -> containsRecord(kind.element)
            is Kind.OptionalT -> containsRecord(kind.element)
            is Kind.ListT -> containsRecord(kind.element)
            is Kind.SetT -> containsRecord(kind.element)
            is Kind.MapT -> containsRecord(kind.key) || containsRecord(kind.value)
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            is Kind.EmptyObjectT, is Kind.EnumT,
            Kind.ReadFd, Kind.Blob, is Kind.InputSnapshot, is Kind.CallbackT, Kind.UnitT, is Kind.HandleT,
            -> false
        }

    fun sealedSubtypeTypeName(kind: Kind.Value): BoundaryTypeName =
        when (kind) {
            is Kind.RecordT -> kind.typeName
            is Kind.EmptyObjectT -> kind.typeName
            is Kind.EnumT -> kind.typeName
            is Kind.SealedT -> kind.typeName
            is Kind.AdaptedT,
            is Kind.NullableT, is Kind.OptionalT, is Kind.ListT, is Kind.SetT, is Kind.MapT,
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            -> error("unsupported sealed subtype kind: $kind")
        }

    fun replyBudgetProfileFor(kind: Kind): ReplyBudgetProfile =
        when (kind) {
            Kind.UnitT,
            is Kind.HandleT,
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT,
            Kind.BytesT, Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            Kind.UuidT, Kind.InstantT,
            is Kind.EnumT, is Kind.EmptyObjectT,
            -> ReplyBudgetProfile.FLAT_SCALAR

            is Kind.NullableT -> replyBudgetProfileFor(kind.element)
            is Kind.OptionalT -> replyBudgetProfileFor(kind.element)

            Kind.StringT, Kind.BigDecimalT, Kind.UriT, Kind.BigIntegerT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            is Kind.ListT, is Kind.SetT, is Kind.MapT,
            is Kind.RecordT, is Kind.SealedT, is Kind.AdaptedT,
            Kind.ReadFd, Kind.Blob, is Kind.InputSnapshot, is Kind.CallbackT,
            -> ReplyBudgetProfile.STRUCTURED
        }

    fun methodDescriptorString(method: Method): String = method.descriptorString()
}

private fun Constructor<*>.descriptorString(): String = parameterTypes.joinToString(prefix = "(", postfix = ")V", separator = "") { it.descriptorString() }

private fun Method.descriptorString(): String = parameterTypes.joinToString(prefix = "(", postfix = ")${returnType.descriptorString()}", separator = "") { it.descriptorString() }
