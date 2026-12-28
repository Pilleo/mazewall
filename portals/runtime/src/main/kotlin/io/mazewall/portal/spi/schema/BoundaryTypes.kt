@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Contract analyzer inspects java.lang.reflect type, record, and constructor metadata.

package io.mazewall.portal.spi.schema

import io.mazewall.platform.lifecycle.MazewallInternal
import java.lang.reflect.AnnotatedType
import java.lang.reflect.Constructor
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Parameter
import java.lang.reflect.ParameterizedType
import java.lang.reflect.RecordComponent
import java.lang.reflect.Type
import java.lang.reflect.TypeVariable
import java.util.Locale

/**
 * Shared pure-JDK boundary type validator and schema classifier.
 * Free of KotlinPoet and `kotlin-reflect` dependencies; codegen supplies a
 * `kotlin-reflect` [NullableInspector] when analyzing Kotlin `@Metadata` DTOs.
 */
@MazewallInternal
public object BoundaryTypes {
    public const val READ_FD: String = "io.mazewall.portal.Capability\$ReadFd"
    public const val PORTAL_BLOB: String = "io.mazewall.portal.PortalBlob"
    private const val MAX_SCHEMA_DEPTH = 32

    internal fun isBuiltInScalar(type: Class<*>): Boolean = type in BoundaryTypeTables.scalarValueKinds

    internal fun isBuiltInContainer(type: Class<*>): Boolean = type in BoundaryTypeTables.BUILT_IN_CONTAINERS

    @MazewallInternal
    public interface NullableInspector {
        public fun isRecordComponentNullable(
            owner: Class<*>,
            index: Int,
            component: RecordComponent,
        ): Boolean

        public fun isPojoComponentNullable(
            owner: Class<*>,
            index: Int,
            parameter: Parameter,
            name: String,
        ): Boolean

        public fun hasUnsupportedNullableTypeArgument(
            owner: Class<*>,
            index: Int,
            component: RecordComponent?,
            parameter: Parameter?,
        ): Boolean = false
    }

    @MazewallInternal
    public object AnnotationNullableInspector : NullableInspector {
        override fun isRecordComponentNullable(
            owner: Class<*>,
            index: Int,
            component: RecordComponent,
        ): Boolean {
            val field = owner.declaredFields.firstOrNull { it.name == component.name }
            val cf = ClassfileNullability.forClass(owner)
            val ctor = findRecordCanonicalConstructor(owner)
            return hasNullableAnnotation(component.annotations) ||
                hasNullableAnnotation(component.annotatedType.annotations) ||
                hasNullableAnnotation(component.accessor.annotations) ||
                hasNullableAnnotation(component.accessor.annotatedReturnType.annotations) ||
                (field != null && (hasNullableAnnotation(field.annotations) || hasNullableAnnotation(field.annotatedType.annotations))) ||
                cf.isRecordComponentNullable(component.name) ||
                cf.isFieldNullable(component.name) ||
                cf.isMethodReturnNullable(component.accessor.name, component.accessor.descriptorString()) ||
                (ctor != null && cf.isMethodParamNullable("<init>", ctor.descriptorString(), index, ctor.parameterCount))
        }

        override fun isPojoComponentNullable(
            owner: Class<*>,
            index: Int,
            parameter: Parameter,
            name: String,
        ): Boolean {
            val field = owner.declaredFields.firstOrNull { it.name == name }
            val getter = ClassfileNullability.findPojoGetter(owner, name)
            val cf = ClassfileNullability.forClass(owner)
            val ctor = parameter.declaringExecutable as? Constructor<*>
            return hasNullableAnnotation(parameter.annotations) ||
                hasNullableAnnotation(parameter.annotatedType.annotations) ||
                (field != null && (hasNullableAnnotation(field.annotations) || hasNullableAnnotation(field.annotatedType.annotations))) ||
                (getter != null && (hasNullableAnnotation(getter.annotations) || hasNullableAnnotation(getter.annotatedReturnType.annotations))) ||
                cf.isFieldNullable(name) ||
                (getter != null && cf.isMethodReturnNullable(getter.name, getter.descriptorString())) ||
                (ctor != null && cf.isMethodParamNullable("<init>", ctor.descriptorString(), index, ctor.parameterCount))
        }

        override fun hasUnsupportedNullableTypeArgument(
            owner: Class<*>,
            index: Int,
            component: RecordComponent?,
            parameter: Parameter?,
        ): Boolean = ClassfileNullability.hasUnsupportedNullableTypeArgument(owner, index, component, parameter)
    }

    public fun hasNullableAnnotation(annotations: Array<Annotation>): Boolean = annotations.any { ann -> ann.annotationClass.java.name in ClassfileNullability.NULLABLE_ANNOTATION_NAMES }

    public fun hasNullableTypeArgument(annotatedType: AnnotatedType?): Boolean = ClassfileNullability.hasNullableTypeArgument(annotatedType)

    public fun hasMethodParameterNullableTypeArgument(
        method: Method,
        index: Int,
    ): Boolean = ClassfileNullability.hasMethodParameterNullableTypeArgument(method, index)

    public fun hasMethodReturnNullableTypeArgument(method: Method): Boolean = ClassfileNullability.hasMethodReturnNullableTypeArgument(method)

    public fun isMethodParameterNullable(
        method: Method,
        index: Int,
    ): Boolean {
        val parameter = method.parameters[index]
        val cf = ClassfileNullability.forClass(method.declaringClass)
        return hasNullableAnnotation(parameter.annotations) ||
            hasNullableAnnotation(parameter.annotatedType.annotations) ||
            cf.isMethodParamNullable(method.name, method.descriptorString(), index, method.parameterCount)
    }

    public fun isMethodReturnNullable(method: Method): Boolean {
        val cf = ClassfileNullability.forClass(method.declaringClass)
        return hasNullableAnnotation(method.annotations) ||
            hasNullableAnnotation(method.annotatedReturnType.annotations) ||
            cf.isMethodReturnNullable(method.name, method.descriptorString())
    }

    @MazewallInternal
    public data class AdapterSpec(
        public val id: String,
        public val wireKind: Kind.Value,
    )

    @MazewallInternal
    public sealed interface Kind {
        @MazewallInternal
        public sealed interface Value :
            Kind,
            Parameter,
            Result

        @MazewallInternal
        public sealed interface Parameter : Kind

        @MazewallInternal
        public sealed interface Result : Kind

        @MazewallInternal
        public data object BooleanT : Value

        @MazewallInternal
        public data object ByteT : Value

        @MazewallInternal
        public data object ShortT : Value

        @MazewallInternal
        public data object IntT : Value

        @MazewallInternal
        public data object LongT : Value

        @MazewallInternal
        public data object FloatT : Value

        @MazewallInternal
        public data object DoubleT : Value

        @MazewallInternal
        public data object CharT : Value

        @MazewallInternal
        public data object StringT : Value

        @MazewallInternal
        public data object BytesT : Value

        @MazewallInternal
        public data object UuidT : Value

        @MazewallInternal
        public data object InstantT : Value

        @MazewallInternal
        public data object BigDecimalT : Value

        @MazewallInternal
        public data object LocalDateT : Value

        @MazewallInternal
        public data object LocalTimeT : Value

        @MazewallInternal
        public data object LocalDateTimeT : Value

        @MazewallInternal
        public data object OffsetDateTimeT : Value

        @MazewallInternal
        public data object ZonedDateTimeT : Value

        @MazewallInternal
        public data object DurationT : Value

        @MazewallInternal
        public data object PeriodT : Value

        @MazewallInternal
        public data object UriT : Value

        @MazewallInternal
        public data object BigIntegerT : Value

        @MazewallInternal
        public data object IntArrayT : Value

        @MazewallInternal
        public data object LongArrayT : Value

        @MazewallInternal
        public data object FloatArrayT : Value

        @MazewallInternal
        public data object DoubleArrayT : Value

        @MazewallInternal
        public data class EmptyObjectT(
            public val typeName: BoundaryTypeName,
        ) : Value

        @MazewallInternal
        public data class AdaptedT(
            public val adapterId: String,
            public val externalTypeName: BoundaryTypeName,
            public val wireKind: Value,
        ) : Value {
            init {
                require(adapterId.isNotBlank()) { "adapted boundary type adapterId must not be blank" }
                require(wireKind !is AdaptedT) { "nested AdaptedT is forbidden" }
            }
        }

        @MazewallInternal
        public data class Subtype(
            public val tag: Int,
            public val kind: Value,
        ) {
            init {
                require(tag >= 0) { "sealed subtype tag must not be negative" }
            }
        }

        @MazewallInternal
        public data class SealedT(
            public val typeName: BoundaryTypeName,
            public val subtypes: List<Subtype>,
        ) : Value {
            init {
                require(subtypes.isNotEmpty()) { "sealed boundary type must have permitted subtypes" }
                subtypes.forEachIndexed { index, subtype ->
                    require(subtype.tag == index) { "sealed boundary subtype tags must be contiguous 0..N-1" }
                }
            }
        }

        @MazewallInternal
        public data class NullableT(
            public val element: Value,
        ) : Value {
            init {
                require(element !is NullableT) { "nested NullableT is forbidden" }
            }
        }

        @MazewallInternal
        public data class OptionalT(
            public val element: Value,
        ) : Value {
            init {
                require(element !is NullableT) { "Optional element cannot be NullableT" }
            }
        }

        @MazewallInternal
        public data class SetT(
            public val element: Value,
        ) : Value

        @MazewallInternal
        public data class EnumT(
            public val typeName: BoundaryTypeName,
            public val wireNames: List<String>,
        ) : Value

        @MazewallInternal
        public data object ReadFd : Parameter

        @MazewallInternal
        public data object Blob : Parameter

        @MazewallInternal
        public data class InputSnapshot(
            public val maximumBytes: Int,
        ) : Parameter {
            init {
                require(maximumBytes >= 0) { "portal input snapshot maximumBytes must not be negative" }
            }
        }

        @MazewallInternal
        public data object UnitT : Result

        @MazewallInternal
        public data class RecordT(
            public val typeName: BoundaryTypeName,
            public val components: List<Component>,
        ) : Value {
            init {
                require(components.isNotEmpty()) { "structured boundary type must have components" }
            }
        }

        @MazewallInternal
        public data class ListT(
            public val element: Value,
        ) : Value

        @MazewallInternal
        public data class MapT(
            public val key: Value,
            public val value: Value,
        ) : Value

        @MazewallInternal
        public data class Component(
            public val name: String,
            public val kind: Value,
            public val reader: Reader,
            public val genericType: Type? = null,
        )

        @MazewallInternal
        public sealed interface Reader {
            public val name: String

            @MazewallInternal
            public data class KotlinProperty(
                override val name: String,
            ) : Reader

            @MazewallInternal
            public data class Field(
                override val name: String,
            ) : Reader

            @MazewallInternal
            public data class Method(
                override val name: String,
            ) : Reader
        }
    }

    @MazewallInternal
    public data class PathContext(
        public val service: String,
        public val method: String,
        public val position: String,
        public val fields: List<String> = emptyList(),
    ) {
        public fun field(name: String): PathContext = copy(fields = fields + name)

        public fun element(): PathContext = copy(fields = fields + "[]")

        public fun mapKey(): PathContext = copy(fields = fields + "{key}")

        public fun mapValue(): PathContext = copy(fields = fields + "{value}")

        public val path: String
            get() {
                if (method.isEmpty() && position.isEmpty()) {
                    return if (fields.isEmpty()) service else "$service." + fields.joinToString(".")
                }
                val fieldSuffix = if (fields.isEmpty()) "" else "." + fields.joinToString(".")
                val descFieldSuffix = if (fields.isEmpty()) "" else " field " + fields.joinToString(".")
                val dotPath = "$service.$method.$position$fieldSuffix"
                val descPath = "$service.$method $position$descFieldSuffix"
                return if (position.startsWith("parameter ")) {
                    val paramName = position.removePrefix("parameter ")
                    "$service.$method.$paramName$fieldSuffix ($descPath)"
                } else {
                    "$dotPath ($descPath)"
                }
            }

        override fun toString(): String = path

        @MazewallInternal
        public companion object {
            public fun parameter(
                service: String,
                method: String,
                parameter: String,
            ): PathContext = PathContext(service, method, "parameter $parameter")

            public fun returnType(
                service: String,
                method: String,
            ): PathContext = PathContext(service, method, "return")

            public fun unspecified(label: String): PathContext = PathContext(label, "", "")
        }
    }

    public fun kindOfParameter(
        type: Type,
        context: PathContext,
        snapshot: io.mazewall.portal.PortalInputSnapshotAdapter? = null,
        nullableInspector: NullableInspector = AnnotationNullableInspector,
        adapters: Map<Class<*>, AdapterSpec> = emptyMap(),
    ): Kind.Parameter {
        if (snapshot != null) {
            require(type == java.io.InputStream::class.java) {
                "portal boundary ${context.path}: portal input snapshot adapter is supported only on an InputStream parameter"
            }
            return Kind.InputSnapshot(snapshot.maximumBytes)
        }
        return when {
            type is Class<*> && type.name == READ_FD -> Kind.ReadFd
            type is Class<*> && type.name == PORTAL_BLOB -> Kind.Blob
            else -> kindOfValue(type, context, mutableSetOf(), nullableInspector, adapters)
        }
    }

    public fun kindOfResult(
        type: Type,
        context: PathContext,
        nullableInspector: NullableInspector = AnnotationNullableInspector,
        adapters: Map<Class<*>, AdapterSpec> = emptyMap(),
    ): Kind.Result {
        if (type == Void.TYPE || type == Void::class.java) {
            return Kind.UnitT
        }
        require(type !is Class<*> || type.name != READ_FD) {
            "portal boundary ${context.path}: Capability.ReadFd is supported only as a direct inbound parameter"
        }
        require(type !is Class<*> || type.name != PORTAL_BLOB) {
            "portal boundary ${context.path}: PortalBlob is supported only as a direct inbound parameter"
        }
        return kindOfValue(type, context, mutableSetOf(), nullableInspector, adapters)
    }

    public fun kindOfValue(
        type: Type,
        context: PathContext = PathContext.unspecified(type.typeName),
        stack: MutableSet<String> = mutableSetOf(),
        nullableInspector: NullableInspector = AnnotationNullableInspector,
        adapters: Map<Class<*>, AdapterSpec> = emptyMap(),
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

    public fun kindOf(
        type: Type,
        stack: MutableSet<String> = mutableSetOf(),
        nullableInspector: NullableInspector = AnnotationNullableInspector,
        adapters: Map<Class<*>, AdapterSpec> = emptyMap(),
    ): Kind =
        when {
            type == Void.TYPE || type == Void::class.java -> Kind.UnitT
            type is Class<*> && type.name == READ_FD -> Kind.ReadFd
            type is Class<*> && type.name == PORTAL_BLOB -> Kind.Blob
            else -> kindOfValue(type, PathContext.unspecified(type.typeName), stack, nullableInspector, adapters)
        }

    public fun kindOf(
        type: Class<*>,
        stack: MutableSet<String> = mutableSetOf(),
        nullableInspector: NullableInspector = AnnotationNullableInspector,
    ): Kind = kindOf(type as Type, stack, nullableInspector)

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
        require(type.name != READ_FD) {
            "portal boundary ${context.path}: Capability.ReadFd is supported only as a direct inbound parameter"
        }
        require(type.name != PORTAL_BLOB) {
            "portal boundary ${context.path}: PortalBlob is supported only as a direct inbound parameter"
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

    public fun findRecordCanonicalConstructor(type: Class<*>): Constructor<*>? {
        val expectedTypes = type.recordComponents.map { it.type }
        return type.declaredConstructors.firstOrNull { it.parameterTypes.toList() == expectedTypes }
    }

    public fun sameGenericBoundaryType(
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
    ): Boolean = boxed(actual) == boxed(expected)

    public fun boxed(type: Class<*>): Class<*> = if (type.isPrimitive) BoundaryTypeTables.BOXED_PRIMITIVES[type] ?: type else type

    public fun startsWithIsPrefix(name: String): Boolean = name.startsWith("is") && name.length > 2 && name[2] !in 'a'..'z'

    public fun kotlinGetterName(propertyName: String): String = if (startsWithIsPrefix(propertyName)) propertyName else "get${capitalizeAscii(propertyName)}"

    public fun capitalizeAscii(name: String): String = name.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.ROOT) else it.toString() }

    public fun containsRecord(kind: Kind): Boolean =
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
            Kind.ReadFd, Kind.Blob, is Kind.InputSnapshot, Kind.UnitT,
            -> false
        }

    public fun sealedSubtypeTypeName(kind: Kind.Value): BoundaryTypeName =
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
}

private fun Constructor<*>.descriptorString(): String = parameterTypes.joinToString(prefix = "(", postfix = ")V", separator = "") { it.descriptorString() }

private fun Method.descriptorString(): String = parameterTypes.joinToString(prefix = "(", postfix = ")${returnType.descriptorString()}", separator = "") { it.descriptorString() }

@MazewallInternal
public fun <R> dispatchDeferredKind(
    kind: BoundaryTypes.Kind,
    onRecord: (BoundaryTypes.Kind.RecordT) -> R,
    onAdapted: (BoundaryTypes.Kind.AdaptedT) -> R,
    onSealed: (BoundaryTypes.Kind.SealedT) -> R,
    onNullable: (BoundaryTypes.Kind.NullableT) -> R,
    onOptional: (BoundaryTypes.Kind.OptionalT) -> R,
    onList: (BoundaryTypes.Kind.ListT) -> R,
    onSet: (BoundaryTypes.Kind.SetT) -> R,
    onMap: (BoundaryTypes.Kind.MapT) -> R,
): R =
    when (kind) {
        is BoundaryTypes.Kind.RecordT -> onRecord(kind)
        is BoundaryTypes.Kind.AdaptedT -> onAdapted(kind)
        is BoundaryTypes.Kind.SealedT -> onSealed(kind)
        is BoundaryTypes.Kind.NullableT -> onNullable(kind)
        is BoundaryTypes.Kind.OptionalT -> onOptional(kind)
        is BoundaryTypes.Kind.ListT -> onList(kind)
        is BoundaryTypes.Kind.SetT -> onSet(kind)
        is BoundaryTypes.Kind.MapT -> onMap(kind)
        BoundaryTypes.Kind.BooleanT, BoundaryTypes.Kind.ByteT, BoundaryTypes.Kind.ShortT, BoundaryTypes.Kind.IntT, BoundaryTypes.Kind.LongT,
        BoundaryTypes.Kind.FloatT, BoundaryTypes.Kind.DoubleT, BoundaryTypes.Kind.CharT, BoundaryTypes.Kind.StringT, BoundaryTypes.Kind.BytesT,
        BoundaryTypes.Kind.UuidT, BoundaryTypes.Kind.InstantT, BoundaryTypes.Kind.BigDecimalT, BoundaryTypes.Kind.UriT, BoundaryTypes.Kind.BigIntegerT,
        BoundaryTypes.Kind.LocalDateT, BoundaryTypes.Kind.LocalTimeT, BoundaryTypes.Kind.LocalDateTimeT, BoundaryTypes.Kind.OffsetDateTimeT, BoundaryTypes.Kind.ZonedDateTimeT,
        BoundaryTypes.Kind.DurationT, BoundaryTypes.Kind.PeriodT, BoundaryTypes.Kind.IntArrayT, BoundaryTypes.Kind.LongArrayT, BoundaryTypes.Kind.FloatArrayT, BoundaryTypes.Kind.DoubleArrayT,
        is BoundaryTypes.Kind.EmptyObjectT, is BoundaryTypes.Kind.EnumT, BoundaryTypes.Kind.ReadFd, BoundaryTypes.Kind.Blob, is BoundaryTypes.Kind.InputSnapshot, BoundaryTypes.Kind.UnitT,
        -> error("deferred decode requested for non-record portal boundary kind: $kind")
    }
