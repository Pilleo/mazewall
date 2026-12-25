@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Contract analyzer inspects java.lang.reflect type, record, and constructor metadata.

package io.mazewall.portal.spi.schema

import io.mazewall.platform.lifecycle.MazewallInternal
import java.lang.reflect.Constructor
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Parameter
import java.lang.reflect.ParameterizedType
import java.lang.reflect.RecordComponent
import java.lang.reflect.Type
import java.lang.reflect.TypeVariable

/**
 * Shared pure-JDK boundary type validator and schema classifier.
 * Free of KotlinPoet and `kotlin-reflect` dependencies; codegen supplies a
 * `kotlin-reflect` [NullableInspector] when analyzing Kotlin `@Metadata` DTOs.
 */
@MazewallInternal
public object BoundaryTypes {
    public const val READ_FD: String = "io.mazewall.portal.Capability\$ReadFd"
    private const val MAX_SCHEMA_DEPTH = 32

    private val NULLABLE_ANNOTATION_NAMES: Set<String> =
        setOf(
            "org.jetbrains.annotations.Nullable",
            "org.jspecify.annotations.Nullable",
            "javax.annotation.Nullable",
            "jakarta.annotation.Nullable",
        )

    private val BOXED_PRIMITIVES: Map<Class<*>, Class<*>> =
        mapOf(
            java.lang.Boolean.TYPE to Boolean::class.javaObjectType,
            java.lang.Byte.TYPE to Byte::class.javaObjectType,
            java.lang.Short.TYPE to Short::class.javaObjectType,
            java.lang.Integer.TYPE to Int::class.javaObjectType,
            java.lang.Long.TYPE to Long::class.javaObjectType,
            java.lang.Float.TYPE to Float::class.javaObjectType,
            java.lang.Double.TYPE to Double::class.javaObjectType,
            java.lang.Character.TYPE to Char::class.javaObjectType,
            Void.TYPE to Void::class.java,
        )

    private val scalarValueKinds: Map<Class<*>?, Kind.Value> =
        mapOf(
            Boolean::class.javaPrimitiveType to Kind.BooleanT,
            Boolean::class.javaObjectType to Kind.BooleanT,
            Byte::class.javaPrimitiveType to Kind.ByteT,
            Byte::class.javaObjectType to Kind.ByteT,
            Short::class.javaPrimitiveType to Kind.ShortT,
            Short::class.javaObjectType to Kind.ShortT,
            Int::class.javaPrimitiveType to Kind.IntT,
            Int::class.javaObjectType to Kind.IntT,
            Long::class.javaPrimitiveType to Kind.LongT,
            Long::class.javaObjectType to Kind.LongT,
            Float::class.javaPrimitiveType to Kind.FloatT,
            Float::class.javaObjectType to Kind.FloatT,
            Double::class.javaPrimitiveType to Kind.DoubleT,
            Double::class.javaObjectType to Kind.DoubleT,
            Char::class.javaPrimitiveType to Kind.CharT,
            Char::class.javaObjectType to Kind.CharT,
            String::class.java to Kind.StringT,
            ByteArray::class.java to Kind.BytesT,
            java.util.UUID::class.java to Kind.UuidT,
            java.time.Instant::class.java to Kind.InstantT,
            java.math.BigDecimal::class.java to Kind.BigDecimalT,
        )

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
    }

    @MazewallInternal
    public object AnnotationNullableInspector : NullableInspector {
        override fun isRecordComponentNullable(
            owner: Class<*>,
            index: Int,
            component: RecordComponent,
        ): Boolean {
            val field = owner.declaredFields.firstOrNull { it.name == component.name }
            return hasNullableAnnotation(component.annotations) ||
                hasNullableAnnotation(component.annotatedType.annotations) ||
                hasNullableAnnotation(component.accessor.annotations) ||
                hasNullableAnnotation(component.accessor.annotatedReturnType.annotations) ||
                (field != null && (hasNullableAnnotation(field.annotations) || hasNullableAnnotation(field.annotatedType.annotations)))
        }

        override fun isPojoComponentNullable(
            owner: Class<*>,
            index: Int,
            parameter: Parameter,
            name: String,
        ): Boolean {
            val field = owner.declaredFields.firstOrNull { it.name == name }
            val suffix = capitalizeAscii(name)
            val candidateNames = listOf(name, "get$suffix", "is$suffix")
            val getter = owner.methods.firstOrNull { it.name in candidateNames && it.parameterCount == 0 }
            return hasNullableAnnotation(parameter.annotations) ||
                hasNullableAnnotation(parameter.annotatedType.annotations) ||
                (field != null && (hasNullableAnnotation(field.annotations) || hasNullableAnnotation(field.annotatedType.annotations))) ||
                (getter != null && (hasNullableAnnotation(getter.annotations) || hasNullableAnnotation(getter.annotatedReturnType.annotations)))
        }
    }

    public fun hasNullableAnnotation(annotations: Array<Annotation>): Boolean = annotations.any { ann -> ann.annotationClass.java.name in NULLABLE_ANNOTATION_NAMES }

    public fun isMethodParameterNullable(
        method: Method,
        index: Int,
    ): Boolean {
        val parameter = method.parameters[index]
        return hasNullableAnnotation(parameter.annotations) ||
            hasNullableAnnotation(parameter.annotatedType.annotations)
    }

    public fun isMethodReturnNullable(method: Method): Boolean =
        hasNullableAnnotation(method.annotations) ||
            hasNullableAnnotation(method.annotatedReturnType.annotations)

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
        public data class EnumT(
            public val typeName: BoundaryTypeName,
            public val wireNames: List<String>,
        ) : Value

        @MazewallInternal
        public data object ReadFd : Parameter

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
    ): Kind.Parameter {
        if (snapshot != null) {
            require(type == java.io.InputStream::class.java) {
                "portal boundary ${context.path}: portal input snapshot adapter is supported only on an InputStream parameter"
            }
            return Kind.InputSnapshot(snapshot.maximumBytes)
        }
        if (type is Class<*> && type.name == READ_FD) {
            return Kind.ReadFd
        }
        return kindOfValue(type, context, mutableSetOf(), nullableInspector)
    }

    public fun kindOfResult(
        type: Type,
        context: PathContext,
        nullableInspector: NullableInspector = AnnotationNullableInspector,
    ): Kind.Result {
        if (type == Void.TYPE || type == Void::class.java) {
            return Kind.UnitT
        }
        require(type !is Class<*> || type.name != READ_FD) {
            "portal boundary ${context.path}: Capability.ReadFd is supported only as a direct inbound parameter"
        }
        return kindOfValue(type, context, mutableSetOf(), nullableInspector)
    }

    public fun kindOfValue(
        type: Type,
        context: PathContext = PathContext.unspecified(type.typeName),
        stack: MutableSet<String> = mutableSetOf(),
        nullableInspector: NullableInspector = AnnotationNullableInspector,
    ): Kind.Value {
        require(context.fields.size <= MAX_SCHEMA_DEPTH) {
            "portal boundary ${context.path}: schema nesting exceeds $MAX_SCHEMA_DEPTH levels"
        }
        return when (type) {
            is Class<*> -> classValueKind(type, context, stack, nullableInspector)
            is ParameterizedType -> parameterizedValueKind(type, context, stack, nullableInspector)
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
    ): Kind =
        if (type == Void.TYPE || type == Void::class.java) {
            Kind.UnitT
        } else if (type is Class<*> && type.name == READ_FD) {
            Kind.ReadFd
        } else {
            kindOfValue(type, PathContext.unspecified(type.typeName), stack, nullableInspector)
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
    ): Kind.Value {
        require(type != Void.TYPE && type != Void::class.java) {
            "portal boundary ${context.path}: Unit/Void is supported only as a method return type"
        }
        require(type.name != READ_FD) {
            "portal boundary ${context.path}: Capability.ReadFd is supported only as a direct inbound parameter"
        }
        scalarValueKinds[type]?.let { return it }
        return if (type.isEnum) {
            Kind.EnumT(
                BoundaryTypeName.fromClass(type),
                type.declaredFields
                    .filter { it.isEnumConstant }
                    .map { it.name }
                    .sorted(),
            )
        } else {
            structuredKind(type, context, stack, nullableInspector)
        }
    }

    private fun parameterizedValueKind(
        type: ParameterizedType,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
    ): Kind.Value {
        val raw = type.rawType as? Class<*> ?: throw IllegalArgumentException(
            "portal boundary ${context.path}: raw generic type $type is not a class",
        )
        val arguments = type.actualTypeArguments
        return when (raw) {
            List::class.java -> {
                require(arguments.size == 1) { "portal boundary ${context.path}: list $type must have exactly one element type" }
                Kind.ListT(kindOfValue(arguments.single(), context.element(), stack, nullableInspector))
            }
            Map::class.java -> {
                require(arguments.size == 2) { "portal boundary ${context.path}: map $type must have key and value types" }
                val key = scalarValueKinds[arguments[0]]
                require(key != null && key != Kind.BytesT) {
                    "portal boundary ${context.mapKey().path}: map key ${arguments[0].typeName} requires a built-in value scalar"
                }
                Kind.MapT(
                    key,
                    kindOfValue(arguments[1], context.mapValue(), stack, nullableInspector),
                )
            }
            else -> throw IllegalArgumentException(
                "portal boundary ${context.path}: forbids generic type $type; only List<T> and Map<K,V> are supported",
            )
        }
    }

    private fun structuredKind(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
    ): Kind.Value {
        validateStructuredType(type, context)
        require(stack.add(type.name)) { "portal boundary ${context.path}: forbids recursive type ${type.name}" }
        return try {
            if (type.isRecord) {
                describeRecord(type, context, stack, nullableInspector)
            } else {
                describePojo(type, context, stack, nullableInspector)
            }
        } finally {
            stack.remove(type.name)
        }
    }

    private fun validateStructuredType(
        type: Class<*>,
        context: PathContext,
    ) {
        require(!type.isArray) { "portal boundary ${context.path}: forbids array type ${type.name}; only byte[] is allowed" }
        require(!type.isInterface && !type.isPrimitive) { "portal boundary ${context.path}: forbids type ${type.name}" }
        require(!Modifier.isAbstract(type.modifiers)) { "portal boundary ${context.path}: abstract DTO ${type.name} is not constructible" }
        require(!isJdkForbidden(type)) {
            "portal boundary ${context.path}: forbids type ${type.name}; " +
                "allowed: primitives, String, byte[], records/POJOs of those, Capability.ReadFd"
        }
        require(Modifier.isPublic(type.modifiers)) { "portal boundary ${context.path}: type ${type.name} must be public" }
        require(!type.isLocalClass && !type.isAnonymousClass) {
            "portal boundary ${context.path}: type ${type.name} must be a top-level or static nested class"
        }
        require(!type.isMemberClass || Modifier.isStatic(type.modifiers)) {
            "portal boundary ${context.path}: member type ${type.name} must be static"
        }
        var enclosing = type.enclosingClass
        while (enclosing != null) {
            require(Modifier.isPublic(enclosing.modifiers)) {
                "portal boundary ${context.path}: type ${type.name} enclosing class ${enclosing.name} must be public"
            }
            enclosing = enclosing.enclosingClass
        }
    }

    private fun isJdkForbidden(type: Class<*>): Boolean {
        val name = type.name
        return name.startsWith("java.io.") ||
            name.startsWith("java.nio.") ||
            name.startsWith("java.net.") ||
            name.startsWith("java.util.") ||
            name.startsWith("javax.") ||
            name.startsWith("kotlin.jvm.functions.") ||
            name == "java.lang.Object" ||
            name == "java.lang.Class"
    }

    private fun describeRecord(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
    ): Kind.Value {
        val constructor = findRecordCanonicalConstructor(type)
        require(constructor != null && Modifier.isPublic(constructor.modifiers)) {
            "portal boundary ${context.path}: record ${type.name} must have a public canonical constructor"
        }
        val components =
            type.recordComponents.mapIndexed { index, component: RecordComponent ->
                val name = component.name
                require(name.isNotBlank()) { "record ${type.name} has an unnamed component" }
                require(Modifier.isPublic(component.accessor.modifiers)) {
                    "portal boundary ${context.path}: record ${type.name} component $name has no public readable accessor"
                }
                val fieldContext = context.field(name)
                val isNullable = nullableInspector.isRecordComponentNullable(type, index, component)
                require(!isNullable) {
                    "portal boundary ${fieldContext.path}: nullable DTO components are not supported"
                }
                val reader =
                    if (type.getAnnotation(Metadata::class.java) != null) {
                        Kind.Reader.KotlinProperty(name)
                    } else {
                        Kind.Reader.Method(component.accessor.name)
                    }
                val componentKind = kindOfValue(component.genericType, fieldContext, stack, nullableInspector)
                Kind.Component(name, componentKind, reader, component.genericType)
            }
        require(components.isNotEmpty()) { "record ${type.name} has no components" }
        return Kind.RecordT(BoundaryTypeName.fromClass(type), java.util.List.copyOf(components))
    }

    public fun findRecordCanonicalConstructor(type: Class<*>): Constructor<*>? {
        val expectedTypes = type.recordComponents.map { it.type }
        return type.declaredConstructors.firstOrNull { it.parameterTypes.toList() == expectedTypes }
    }

    private fun describePojo(
        type: Class<*>,
        context: PathContext,
        stack: MutableSet<String>,
        nullableInspector: NullableInspector,
    ): Kind.Value {
        val constructors = type.constructors.filter { Modifier.isPublic(it.modifiers) && it.parameterCount > 0 }
        val constructor =
            constructors.singleOrNull()
                ?: throw IllegalArgumentException(
                    "portal boundary ${context.path}: forbids type ${type.name}: need a java record or a single public all-args constructor",
                )
        val genericParamTypes = constructor.genericParameterTypes
        val components =
            constructor.parameters.mapIndexed { index, parameter ->
                val name = parameter.name
                require(!name.matches(Regex("arg\\d+"))) {
                    "portal POJO ${type.name} lost constructor parameter names; compile with -parameters or use a record"
                }
                val genericType = genericParamTypes[index]
                val fieldContext = context.field(name)
                val isNullable = nullableInspector.isPojoComponentNullable(type, index, parameter, name)
                require(!isNullable) {
                    "portal boundary ${fieldContext.path}: nullable DTO components are not supported"
                }
                if (type.getAnnotation(Metadata::class.java) != null) {
                    require(
                        type.declaredFields.any {
                            it.name == name && !Modifier.isStatic(it.modifiers) && sameGenericBoundaryType(it.genericType, genericType)
                        },
                    ) {
                        "portal boundary ${fieldContext.path}: portal Kotlin component ${type.name}.$name " +
                            "must be a constructor-backed property; computed and delegated readers cannot reconstruct evidence"
                    }
                }
                val reader = readableAccessor(type, name, genericType)
                val componentKind = kindOfValue(genericType, fieldContext, stack, nullableInspector)
                Kind.Component(name, componentKind, reader, genericType)
            }
        return Kind.RecordT(BoundaryTypeName.fromClass(type), java.util.List.copyOf(components))
    }

    private fun isBooleanType(type: Type): Boolean =
        type == Boolean::class.javaPrimitiveType ||
            type == Boolean::class.javaObjectType

    private fun candidateMethodNames(
        component: String,
        expectedType: Type,
    ): List<String> {
        val suffix = capitalizeAscii(component)
        return if (isBooleanType(expectedType)) {
            listOf(component, "get$suffix", "is$suffix")
        } else {
            listOf(component, "get$suffix")
        }
    }

    private fun readableAccessor(
        type: Class<*>,
        component: String,
        expectedType: Type,
    ): Kind.Reader {
        val candidateNames = candidateMethodNames(component, expectedType)
        val methods =
            type.methods.filter {
                it.name in candidateNames && it.parameterCount == 0 && Modifier.isPublic(it.modifiers) && !Modifier.isStatic(it.modifiers)
            }
        val compatible =
            candidateNames.firstNotNullOfOrNull { name ->
                methods.firstOrNull { it.name == name && sameGenericBoundaryType(it.genericReturnType, expectedType) }
            }
        if (compatible != null) {
            return if (isKotlinPropertyAccessor(type, component, expectedType, compatible)) {
                Kind.Reader.KotlinProperty(component)
            } else {
                Kind.Reader.Method(compatible.name)
            }
        }

        val fields = type.fields.filter { it.name == component && Modifier.isPublic(it.modifiers) && !Modifier.isStatic(it.modifiers) }
        val field = fields.firstOrNull { sameGenericBoundaryType(it.genericType, expectedType) }
        if (field != null) return Kind.Reader.Field(field.name)

        val suffix = capitalizeAscii(component)
        require(methods.isEmpty() && fields.isEmpty()) {
            "portal POJO ${type.name} component $component needs a type-compatible reader for ${expectedType.typeName}"
        }
        throw IllegalArgumentException(
            "portal POJO ${type.name} component $component needs a public readable accessor ($component(), get$suffix(), or public field)",
        )
    }

    private fun isKotlinPropertyAccessor(
        type: Class<*>,
        component: String,
        expectedType: Type,
        accessor: Method,
    ): Boolean {
        if (type.getAnnotation(Metadata::class.java) == null) return false
        val hasCompatibleBackingField =
            type.declaredFields.any {
                it.name == component && !Modifier.isStatic(it.modifiers) && sameGenericBoundaryType(it.genericType, expectedType)
            }
        if (!hasCompatibleBackingField) return false
        val suffix = capitalizeAscii(component)
        val booleanIsProperty = isBooleanType(expectedType) && component.startsWith("is") && accessor.name == component
        return accessor.name == "get$suffix" || booleanIsProperty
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

    public fun boxed(type: Class<*>): Class<*> = if (type.isPrimitive) BOXED_PRIMITIVES[type] ?: type else type

    internal fun capitalizeAscii(name: String): String = name.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
}
