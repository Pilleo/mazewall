@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Contract analyzer inspects java.lang.reflect type, record, and constructor metadata.

package dev.mazewall.portal.spi.schema

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
import java.lang.reflect.AnnotatedType
import java.lang.reflect.Constructor
import java.lang.reflect.Method
import java.lang.reflect.Parameter
import java.lang.reflect.ParameterizedType
import java.lang.reflect.RecordComponent
import java.lang.reflect.Type
import java.util.Locale

/**
 * Shared pure-JDK boundary type validator and schema classifier.
 * Free of KotlinPoet and `kotlin-reflect` dependencies; codegen supplies a
 * `kotlin-reflect` [NullableInspector] when analyzing Kotlin `@Metadata` DTOs.
 */
@MazewallInternal
public object BoundaryTypes {
    public const val READ_FD: String = "dev.mazewall.portal.Capability\$ReadFd"
    public const val PORTAL_BLOB: String = "dev.mazewall.portal.PortalBlob"

    @JvmField
    public val NULLABLE_ANNOTATION_NAMES: Set<String> =
        java.util.Set.copyOf(ClassfileNullability.NULLABLE_ANNOTATION_NAMES)

    @JvmStatic
    public fun isJdkForbiddenName(binaryName: String): Boolean = BoundaryStructuredDescriptor.isJdkForbiddenName(binaryName)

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
        ): Boolean = BoundaryTypeKinds.isRecordComponentNullable(owner, index, component)

        override fun isPojoComponentNullable(
            owner: Class<*>,
            index: Int,
            parameter: Parameter,
            name: String,
        ): Boolean = BoundaryTypeKinds.isPojoComponentNullable(owner, index, parameter, name)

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
            cf.isMethodParamNullable(method.name, BoundaryTypeKinds.methodDescriptorString(method), index, method.parameterCount)
    }

    public fun isMethodReturnNullable(method: Method): Boolean {
        val cf = ClassfileNullability.forClass(method.declaringClass)
        return hasNullableAnnotation(method.annotations) ||
            hasNullableAnnotation(method.annotatedReturnType.annotations) ||
            cf.isMethodReturnNullable(method.name, BoundaryTypeKinds.methodDescriptorString(method))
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
        public data object Blob :
            Parameter,
            Result

        @MazewallInternal
        public data class InputSnapshot(
            public val maximumBytes: Int,
        ) : Parameter {
            init {
                require(maximumBytes >= 0) { "portal input snapshot maximumBytes must not be negative" }
            }
        }

        @MazewallInternal
        public data class CallbackParameter(
            public val name: String,
            public val kind: Value,
            public val nullable: Boolean,
        )

        @MazewallInternal
        public data class CallbackMethod(
            public val index: Int,
            public val name: String,
            public val jvmSignature: String,
            public val parameters: List<CallbackParameter>,
            public val replyKind: Result,
            public val replyNullable: Boolean,
            public val exceptionTypeNames: List<String>,
        ) {
            init {
                require(index >= 0) { "callback method index must not be negative" }
                require(replyKind is Value || replyKind is UnitT) {
                    "callback method replyKind must be Value or UnitT, got $replyKind"
                }
            }
        }

        @MazewallInternal
        public data class CallbackT(
            public val typeName: BoundaryTypeName,
            public val methods: List<CallbackMethod>,
        ) : Parameter {
            init {
                require(methods.size in 1..BoundaryCallbackDescriptor.MAX_CALLBACK_METHODS) {
                    "callback interface must declare 1..${BoundaryCallbackDescriptor.MAX_CALLBACK_METHODS} methods, got ${methods.size}"
                }
                methods.forEachIndexed { idx, method ->
                    require(method.index == idx) { "callback method indices must be contiguous 0..M-1" }
                }
            }
        }

        @MazewallInternal
        public data object UnitT : Result

        @MazewallInternal
        public data class HandleT(
            public val typeName: BoundaryTypeName,
        ) : Result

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
        snapshot: dev.mazewall.portal.PortalInputSnapshotAdapter? = null,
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
            type is Class<*> && type.isAnnotationPresent(PortalCallback::class.java) ->
                BoundaryCallbackDescriptor.describeCallback(type, context, nullableInspector, adapters)
            type is ParameterizedType && (type.rawType as? Class<*>)?.isAnnotationPresent(PortalCallback::class.java) == true ->
                rejectBoundary("portal boundary ${context.path}: generic @PortalCallback interface $type is not supported")
            type is Class<*> && type.isAnnotationPresent(PortalHandle::class.java) ->
                rejectBoundary("portal boundary ${context.path}: @PortalHandle is supported only as a direct non-null return type of a root service method")
            type is ParameterizedType && (type.rawType as? Class<*>)?.isAnnotationPresent(PortalHandle::class.java) == true ->
                rejectBoundary("portal boundary ${context.path}: @PortalHandle is supported only as a direct non-null return type of a root service method")
            else -> kindOfValue(type, context, mutableSetOf(), nullableInspector, adapters)
        }
    }

    public fun kindOfResult(
        type: Type,
        context: PathContext,
        nullableInspector: NullableInspector = AnnotationNullableInspector,
        adapters: Map<Class<*>, AdapterSpec> = emptyMap(),
    ): Kind.Result {
        require(type !is Class<*> || type.name != READ_FD) {
            "portal boundary ${context.path}: Capability.ReadFd is supported only as a direct inbound parameter"
        }
        require(type !is Class<*> || !type.isAnnotationPresent(PortalCallback::class.java)) {
            "portal boundary ${context.path}: @PortalCallback is supported only as a direct non-null method parameter"
        }
        return when {
            type == Void.TYPE || type == Void::class.java -> Kind.UnitT
            type is Class<*> && type.name == PORTAL_BLOB -> Kind.Blob
            type is ParameterizedType && (type.rawType as? Class<*>)?.isAnnotationPresent(PortalHandle::class.java) == true ->
                rejectBoundary("portal boundary ${context.path}: generic @PortalHandle interface $type is not supported")
            type is Class<*> && type.isAnnotationPresent(PortalHandle::class.java) -> {
                validateHandleInterface(type, context)
                Kind.HandleT(BoundaryTypeName.fromClass(type))
            }
            else -> kindOfValue(type, context, mutableSetOf(), nullableInspector, adapters)
        }
    }

    private fun rejectBoundary(message: String): Nothing = throw IllegalArgumentException(message)

    internal fun validateHandleInterface(
        type: Class<*>,
        context: PathContext,
    ) {
        require(type.isInterface) {
            "portal boundary ${context.path}: @PortalHandle type ${type.name} must be an interface"
        }
        BoundaryStructuredDescriptor.validateVisibility(type, context)
        require(type.typeParameters.isEmpty()) {
            "portal boundary ${context.path}: generic @PortalHandle interface ${type.name} is not supported"
        }
        require(!type.isSealed) {
            "portal boundary ${context.path}: sealed @PortalHandle interface ${type.name} is not supported"
        }
        require(!type.isAnnotationPresent(PortalCallback::class.java)) {
            "portal boundary ${context.path}: @PortalHandle interface ${type.name} cannot also be annotated with @PortalCallback"
        }
        require(AutoCloseable::class.java.isAssignableFrom(type)) {
            "portal boundary ${context.path}: @PortalHandle interface ${type.name} must extend AutoCloseable"
        }
    }

    public fun kindOfValue(
        type: Type,
        context: PathContext = PathContext.unspecified(type.typeName),
        stack: MutableSet<String> = mutableSetOf(),
        nullableInspector: NullableInspector = AnnotationNullableInspector,
        adapters: Map<Class<*>, AdapterSpec> = emptyMap(),
    ): Kind.Value = BoundaryTypeKinds.kindOfValue(type, context, stack, nullableInspector, adapters)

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

    public fun findRecordCanonicalConstructor(type: Class<*>): Constructor<*>? {
        val expectedTypes = type.recordComponents.map { it.type }
        return type.declaredConstructors.firstOrNull { it.parameterTypes.toList() == expectedTypes }
    }

    public fun sameGenericBoundaryType(
        actual: Type,
        expected: Type,
    ): Boolean = BoundaryTypeKinds.sameGenericBoundaryType(actual, expected)

    public fun boxed(type: Class<*>): Class<*> = if (type.isPrimitive) BoundaryTypeTables.BOXED_PRIMITIVES[type] ?: type else type

    public fun startsWithIsPrefix(name: String): Boolean = name.startsWith("is") && name.length > 2 && name[2] !in 'a'..'z'

    public fun kotlinGetterName(propertyName: String): String = if (startsWithIsPrefix(propertyName)) propertyName else "get${capitalizeAscii(propertyName)}"

    public fun capitalizeAscii(name: String): String = name.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.ROOT) else it.toString() }

    public fun replyBudgetProfileFor(kind: Kind): dev.mazewall.portal.wire.ReplyBudgetProfile = BoundaryTypeKinds.replyBudgetProfileFor(kind)

    public fun containsRecord(kind: Kind): Boolean = BoundaryTypeKinds.containsRecord(kind)

    public fun sealedSubtypeTypeName(kind: Kind.Value): BoundaryTypeName = BoundaryTypeKinds.sealedSubtypeTypeName(kind)
}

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
        is BoundaryTypes.Kind.EmptyObjectT, is BoundaryTypes.Kind.EnumT, BoundaryTypes.Kind.ReadFd, BoundaryTypes.Kind.Blob,
        is BoundaryTypes.Kind.InputSnapshot, is BoundaryTypes.Kind.CallbackT, BoundaryTypes.Kind.UnitT, is BoundaryTypes.Kind.HandleT,
        -> error("deferred decode requested for non-record portal boundary kind: $kind")
    }
