// @ref: docs/architecture/portals.md
@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Callback contract validator inspects java.lang.reflect interface, method, and exception metadata.

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalGrantFrom
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalInputSnapshotAdapter
import dev.mazewall.portal.spi.schema.BoundaryTypes.AdapterSpec
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.BoundaryTypes.NullableInspector
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.ParameterizedType
import java.lang.reflect.Type
import kotlin.coroutines.Continuation

/**
 * Pure-JDK validator and schema builder for `@PortalCallback` interfaces.
 *
 * Enforces every v5.0 structural and security invariant:
 * - public top-level or `public static` nested interface, non-generic, non-sealed,
 *   not `@PortalHandle`, not extending `AutoCloseable`;
 * - `1..64` abstract non-generic non-`suspend` methods sorted lexicographically by JVM signature;
 * - parameter types strictly `Kind.Value` (no `ReadFd`, `PortalBlob`, `InputSnapshot`,
 *   nested `@PortalCallback`, or `@PortalHandle`);
 * - return types strictly `Kind.Value` or `Kind.UnitT` (no `PortalBlob`, `ReadFd`,
 *   nested `@PortalCallback`, or `@PortalHandle`).
 */
internal object BoundaryCallbackDescriptor {
    const val MAX_CALLBACK_METHODS: Int = 64
    const val MAX_CALLBACK_SLOTS_PER_METHOD: Int = 8

    fun describeCallback(
        type: Class<*>,
        context: PathContext,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.CallbackT {
        validateCallbackInterface(type, context)
        val methods = resolveAbstractMethods(type, context)
        require(methods.size in 1..MAX_CALLBACK_METHODS) {
            "portal boundary ${context.path}: @PortalCallback interface ${type.name} must declare " +
                "1..$MAX_CALLBACK_METHODS abstract methods, found ${methods.size}"
        }
        val compiled =
            methods.mapIndexed { index, method ->
                describeCallbackMethod(type, method, index, context, nullableInspector, adapters)
            }
        return Kind.CallbackT(BoundaryTypeName.fromClass(type), java.util.List.copyOf(compiled))
    }

    fun resolveAbstractMethods(
        type: Class<*>,
        context: PathContext = PathContext.unspecified(type.name),
    ): List<Method> {
        val grouped =
            type.methods
                .asSequence()
                .filterNot { it.isSynthetic || it.isBridge || Modifier.isStatic(it.modifiers) }
                .filter { Modifier.isAbstract(it.modifiers) }
                .filterNot { it.declaringClass == Any::class.java }
                .groupBy { method -> method.name + "(" + method.parameterTypes.joinToString(",") { it.name } + ")" }
        return grouped
            .map { (sig, candidates) -> resolveOverride(type, sig, candidates, context) }
            .sortedBy(::jvmSignature)
    }

    fun jvmSignature(method: Method): String = method.name + BoundaryTypeKinds.methodDescriptorString(method)

    fun computeArgumentBudgetProfile(callbacks: List<Kind.CallbackT>): ReplyBudgetProfile {
        for (callback in callbacks) {
            for (method in callback.methods) {
                for (parameter in method.parameters) {
                    if (BoundaryTypes.replyBudgetProfileFor(parameter.kind) != ReplyBudgetProfile.FLAT_SCALAR) {
                        return ReplyBudgetProfile.STRUCTURED
                    }
                }
            }
        }
        return ReplyBudgetProfile.FLAT_SCALAR
    }

    private fun validateCallbackInterface(
        type: Class<*>,
        context: PathContext,
    ) {
        require(type.isInterface) {
            "portal boundary ${context.path}: @PortalCallback type ${type.name} must be an interface"
        }
        BoundaryStructuredDescriptor.validateVisibility(type, context)
        require(type.typeParameters.isEmpty()) {
            "portal boundary ${context.path}: generic @PortalCallback interface ${type.name} is not supported"
        }
        require(!type.isSealed) {
            "portal boundary ${context.path}: sealed @PortalCallback interface ${type.name} is not supported"
        }
        require(!type.isAnnotationPresent(PortalHandle::class.java)) {
            "portal boundary ${context.path}: @PortalCallback interface ${type.name} cannot also be annotated with @PortalHandle"
        }
        require(!AutoCloseable::class.java.isAssignableFrom(type)) {
            "portal boundary ${context.path}: @PortalCallback interface ${type.name} cannot extend AutoCloseable"
        }
    }

    private fun describeCallbackMethod(
        owner: Class<*>,
        method: Method,
        index: Int,
        callbackContext: PathContext,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.CallbackMethod {
        val methodContext = callbackContext.field(method.name)
        require(method.typeParameters.isEmpty()) {
            "portal boundary ${methodContext.path}: generic @PortalCallback method ${owner.name}.${method.name} is not supported"
        }
        val isSuspend =
            method.parameterCount > 0 &&
                method.parameterTypes.last() == Continuation::class.java &&
                method.returnType == Any::class.java
        require(!isSuspend) {
            "portal boundary ${methodContext.path}: suspend @PortalCallback method ${owner.name}.${method.name} is not supported"
        }
        val resolved = PortalGenericTypeResolver.resolveMethodTypes(owner, method)
        val parameters =
            resolved.parameters.mapIndexed { paramIdx, paramType ->
                describeCallbackParameter(owner, method, paramIdx, paramType, methodContext, nullableInspector, adapters)
            }
        val (replyKind, replyNullable) =
            describeCallbackReply(owner, method, resolved.returnType, methodContext, nullableInspector, adapters)
        val exceptionTypeNames = method.exceptionTypes
            .map { it.name }
            .distinct()
            .sorted()
        return Kind.CallbackMethod(
            index = index,
            name = method.name,
            jvmSignature = jvmSignature(method),
            parameters = java.util.List.copyOf(parameters),
            replyKind = replyKind,
            replyNullable = replyNullable,
            exceptionTypeNames = java.util.List.copyOf(exceptionTypeNames),
        )
    }

    private fun describeCallbackParameter(
        owner: Class<*>,
        method: Method,
        index: Int,
        resolvedType: Type,
        methodContext: PathContext,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Kind.CallbackParameter {
        val parameter = method.parameters[index]
        val paramContext = methodContext.field(parameter.name)
        require(parameter.getAnnotation(PortalGrantFrom::class.java) == null) {
            "portal boundary ${paramContext.path}: @PortalGrantFrom is not supported on @PortalCallback parameters"
        }
        require(parameter.getAnnotation(PortalInputSnapshotAdapter::class.java) == null) {
            "portal boundary ${paramContext.path}: @PortalInputSnapshotAdapter is not supported on @PortalCallback parameters"
        }
        require(!BoundaryTypes.hasMethodParameterNullableTypeArgument(method, index)) {
            "portal boundary ${paramContext.path}: nullable generic type arguments are not supported in @PortalCallback parameters"
        }
        rejectForbiddenCallbackEndpointType(resolvedType, paramContext)
        val kind = BoundaryTypes.kindOfValue(resolvedType, paramContext, mutableSetOf(), nullableInspector, adapters)
        val nullable = BoundaryTypes.isMethodParameterNullable(method, index)
        require(!method.parameterTypes[index].isPrimitive || !nullable) {
            "portal boundary ${paramContext.path}: primitive parameter on ${owner.name}.${method.name} cannot be nullable"
        }
        return Kind.CallbackParameter(name = parameter.name, kind = kind, nullable = nullable)
    }

    private fun describeCallbackReply(
        owner: Class<*>,
        method: Method,
        resolvedReturnType: Type,
        methodContext: PathContext,
        nullableInspector: NullableInspector,
        adapters: Map<Class<*>, AdapterSpec>,
    ): Pair<Kind.Result, Boolean> {
        val returnContext = methodContext.field("return")
        require(!BoundaryTypes.hasMethodReturnNullableTypeArgument(method)) {
            "portal boundary ${returnContext.path}: nullable generic type arguments are not supported in @PortalCallback return types"
        }
        if (resolvedReturnType == Void.TYPE || resolvedReturnType == Void::class.java) {
            return Kind.UnitT to false
        }
        rejectForbiddenCallbackEndpointType(resolvedReturnType, returnContext)
        val kind = BoundaryTypes.kindOfValue(resolvedReturnType, returnContext, mutableSetOf(), nullableInspector, adapters)
        val nullable = BoundaryTypes.isMethodReturnNullable(method)
        require(!method.returnType.isPrimitive || !nullable) {
            "portal boundary ${returnContext.path}: primitive return type on ${owner.name}.${method.name} cannot be nullable"
        }
        return kind to nullable
    }

    private fun rejectForbiddenCallbackEndpointType(
        type: Type,
        context: PathContext,
    ) {
        val raw =
            when (type) {
                is Class<*> -> type
                is ParameterizedType -> type.rawType as? Class<*>
                else -> null
            } ?: return
        require(!raw.isAnnotationPresent(PortalCallback::class.java)) {
            "portal boundary ${context.path}: nested @PortalCallback type ${raw.name} is not supported"
        }
        require(!raw.isAnnotationPresent(PortalHandle::class.java)) {
            "portal boundary ${context.path}: @PortalHandle type ${raw.name} is not supported inside @PortalCallback"
        }
        require(raw.name != BoundaryTypes.READ_FD) {
            "portal boundary ${context.path}: Capability.ReadFd is not supported inside @PortalCallback"
        }
        require(raw.name != BoundaryTypes.PORTAL_BLOB) {
            "portal boundary ${context.path}: PortalBlob is not supported inside @PortalCallback"
        }
    }

    private fun resolveOverride(
        owner: Class<*>,
        sig: String,
        candidates: List<Method>,
        context: PathContext,
    ): Method {
        val direct = candidates.firstOrNull { it.declaringClass == owner }
        val mostSpecific =
            candidates.filter { candidate ->
                candidates.all { other -> candidate == other || other.declaringClass.isAssignableFrom(candidate.declaringClass) }
            }
        val identicalReturn = candidates.map(Method::getReturnType).distinct().size == 1
        return when {
            candidates.size == 1 -> candidates.single()
            direct != null -> direct
            mostSpecific.size == 1 -> mostSpecific.single()
            identicalReturn -> candidates.minWith(compareBy<Method>({ it.declaringClass.name }, Method::toGenericString))
            else -> {
                val covariant =
                    candidates.filter { candidate ->
                        candidates.all { other -> other.returnType.isAssignableFrom(candidate.returnType) }
                    }
                require(covariant.size == 1) {
                    "portal boundary ${context.path}: @PortalCallback ${owner.name} inherits conflicting methods for $sig"
                }
                covariant.single()
            }
        }
    }
}
