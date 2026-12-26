@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Shared contract resolver substitutes inherited Java generic signatures via java.lang.reflect.

package io.mazewall.portal.spi.schema

import io.mazewall.platform.lifecycle.MazewallInternal
import java.lang.reflect.GenericArrayType
import java.lang.reflect.Method
import java.lang.reflect.ParameterizedType
import java.lang.reflect.Type
import java.lang.reflect.TypeVariable
import java.lang.reflect.WildcardType

@MazewallInternal
public data class ResolvedMethodTypes(
    public val parameters: List<Type>,
    public val returnType: Type,
)

@MazewallInternal
public object PortalGenericTypeResolver {
    public fun resolveMethodTypes(
        service: Class<*>,
        method: Method,
    ): ResolvedMethodTypes {
        val bindings = findBindings(service, method.declaringClass)
        return ResolvedMethodTypes(
            parameters = method.genericParameterTypes.map { substitute(it, bindings) },
            returnType = substitute(method.genericReturnType, bindings),
        )
    }

    public fun resolveSuspendMethodTypes(
        service: Class<*>,
        method: Method,
    ): ResolvedMethodTypes {
        val bindings = findBindings(service, method.declaringClass)
        val rawParams = method.genericParameterTypes
        val businessParams = (0 until rawParams.size - 1).map { substitute(rawParams[it], bindings) }
        val rawReturn = unwrapContinuationReturn(service, method, rawParams.last())
        return ResolvedMethodTypes(
            parameters = businessParams,
            returnType = substitute(rawReturn, bindings),
        )
    }

    private fun unwrapContinuationReturn(
        service: Class<*>,
        method: Method,
        rawContinuation: Type,
    ): Type {
        val contType =
            requireNotNull(rawContinuation as? ParameterizedType) {
                "portal suspend method ${service.name}.${method.name} requires parameterized Continuation<? super T>"
            }
        val contArg =
            requireNotNull(contType.actualTypeArguments.singleOrNull()) {
                "portal suspend method ${service.name}.${method.name} Continuation must have one type argument"
            }
        return if (contArg is WildcardType) {
            requireNotNull(contArg.lowerBounds.singleOrNull()) {
                "portal suspend method ${service.name}.${method.name} Continuation wildcard must have a single lower bound: $contArg"
            }
        } else {
            contArg
        }
    }

    private fun findBindings(
        service: Class<*>,
        declaringClass: Class<*>,
    ): Map<TypeVariable<*>, Type> {
        if (service == declaringClass) return emptyMap()
        return findBindings(service, declaringClass, emptyMap())
            ?: throw IllegalArgumentException(
                "portal service ${service.name} cannot resolve inherited contract ${declaringClass.name}",
            )
    }

    private fun findBindings(
        current: Class<*>,
        target: Class<*>,
        bindings: Map<TypeVariable<*>, Type>,
    ): Map<TypeVariable<*>, Type>? {
        current.genericInterfaces.forEach { parent ->
            val raw = rawClass(parent) ?: return@forEach
            val parentBindings = bindingsFor(parent, bindings)
            if (raw == target) return parentBindings
            findBindings(raw, target, parentBindings)?.let { return it }
        }
        return null
    }

    private fun bindingsFor(
        type: Type,
        inherited: Map<TypeVariable<*>, Type>,
    ): Map<TypeVariable<*>, Type> {
        val raw = rawClass(type) ?: return emptyMap()
        val arguments = (type as? ParameterizedType)?.actualTypeArguments ?: return emptyMap()
        return raw.typeParameters.zip(arguments.map { substitute(it, inherited) }).toMap()
    }

    private fun rawClass(type: Type): Class<*>? =
        when (type) {
            is Class<*> -> type
            is ParameterizedType -> type.rawType as? Class<*>
            else -> null
        }

    private fun substitute(
        type: Type,
        bindings: Map<TypeVariable<*>, Type>,
    ): Type =
        when (type) {
            is TypeVariable<*> -> bindings[type]?.let { substitute(it, bindings) } ?: type
            is ParameterizedType ->
                ResolvedParameterizedType(
                    type.rawType,
                    type.actualTypeArguments.map { substitute(it, bindings) }.toTypedArray(),
                    type.ownerType?.let { substitute(it, bindings) },
                )
            is WildcardType -> {
                require(type.lowerBounds.isEmpty() && type.upperBounds.size == 1) {
                    "portal boundary forbids wildcard type $type"
                }
                substitute(type.upperBounds.single(), bindings)
            }
            is GenericArrayType -> type
            else -> type
        }

    private class ResolvedParameterizedType(
        private val raw: Type,
        private val arguments: Array<Type>,
        private val owner: Type?,
    ) : ParameterizedType {
        override fun getActualTypeArguments(): Array<Type> = arguments.clone()

        override fun getRawType(): Type = raw

        override fun getOwnerType(): Type? = owner

        override fun getTypeName(): String = "$raw<${arguments.joinToString(",") { it.typeName }}>"
    }
}
