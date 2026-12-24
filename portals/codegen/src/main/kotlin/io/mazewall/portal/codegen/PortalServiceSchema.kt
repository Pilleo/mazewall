@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen schema compiler resolves inherited Java generic signatures via java.lang.reflect.

package io.mazewall.portal.codegen

import io.mazewall.portal.Capability
import io.mazewall.portal.PortalGrantFrom
import io.mazewall.portal.PortalGrantRootId
import java.lang.reflect.GenericArrayType
import java.lang.reflect.ParameterizedType
import java.lang.reflect.Type
import java.lang.reflect.TypeVariable
import java.lang.reflect.WildcardType
import kotlin.reflect.KParameter
import kotlin.reflect.jvm.kotlinFunction

internal data class PortalServiceSchema(
    val service: Class<*>,
    val methods: List<PortalMethodSchema>,
) {
    init {
        require(service.isInterface)
        require(methods.isNotEmpty()) { "portal service ${service.name} has no callable methods" }
    }

    companion object {
        fun compile(service: Class<*>): PortalServiceSchema {
            require(service.isInterface) { "portal codegen requires an interface, got ${service.name}" }
            val effective =
                service.methods
                    .asSequence()
                    .filterNot {
                        it.isSynthetic ||
                            it.isBridge ||
                            java.lang.reflect.Modifier
                        .isStatic(it.modifiers)
                    }.filterNot { it.declaringClass == Any::class.java }
                    .groupBy(::signature)
                    .map { (signature, candidates) ->
                        val rootDeclarations = candidates.map { candidate ->
                            candidate.parameters.map { parameter -> parameter.getAnnotation(PortalGrantFrom::class.java)?.root }
                        }
                        require(rootDeclarations.distinct().size == 1) { "portal grant roots conflict on ${service.name}.$signature" }
                        resolveOverride(service, signature, candidates)
                    }.sortedBy(::signature)

            val seenIds = linkedMapOf<Int, java.lang.reflect.Method>()
            val methods =
                effective.map { method ->
                    val nullability = kotlinNullability(service, method)
                    val resolvedTypes = resolveMethodTypes(service, method)
                    val id = PortalStubGenerator.methodId(service, method)
                    val previous = seenIds.putIfAbsent(id, method)
                    require(previous == null) {
                        "portal method id collision on ${service.name}: ${displaySignature(checkNotNull(previous))} and " +
                            "${displaySignature(method)} both map to $id"
                    }
                    val returnContext = BoundaryTypes.PathContext.returnType(service.name, method.name)
                    val returnKind = BoundaryTypes.kindOfResult(resolvedTypes.returnType, returnContext)
                    val parameters = method.parameters.mapIndexed { index, parameter ->
                        val context = BoundaryTypes.PathContext.parameter(service.name, method.name, parameter.name)
                        val snapshot = parameter.getAnnotation(io.mazewall.portal.PortalInputSnapshotAdapter::class.java)
                        val kind = BoundaryTypes.kindOfParameter(resolvedTypes.parameters[index], context, snapshot)
                        val nullable = nullability?.parameters?.get(index) ?: false
                        if (kind is BoundaryTypes.Kind.ReadFd) {
                            require(!nullable) {
                                "portal ReadFd parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
                            }
                        }
                        val root = parameter.getAnnotation(PortalGrantFrom::class.java)?.root
                        if (root != null) {
                            val _ = PortalGrantRootId(root)
                            require(kind is BoundaryTypes.Kind.ReadFd && parameter.type == Capability.ReadFd::class.java && !nullable) {
                                "portal grant root requires a direct non-null Capability.ReadFd: ${service.name}.${method.name}.${parameter.name}"
                            }
                        }
                        PortalParameterSchema(parameter.name, resolvedTypes.parameters[index], kind, nullable, root)
                    }
                    if (parameters.any { it.grantRoot != null }) {
                        require(
                            parameters.withIndex().all { (index, parameter) ->
                            parameter.kind !is BoundaryTypes.Kind.ReadFd || method.parameterTypes[index] == Capability.ReadFd::class.java
                        },
                        ) { "scoped Portal methods require directly declared ReadFd slots: ${service.name}.${method.name}" }
                    }
                    val request = PortalRequestSchema(java.util.List.copyOf(parameters))
                    require(request.capabilityCount <= io.mazewall.portal.spi.PortalFrame.MAX_FDS) {
                        "portal method ${service.name}.${method.name} declares ${request.capabilityCount} ReadFd parameters, " +
                            "exceeding limit ${io.mazewall.portal.spi.PortalFrame.MAX_FDS}"
                    }
                    PortalMethodSchema(
                        method = method,
                        id = id,
                        request = request,
                        reply = PortalReplySchema(resolvedTypes.returnType, returnKind, nullability?.returnNullable ?: false),
                    )
                }
            return PortalServiceSchema(service, java.util.List.copyOf(methods))
        }

        private fun kotlinNullability(
            service: Class<*>,
            method: java.lang.reflect.Method,
        ): MethodNullability? {
            if (method.declaringClass.getAnnotation(Metadata::class.java) == null) return null
            val function =
                method.kotlinFunction
                    ?: throw IllegalArgumentException(
                        "portal service ${service.name} method ${displaySignature(method)} has Kotlin metadata " +
                            "but its nullability cannot be resolved",
                    )
            val parameters = function.parameters.filter { it.kind == KParameter.Kind.VALUE }
            require(parameters.size == method.parameterCount) {
                "portal service ${service.name} method ${displaySignature(method)} has inconsistent Kotlin parameter metadata"
            }
            return MethodNullability(
                java.util.List.copyOf(parameters.map { it.type.isMarkedNullable }),
                function.returnType.isMarkedNullable,
            )
        }

        private fun resolveOverride(
            service: Class<*>,
            signature: String,
            candidates: List<java.lang.reflect.Method>,
        ): java.lang.reflect.Method {
            val mostSpecific =
                candidates.filter { candidate ->
                    candidates.all { other ->
                        candidate == other || other.declaringClass.isAssignableFrom(candidate.declaringClass)
                    }
                }
            val direct = candidates.firstOrNull { it.declaringClass == service }
            val identicalReturn = candidates.map(java.lang.reflect.Method::getReturnType).distinct().size == 1
            return when {
                candidates.size == 1 -> candidates.single()
                direct != null -> direct
                mostSpecific.size == 1 -> mostSpecific.single()
                identicalReturn ->
                    candidates.minWith(
                        compareBy<java.lang.reflect.Method>(
                            { it.declaringClass.name },
                            java.lang.reflect.Method::toGenericString,
                        ),
                    )
                else -> resolveCovariantOverride(service, signature, candidates)
            }
        }

        private fun resolveCovariantOverride(
            service: Class<*>,
            signature: String,
            candidates: List<java.lang.reflect.Method>,
        ): java.lang.reflect.Method {
            val covariant =
                candidates.filter { candidate ->
                    candidates.all { other -> other.returnType.isAssignableFrom(candidate.returnType) }
                }
            require(covariant.size == 1) {
                "portal service ${service.name} inherits conflicting methods for $signature: " +
                    candidates.map(::displaySignature).sorted().joinToString()
            }
            return covariant.single()
        }

        private fun signature(method: java.lang.reflect.Method): String = method.name + "(" + method.parameterTypes.joinToString(",") { it.name } + ")"

        private fun displaySignature(method: java.lang.reflect.Method): String = signature(method)

        private fun resolveMethodTypes(
            service: Class<*>,
            method: java.lang.reflect.Method,
        ): ResolvedMethodTypes {
            val bindings = findBindings(service, method.declaringClass)
            return ResolvedMethodTypes(
                method.genericParameterTypes.map { substitute(it, bindings) },
                substitute(method.genericReturnType, bindings),
            )
        }

        private fun findBindings(
            service: Class<*>,
            declaringClass: Class<*>,
        ): Map<TypeVariable<*>, Type> {
            if (service == declaringClass) return emptyMap()
            return findBindings(service, declaringClass, emptyMap())
                ?: throw IllegalArgumentException("portal service ${service.name} cannot resolve inherited contract ${declaringClass.name}")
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
                is ParameterizedType -> ResolvedParameterizedType(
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
    }
}

internal data class PortalMethodSchema(
    val method: java.lang.reflect.Method,
    val id: Int,
    val request: PortalRequestSchema,
    val reply: PortalReplySchema,
)

internal data class PortalRequestSchema(
    val parameters: List<PortalParameterSchema>,
) {
    val capabilityCount: Int = parameters.count { it.kind is BoundaryTypes.Kind.ReadFd }
}

internal data class PortalReplySchema(
    val type: Type,
    val kind: BoundaryTypes.Kind.Result,
    val nullable: Boolean,
)

private data class ResolvedMethodTypes(
    val parameters: List<Type>,
    val returnType: Type,
)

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

internal data class PortalParameterSchema(
    val sourceName: String,
    val type: java.lang.reflect.Type,
    val kind: BoundaryTypes.Kind.Parameter,
    val nullable: Boolean,
    val grantRoot: String? = null,
)

private data class MethodNullability(
    val parameters: List<Boolean>,
    val returnNullable: Boolean,
)
