@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen schema compiler resolves inherited Java generic signatures via java.lang.reflect.

package io.mazewall.portal.codegen

import io.mazewall.portal.Capability
import io.mazewall.portal.PortalGrantFrom
import io.mazewall.portal.PortalGrantRootId
import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import io.mazewall.portal.spi.schema.BoundaryTypes.PathContext
import io.mazewall.portal.spi.schema.PortalGenericTypeResolver
import java.lang.reflect.Type
import kotlin.reflect.KParameter
import kotlin.reflect.jvm.kotlinFunction

internal data class PortalServiceSchema(
    val service: Class<*>,
    val methods: List<PortalMethodSchema>,
) {
    val hasBlobParameters: Boolean
        get() = methods.any { it.request.blobCount > 0 || it.reply.kind is Kind.Blob }

    init {
        require(service.isInterface)
        require(methods.isNotEmpty()) { "portal service ${service.name} has no callable methods" }
    }

    companion object {
        fun compile(service: Class<*>): PortalServiceSchema {
            require(service.isInterface) { "portal codegen requires an interface, got ${service.name}" }
            val effective = resolveEffectiveMethods(service)

            val seenIds = linkedMapOf<Int, java.lang.reflect.Method>()
            val methods = effective.map { method -> compileMethod(service, method, seenIds) }
            return PortalServiceSchema(service, java.util.List.copyOf(methods))
        }

        internal fun resolveEffectiveMethods(service: Class<*>): List<java.lang.reflect.Method> {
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
            require(effective.isNotEmpty()) { "portal service ${service.name} has no callable methods" }
            return effective
        }

        private fun compileMethod(
            service: Class<*>,
            method: java.lang.reflect.Method,
            seenIds: MutableMap<Int, java.lang.reflect.Method>,
        ): PortalMethodSchema {
            val nullability = kotlinNullability(service, method)
            val resolvedTypes = PortalGenericTypeResolver.resolveMethodTypes(service, method)
            val id = PortalStubGenerator.methodId(service, method)
            val previous = seenIds.putIfAbsent(id, method)
            require(previous == null) {
                "portal method id collision on ${service.name}: ${displaySignature(checkNotNull(previous))} and " +
                    "${displaySignature(method)} both map to $id"
            }
            val returnContext = PathContext.returnType(service.name, method.name)
            require(
                nullability?.returnHasNullableTypeArg != true &&
                    !io.mazewall.portal.spi.schema.BoundaryTypes
                        .hasMethodReturnNullableTypeArgument(method),
            ) {
                "portal boundary ${returnContext.path}: nullable generic type arguments are not supported"
            }
            val returnKind = BoundaryTypes.kindOfResult(resolvedTypes.returnType, returnContext)
            val parameters =
                method.parameters.mapIndexed { index, parameter ->
                    compileParameter(service, method, index, parameter, resolvedTypes.parameters[index], nullability)
                }
            if (parameters.any { it.grantRoot != null }) {
                require(
                    parameters.withIndex().all { (index, parameter) ->
                        parameter.kind !is Kind.ReadFd || method.parameterTypes[index] == Capability.ReadFd::class.java
                    },
                ) { "scoped Portal methods require directly declared ReadFd slots: ${service.name}.${method.name}" }
            }
            val request = PortalRequestSchema(java.util.List.copyOf(parameters))
            val outboundBlobCount = if (returnKind is Kind.Blob) 1 else 0
            require(request.capabilityCount + request.blobCount + outboundBlobCount <= io.mazewall.portal.spi.PortalFrame.MAX_FDS) {
                "portal method ${service.name}.${method.name} declares ${request.capabilityCount + request.blobCount + outboundBlobCount} FD slots " +
                    "(${request.capabilityCount} ReadFd, ${request.blobCount} inbound PortalBlob, $outboundBlobCount outbound PortalBlob), " +
                    "exceeding limit ${io.mazewall.portal.spi.PortalFrame.MAX_FDS}"
            }
            val returnNullable =
                (nullability?.returnNullable ?: false) ||
                    io.mazewall.portal.spi.schema.BoundaryTypes
                        .isMethodReturnNullable(method)
            require(returnKind !is Kind.Blob || !returnNullable) {
                "portal PortalBlob return type must be non-null: ${service.name}.${method.name}"
            }
            return PortalMethodSchema(
                method = method,
                id = id,
                request = request,
                reply = PortalReplySchema(resolvedTypes.returnType, returnKind, returnNullable),
            )
        }

        private fun compileParameter(
            service: Class<*>,
            method: java.lang.reflect.Method,
            index: Int,
            parameter: java.lang.reflect.Parameter,
            resolvedType: Type,
            nullability: MethodNullability?,
        ): PortalParameterSchema {
            val context = PathContext.parameter(service.name, method.name, parameter.name)
            require(
                nullability?.parameterHasNullableTypeArg?.get(index) != true &&
                    !io.mazewall.portal.spi.schema.BoundaryTypes
                        .hasMethodParameterNullableTypeArgument(method, index),
            ) {
                "portal boundary ${context.path}: nullable generic type arguments are not supported"
            }
            val snapshot = parameter.getAnnotation(io.mazewall.portal.PortalInputSnapshotAdapter::class.java)
            val kind = BoundaryTypes.kindOfParameter(resolvedType, context, snapshot)
            val nullable =
                (nullability?.parameters?.get(index) ?: false) ||
                    io.mazewall.portal.spi.schema.BoundaryTypes
                        .isMethodParameterNullable(method, index)
            require(kind !is Kind.ReadFd || !nullable) {
                "portal ReadFd parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
            }
            require(kind !is Kind.Blob || !nullable) {
                "portal PortalBlob parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
            }
            val root = parameter.getAnnotation(PortalGrantFrom::class.java)?.root
            if (root != null) {
                val _ = PortalGrantRootId(root)
                require(kind is Kind.ReadFd && parameter.type == Capability.ReadFd::class.java && !nullable) {
                    "portal grant root requires a direct non-null Capability.ReadFd: ${service.name}.${method.name}.${parameter.name}"
                }
            }
            return PortalParameterSchema(parameter.name, resolvedType, kind, nullable, root)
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
                parameters = java.util.List.copyOf(parameters.map { it.type.isMarkedNullable }),
                returnNullable = function.returnType.isMarkedNullable,
                parameterHasNullableTypeArg = java.util.List.copyOf(parameters.map { hasNullableTypeArg(it.type) }),
                returnHasNullableTypeArg = hasNullableTypeArg(function.returnType),
            )
        }

        private fun hasNullableTypeArg(type: kotlin.reflect.KType): Boolean =
            type.arguments.any { arg ->
                arg.type?.let { it.isMarkedNullable || hasNullableTypeArg(it) } == true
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

        internal fun signature(method: java.lang.reflect.Method): String = method.name + "(" + method.parameterTypes.joinToString(",") { it.name } + ")"

        private fun displaySignature(method: java.lang.reflect.Method): String = signature(method)
    }
}

internal data class PortalMethodSchema(
    val method: java.lang.reflect.Method,
    val id: Int,
    val request: PortalRequestSchema,
    val reply: PortalReplySchema,
) {
    val hasAuxiliaryDescriptors: Boolean
        get() = request.hasAuxiliaryDescriptors || reply.kind is Kind.Blob
}

internal data class PortalRequestSchema(
    val parameters: List<PortalParameterSchema>,
) {
    val capabilityCount: Int = parameters.count { it.kind is Kind.ReadFd }
    val blobCount: Int = parameters.count { it.kind is Kind.Blob }
    val hasAuxiliaryDescriptors: Boolean = blobCount > 0 || parameters.any { it.kind is Kind.InputSnapshot }
}

internal data class PortalReplySchema(
    val type: Type,
    val kind: Kind.Result,
    val nullable: Boolean,
)

internal data class PortalParameterSchema(
    val sourceName: String,
    val type: java.lang.reflect.Type,
    val kind: Kind.Parameter,
    val nullable: Boolean,
    val grantRoot: String? = null,
)

private data class MethodNullability(
    val parameters: List<Boolean>,
    val returnNullable: Boolean,
    val parameterHasNullableTypeArg: List<Boolean> = emptyList(),
    val returnHasNullableTypeArg: Boolean = false,
)
