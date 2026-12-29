@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Runtime contract compiler resolves inherited Java generic signatures via java.lang.reflect.

package io.mazewall.portal.spi.schema

import io.mazewall.portal.Capability
import io.mazewall.portal.PortalGrantFrom
import io.mazewall.portal.PortalGrantRootId
import io.mazewall.portal.PortalInputSnapshotAdapter
import io.mazewall.portal.PortalTypeAdapter
import io.mazewall.portal.PortalTypeAdapterRegistry
import io.mazewall.portal.ValidatedTypeAdapter
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.RuntimePortalProtocol
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Type
import kotlin.coroutines.Continuation

internal data class RuntimeServiceSchema(
    val service: Class<*>,
    val methods: List<RuntimeMethodSchema>,
    val descriptor: PortalWireServiceDescriptor,
    val fingerprint: String,
    val adapters: List<ValidatedTypeAdapter> = emptyList(),
    val adapterIndexById: Map<String, Int> = emptyMap(),
)

internal data class RuntimeMethodSchema(
    val method: Method,
    val id: Int,
    val parameters: List<RuntimeParameterSchema>,
    val replyKind: BoundaryTypes.Kind.Result,
    val replyType: Type,
    val replyNullable: Boolean,
    val capabilityCount: Int,
    val isSuspend: Boolean = false,
    val declaredExceptions: List<Class<out Throwable>> = emptyList(),
)

internal data class RuntimeParameterSchema(
    val sourceName: String,
    val type: Type,
    val kind: BoundaryTypes.Kind.Parameter,
    val nullable: Boolean,
    val grantRoot: String?,
)

internal object RuntimeSchemaCompiler {
    fun compile(
        service: Class<*>,
        typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList(),
    ): RuntimeServiceSchema {
        validateContractType(service)
        val validatedAdapters = PortalTypeAdapterRegistry.validateAndSort(typeAdapters)
        val adapterSpecs =
            validatedAdapters.associate { entry ->
                entry.adapter.externalType to BoundaryTypes.AdapterSpec(entry.adapter.id, entry.wireKind)
            }
        val adapterIndexById = validatedAdapters.associate { entry -> entry.adapter.id to entry.index }
        val effective =
            service.methods
                .asSequence()
                .filterNot { it.isSynthetic || it.isBridge || Modifier.isStatic(it.modifiers) }
                .filterNot { it.declaringClass == Any::class.java }
                .groupBy(::signature)
                .map { (sig, candidates) -> resolveCandidate(service, sig, candidates) }
                .sortedBy(::signature)
        require(effective.isNotEmpty()) { "portal service ${service.name} has no callable methods" }

        val seenIds = linkedMapOf<Int, Method>()
        val methods = effective.map { method -> compileMethod(service, method, seenIds, adapterSpecs) }
        val descriptor =
            PortalWireServiceDescriptor(
                service = service,
                methods = methods.map(::toWireMethod),
                adapterIds = validatedAdapters.map { it.adapter.id },
            )
        val fingerprint = PortalWireSchema.fingerprint(descriptor)
        return RuntimeServiceSchema(
            service = service,
            methods = java.util.List.copyOf(methods),
            descriptor = descriptor,
            fingerprint = fingerprint,
            adapters = java.util.List.copyOf(validatedAdapters),
            adapterIndexById = adapterIndexById,
        )
    }

    private fun validateContractType(service: Class<*>) {
        require(service.isInterface) { "Portals.isolate requires an interface, got ${service.name}" }
        require(Modifier.isPublic(service.modifiers)) { "Portals.isolate contract must be public: ${service.name}" }
        require(!service.isLocalClass && !service.isAnonymousClass) {
            "Portals.isolate contract must be a top-level or static nested interface: ${service.name}"
        }
        RuntimePortalProtocol.validateContractClassName(service.name)
        var enclosing = service.enclosingClass
        while (enclosing != null) {
            require(Modifier.isPublic(enclosing.modifiers)) {
                "Portals.isolate contract enclosing class ${enclosing.name} must be public"
            }
            enclosing = enclosing.enclosingClass
        }
    }

    private fun resolveCandidate(
        service: Class<*>,
        sig: String,
        candidates: List<Method>,
    ): Method {
        val rootDeclarations =
            candidates.map { candidate ->
                candidate.parameters.map { parameter -> parameter.getAnnotation(PortalGrantFrom::class.java)?.root }
            }
        require(rootDeclarations.distinct().size == 1) { "portal grant roots conflict on ${service.name}.$sig" }
        return resolveOverride(service, sig, candidates)
    }

    private fun compileMethod(
        service: Class<*>,
        method: Method,
        seenIds: MutableMap<Int, Method>,
        adapterSpecs: Map<Class<*>, BoundaryTypes.AdapterSpec>,
    ): RuntimeMethodSchema {
        val id = PortalWireSchema.methodId(service, method)
        val previous = seenIds.putIfAbsent(id, method)
        require(previous == null) {
            "portal method id collision on ${service.name}: ${signature(checkNotNull(previous))} and " +
                "${signature(method)} both map to $id"
        }
        val isSuspend =
            method.parameterCount > 0 &&
                method.parameterTypes.last() == Continuation::class.java &&
                method.returnType == Any::class.java
        val resolvedTypes =
            if (isSuspend) {
                PortalGenericTypeResolver.resolveSuspendMethodTypes(service, method)
            } else {
                PortalGenericTypeResolver.resolveMethodTypes(service, method)
            }
        val replyType = resolvedTypes.returnType
        val returnContext = BoundaryTypes.PathContext.returnType(service.name, method.name)
        require(!BoundaryTypes.hasMethodReturnNullableTypeArgument(method)) {
            "portal boundary ${returnContext.path}: nullable generic type arguments are not supported"
        }
        val returnKind =
            if (isSuspend && (replyType == Unit::class.java || replyType == Void.TYPE || replyType == Void::class.java)) {
                BoundaryTypes.Kind.UnitT
            } else {
                BoundaryTypes.kindOfResult(replyType, returnContext, adapters = adapterSpecs)
            }
        val returnNullable = BoundaryTypes.isMethodReturnNullable(method)
        if (returnKind is BoundaryTypes.Kind.Blob) {
            require(!returnNullable) {
                "portal PortalBlob return type must be non-null: ${service.name}.${method.name}"
            }
        }
        val parameters =
            resolvedTypes.parameters.mapIndexed { index, paramType ->
                compileParameter(service, method, index, method.parameters[index], paramType, adapterSpecs)
            }
        validateScopedReadFdSlots(service, method, parameters)
        val capabilityCount = parameters.count { it.kind is BoundaryTypes.Kind.ReadFd }
        val blobCount = parameters.count { it.kind is BoundaryTypes.Kind.Blob }
        val outboundBlobCount = if (returnKind is BoundaryTypes.Kind.Blob) 1 else 0
        require(capabilityCount + blobCount + outboundBlobCount <= PortalFrame.MAX_FDS) {
            "portal method ${service.name}.${method.name} declares ${capabilityCount + blobCount + outboundBlobCount} FD slots " +
                "($capabilityCount ReadFd, $blobCount inbound PortalBlob, $outboundBlobCount outbound PortalBlob), " +
                "exceeding limit ${PortalFrame.MAX_FDS}"
        }
        val declaredExceptions = method.exceptionTypes.map { it.asSubclass(Throwable::class.java) }.sortedBy { it.name }
        return RuntimeMethodSchema(
            method = method,
            id = id,
            parameters = java.util.List.copyOf(parameters),
            replyKind = returnKind,
            replyType = replyType,
            replyNullable = returnNullable,
            capabilityCount = capabilityCount,
            isSuspend = isSuspend,
            declaredExceptions = java.util.List.copyOf(declaredExceptions),
        )
    }

    private fun compileParameter(
        service: Class<*>,
        method: Method,
        index: Int,
        parameter: java.lang.reflect.Parameter,
        resolvedType: Type,
        adapterSpecs: Map<Class<*>, BoundaryTypes.AdapterSpec>,
    ): RuntimeParameterSchema {
        val context = BoundaryTypes.PathContext.parameter(service.name, method.name, parameter.name)
        require(!BoundaryTypes.hasMethodParameterNullableTypeArgument(method, index)) {
            "portal boundary ${context.path}: nullable generic type arguments are not supported"
        }
        val snapshot = parameter.getAnnotation(PortalInputSnapshotAdapter::class.java)
        val kind = BoundaryTypes.kindOfParameter(resolvedType, context, snapshot, adapters = adapterSpecs)
        val nullable = BoundaryTypes.isMethodParameterNullable(method, index)
        if (kind is BoundaryTypes.Kind.ReadFd) {
            require(!nullable) {
                "portal ReadFd parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
            }
        }
        if (kind is BoundaryTypes.Kind.Blob) {
            require(!nullable) {
                "portal PortalBlob parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
            }
        }
        val root = parameter.getAnnotation(PortalGrantFrom::class.java)?.root
        if (root != null) {
            val _ = PortalGrantRootId(root)
            require(kind is BoundaryTypes.Kind.ReadFd && parameter.type == Capability.ReadFd::class.java && !nullable) {
                "portal grant root requires a direct non-null Capability.ReadFd: ${service.name}.${method.name}.${parameter.name}"
            }
        }
        return RuntimeParameterSchema(parameter.name, resolvedType, kind, nullable, root)
    }

    private fun validateScopedReadFdSlots(
        service: Class<*>,
        method: Method,
        parameters: List<RuntimeParameterSchema>,
    ) {
        if (parameters.any { it.grantRoot != null }) {
            require(
                parameters.withIndex().all { (index, parameter) ->
                    parameter.kind !is BoundaryTypes.Kind.ReadFd || method.parameterTypes[index] == Capability.ReadFd::class.java
                },
            ) { "scoped Portal methods require directly declared ReadFd slots: ${service.name}.${method.name}" }
        }
    }

    private fun toWireMethod(method: RuntimeMethodSchema): PortalWireMethodDescriptor =
        PortalWireMethodDescriptor(
            id = method.id,
            name = method.method.name,
            parameters =
                method.parameters.map { p ->
                    PortalWireParameterDescriptor(p.sourceName, p.kind, p.nullable, p.grantRoot)
                },
            reply = PortalWireReplyDescriptor(method.replyKind, method.replyNullable),
            exceptionTypeNames = method.declaredExceptions.map { it.name },
        )

    private fun resolveOverride(
        service: Class<*>,
        sig: String,
        candidates: List<Method>,
    ): Method {
        val mostSpecific =
            candidates.filter { candidate ->
                candidates.all { other -> candidate == other || other.declaringClass.isAssignableFrom(candidate.declaringClass) }
            }
        val direct = candidates.firstOrNull { it.declaringClass == service }
        val identicalReturn = candidates.map(Method::getReturnType).distinct().size == 1
        return when {
            candidates.size == 1 -> candidates.single()
            direct != null -> direct
            mostSpecific.size == 1 -> mostSpecific.single()
            identicalReturn -> candidates.minWith(compareBy<Method>({ it.declaringClass.name }, Method::toGenericString))
            else -> resolveCovariantOverride(service, sig, candidates)
        }
    }

    private fun resolveCovariantOverride(
        service: Class<*>,
        sig: String,
        candidates: List<Method>,
    ): Method {
        val covariant = candidates.filter { candidate -> candidates.all { other -> other.returnType.isAssignableFrom(candidate.returnType) } }
        require(covariant.size == 1) {
            "portal service ${service.name} inherits conflicting methods for $sig: " +
                candidates.map(::signature).sorted().joinToString()
        }
        return covariant.single()
    }

    private fun signature(method: Method): String = method.name + "(" + method.parameterTypes.joinToString(",") { it.name } + ")"
}
