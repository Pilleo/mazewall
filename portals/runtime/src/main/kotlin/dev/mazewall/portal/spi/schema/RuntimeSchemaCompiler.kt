@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [schema-boundary] Runtime contract compiler resolves inherited Java generic signatures via java.lang.reflect.

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalGrantFrom
import dev.mazewall.portal.PortalGrantRootId
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalInputSnapshotAdapter
import dev.mazewall.portal.PortalTypeAdapter
import dev.mazewall.portal.PortalTypeAdapterRegistry
import dev.mazewall.portal.ValidatedTypeAdapter
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.RuntimePortalProtocol
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Type
import kotlin.coroutines.Continuation

internal data class RuntimeHandleSchema(
    val index: Int,
    val handleClass: Class<*>,
    val handleTypeId: Int,
    val methods: List<RuntimeMethodSchema>,
)

internal data class RuntimeServiceSchema(
    val service: Class<*>,
    val methods: List<RuntimeMethodSchema>,
    val descriptor: PortalWireServiceDescriptor,
    val fingerprint: String,
    val adapters: List<ValidatedTypeAdapter> = emptyList(),
    val adapterIndexById: Map<String, Int> = emptyMap(),
    val handles: List<RuntimeHandleSchema> = emptyList(),
    val handleIndexByClass: Map<Class<*>, Int> = emptyMap(),
) {
    val hasCallbacks: Boolean
        get() = methods.any { it.callbackSlots.isNotEmpty() }

    val hasHandles: Boolean
        get() = handles.isNotEmpty()

    val callbackMethodIds: IntArray
        get() = methods.filter { it.callbackSlots.isNotEmpty() }.map { it.id }.toIntArray()

    val allMethodIds: IntArray
        get() = (methods.map { it.id } + handles.flatMap { handle -> handle.methods.map { it.id } }).toIntArray()
}

internal data class RuntimeCallbackMethodSchema(
    val index: Int,
    val method: Method,
    val descriptor: BoundaryTypes.Kind.CallbackMethod,
    val declaredExceptions: List<Class<out Throwable>>,
)

internal data class RuntimeCallbackSlotSchema(
    val slotIndex: Int,
    val parameterIndex: Int,
    val callbackInterface: Class<*>,
    val kind: BoundaryTypes.Kind.CallbackT,
    val methods: List<RuntimeCallbackMethodSchema>,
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
    val callbackSlots: List<RuntimeCallbackSlotSchema> = emptyList(),
    val callbackArgumentBudgetProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
)

internal data class RuntimeParameterSchema(
    val sourceName: String,
    val type: Type,
    val kind: BoundaryTypes.Kind.Parameter,
    val nullable: Boolean,
    val grantRoot: String?,
)

internal object RuntimeSchemaCompiler {
    private const val MAX_HANDLE_METHODS: Int = 64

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

        val seenIds = linkedMapOf<Int, String>()
        val methods =
            effective.map { method ->
                compileMethod(
                    owner = service,
                    method = method,
                    id = PortalWireSchema.methodId(service, method),
                    seenIds = seenIds,
                    adapterSpecs = adapterSpecs,
                    allowHandleReturn = true,
                    allowCallbacks = true,
                )
            }
        val handles = compileHandles(service, methods, seenIds, adapterSpecs)
        val handleIndexByClass = handles.associate { handle -> handle.handleClass to handle.index }
        val wireHandles =
            handles.map { handle ->
                PortalWireHandleDescriptor(
                    handleClassName = handle.handleClass.name,
                    handleTypeId = handle.handleTypeId,
                    methods = handle.methods.map(::toWireMethod),
                )
            }
        val descriptor =
            PortalWireServiceDescriptor(
                service = service,
                methods = methods.map(::toWireMethod),
                adapterIds = validatedAdapters.map { it.adapter.id },
                handles = java.util.List.copyOf(wireHandles),
            )
        val fingerprint = PortalWireSchema.fingerprint(descriptor)
        return RuntimeServiceSchema(
            service = service,
            methods = java.util.List.copyOf(methods),
            descriptor = descriptor,
            fingerprint = fingerprint,
            adapters = java.util.List.copyOf(validatedAdapters),
            adapterIndexById = adapterIndexById,
            handles = java.util.List.copyOf(handles),
            handleIndexByClass = handleIndexByClass,
        )
    }

    private fun compileHandles(
        rootService: Class<*>,
        rootMethods: List<RuntimeMethodSchema>,
        seenIds: MutableMap<Int, String>,
        adapterSpecs: Map<Class<*>, BoundaryTypes.AdapterSpec>,
    ): List<RuntimeHandleSchema> {
        val handleClasses =
            rootMethods
                .asSequence()
                .filter { it.replyKind is BoundaryTypes.Kind.HandleT }
                .map { it.replyType as Class<*> }
                .distinct()
                .sortedBy { it.name }
                .toList()
        if (handleClasses.isEmpty()) return emptyList()
        val seenTypeIds = linkedMapOf<Int, String>()
        return handleClasses.mapIndexed { index, handleClass ->
            val typeId = PortalWireSchema.handleTypeId(rootService, handleClass)
            val prevType = seenTypeIds.putIfAbsent(typeId, handleClass.name)
            require(prevType == null) {
                "portal handle type id collision on ${rootService.name}: ${prevType.orEmpty()} and ${handleClass.name} both map to $typeId"
            }
            val effective =
                handleClass.methods
                    .asSequence()
                    .filterNot { it.isSynthetic || it.isBridge || Modifier.isStatic(it.modifiers) }
                    .filterNot { it.declaringClass == Any::class.java }
                    .filterNot { it.name == "close" && it.parameterCount == 0 }
                    .groupBy(::signature)
                    .map { (sig, candidates) -> resolveCandidate(handleClass, sig, candidates) }
                    .sortedBy(::signature)
            require(effective.isNotEmpty()) {
                "portal @PortalHandle interface ${handleClass.name} must declare at least 1 business method besides close()"
            }
            require(effective.size <= MAX_HANDLE_METHODS) {
                "portal @PortalHandle interface ${handleClass.name} declares ${effective.size} business methods, exceeding limit $MAX_HANDLE_METHODS"
            }
            val compiledMethods =
                effective.map { method ->
                    compileMethod(
                        owner = handleClass,
                        method = method,
                        id = PortalWireSchema.handleMethodId(rootService, handleClass, method),
                        seenIds = seenIds,
                        adapterSpecs = adapterSpecs,
                        allowHandleReturn = false,
                        allowCallbacks = false,
                    )
                }
            RuntimeHandleSchema(
                index = index,
                handleClass = handleClass,
                handleTypeId = typeId,
                methods = java.util.List.copyOf(compiledMethods),
            )
        }
    }

    private fun validateContractType(service: Class<*>) {
        require(service.isInterface) { "Portals.isolate requires an interface, got ${service.name}" }
        require(Modifier.isPublic(service.modifiers)) { "Portals.isolate contract must be public: ${service.name}" }
        require(!service.isLocalClass && !service.isAnonymousClass) {
            "Portals.isolate contract must be a top-level or static nested interface: ${service.name}"
        }
        require(!service.isAnnotationPresent(PortalHandle::class.java)) {
            "Portals.isolate root contract cannot be annotated with @PortalHandle: ${service.name}"
        }
        require(!service.isAnnotationPresent(PortalCallback::class.java)) {
            "Portals.isolate root contract cannot be annotated with @PortalCallback: ${service.name}"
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
        owner: Class<*>,
        method: Method,
        id: Int,
        seenIds: MutableMap<Int, String>,
        adapterSpecs: Map<Class<*>, BoundaryTypes.AdapterSpec>,
        allowHandleReturn: Boolean,
        allowCallbacks: Boolean,
    ): RuntimeMethodSchema {
        val label = "${owner.name}.${signature(method)}"
        val previous = seenIds.putIfAbsent(id, label)
        require(previous == null) {
            "portal method id collision: ${previous.orEmpty()} and $label both map to $id"
        }
        val isSuspend =
            method.parameterCount > 0 &&
                method.parameterTypes.last() == Continuation::class.java &&
                method.returnType == Any::class.java
        val resolvedTypes =
            if (isSuspend) {
                PortalGenericTypeResolver.resolveSuspendMethodTypes(owner, method)
            } else {
                PortalGenericTypeResolver.resolveMethodTypes(owner, method)
            }
        val replyType = resolvedTypes.returnType
        val returnContext = BoundaryTypes.PathContext.returnType(owner.name, method.name)
        require(!BoundaryTypes.hasMethodReturnNullableTypeArgument(method)) {
            "portal boundary ${returnContext.path}: nullable generic type arguments are not supported"
        }
        val returnKind =
            if (isSuspend && (replyType == Unit::class.java || replyType == Void.TYPE || replyType == Void::class.java)) {
                BoundaryTypes.Kind.UnitT
            } else {
                BoundaryTypes.kindOfResult(replyType, returnContext, adapters = adapterSpecs)
            }
        val returnNullable = resolveReturnNullability(method, isSuspend, returnKind)
        validateReturnConstraints(owner, method, returnContext, returnKind, returnNullable, allowHandleReturn)
        val parameters =
            resolvedTypes.parameters.mapIndexed { index, paramType ->
                compileParameter(owner, method, index, method.parameters[index], paramType, adapterSpecs)
            }
        validateScopedReadFdSlots(owner, method, parameters)
        val callbackSlots = compileCallbackSlots(owner, method, replyType, parameters, allowCallbacks)
        val capabilityCount = parameters.count { it.kind is BoundaryTypes.Kind.ReadFd }
        val blobCount = parameters.count { it.kind is BoundaryTypes.Kind.Blob }
        val outboundBlobCount = if (returnKind is BoundaryTypes.Kind.Blob) 1 else 0
        require(capabilityCount + blobCount + outboundBlobCount <= PortalFrame.MAX_FDS) {
            "portal method ${owner.name}.${method.name} declares ${capabilityCount + blobCount + outboundBlobCount} FD slots " +
                "($capabilityCount ReadFd, $blobCount inbound PortalBlob, $outboundBlobCount outbound PortalBlob), " +
                "exceeding limit ${PortalFrame.MAX_FDS}"
        }
        val declaredExceptions = method.exceptionTypes.map { it.asSubclass(Throwable::class.java) }.sortedBy { it.name }
        val callbackBudgetProfile = BoundaryCallbackDescriptor.computeArgumentBudgetProfile(callbackSlots.map { it.kind })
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
            callbackSlots = java.util.List.copyOf(callbackSlots),
            callbackArgumentBudgetProfile = callbackBudgetProfile,
        )
    }

    private fun compileCallbackSlots(
        service: Class<*>,
        method: Method,
        replyType: Type,
        parameters: List<RuntimeParameterSchema>,
        allowCallbacks: Boolean,
    ): List<RuntimeCallbackSlotSchema> {
        val callbackParams = parameters.withIndex().filter { it.value.kind is BoundaryTypes.Kind.CallbackT }
        if (callbackParams.isEmpty()) return emptyList()
        require(allowCallbacks && !service.isAnnotationPresent(PortalHandle::class.java)) {
            "combining @PortalHandle and @PortalCallback on the same method is deferred to v5.1: ${service.name}.${method.name}"
        }
        require(replyType !is Class<*> || !replyType.isAnnotationPresent(PortalHandle::class.java)) {
            "combining @PortalHandle and @PortalCallback on the same method is deferred to v5.1: ${service.name}.${method.name}"
        }
        require(callbackParams.size <= BoundaryCallbackDescriptor.MAX_CALLBACK_SLOTS_PER_METHOD) {
            "portal method ${service.name}.${method.name} declares ${callbackParams.size} @PortalCallback parameters, " +
                "exceeding limit ${BoundaryCallbackDescriptor.MAX_CALLBACK_SLOTS_PER_METHOD}"
        }
        return callbackParams.mapIndexed { slotIndex, indexed ->
            val cbKind = indexed.value.kind as BoundaryTypes.Kind.CallbackT
            val cbClass = indexed.value.type as Class<*>
            val resolvedMethods = BoundaryCallbackDescriptor.resolveAbstractMethods(cbClass)
            check(resolvedMethods.size == cbKind.methods.size) {
                "callback method mismatch for ${cbClass.name}"
            }
            val compiledMethods =
                cbKind.methods.mapIndexed { methodIdx, descriptor ->
                    val reflected = resolvedMethods[methodIdx]
                    val declaredEx = reflected.exceptionTypes
                        .map { it.asSubclass(Throwable::class.java) }
                        .distinct()
                        .sortedBy { it.name }
                    RuntimeCallbackMethodSchema(
                        index = methodIdx,
                        method = reflected,
                        descriptor = descriptor,
                        declaredExceptions = java.util.List.copyOf(declaredEx),
                    )
                }
            RuntimeCallbackSlotSchema(
                slotIndex = slotIndex,
                parameterIndex = indexed.index,
                callbackInterface = cbClass,
                kind = cbKind,
                methods = java.util.List.copyOf(compiledMethods),
            )
        }
    }

    private fun resolveReturnNullability(
        method: Method,
        isSuspend: Boolean,
        returnKind: BoundaryTypes.Kind.Result,
    ): Boolean =
        if (isSuspend && returnKind is BoundaryTypes.Kind.HandleT) {
            ClassfileNullability.hasMethodParameterNullableTypeArgument(method, method.parameterCount - 1)
        } else {
            BoundaryTypes.isMethodReturnNullable(method)
        }

    private fun validateReturnConstraints(
        owner: Class<*>,
        method: Method,
        returnContext: BoundaryTypes.PathContext,
        returnKind: BoundaryTypes.Kind.Result,
        returnNullable: Boolean,
        allowHandleReturn: Boolean,
    ) {
        if (returnKind is BoundaryTypes.Kind.Blob) {
            require(!returnNullable) {
                "portal PortalBlob return type must be non-null: ${owner.name}.${method.name}"
            }
        }
        if (returnKind is BoundaryTypes.Kind.HandleT) {
            require(allowHandleReturn) {
                "portal boundary ${returnContext.path}: sub-handles (@PortalHandle returned from a @PortalHandle method) are deferred to v5.1"
            }
            require(!returnNullable) {
                "portal @PortalHandle return type must be non-null: ${owner.name}.${method.name}"
            }
        }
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
        if (kind is BoundaryTypes.Kind.CallbackT) {
            require(!nullable) {
                "portal @PortalCallback parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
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
