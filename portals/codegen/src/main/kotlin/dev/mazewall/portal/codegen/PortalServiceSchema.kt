@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen schema compiler resolves inherited Java generic signatures via java.lang.reflect.
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.codegen

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalGrantFrom
import dev.mazewall.portal.PortalGrantRootId
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext
import dev.mazewall.portal.spi.schema.PortalGenericTypeResolver
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.Parameter
import java.lang.reflect.Type
import kotlin.reflect.KParameter
import kotlin.reflect.KType
import kotlin.reflect.jvm.kotlinFunction
import dev.mazewall.portal.spi.schema.BoundaryTypes as SharedBoundaryTypes
import dev.mazewall.portal.spi.schema.PortalWireSchema as SharedPortalWireSchema

internal data class PortalCallbackMethodSchema(
    val index: Int,
    val method: Method,
    val descriptor: Kind.CallbackMethod,
    val declaredExceptions: List<Class<out Throwable>>,
)

internal data class PortalCallbackSlotSchema(
    val slotIndex: Int,
    val parameterIndex: Int,
    val callbackInterface: Class<*>,
    val kind: Kind.CallbackT,
    val methods: List<PortalCallbackMethodSchema>,
)

internal data class PortalHandleSchema(
    val index: Int,
    val handleClass: Class<*>,
    val handleTypeId: Int,
    val methods: List<PortalMethodSchema>,
)

internal data class PortalServiceSchema(
    val service: Class<*>,
    val methods: List<PortalMethodSchema>,
    val handles: List<PortalHandleSchema> = emptyList(),
) {
    val hasBlobParameters: Boolean
        get() =
            methods.any { it.request.blobCount > 0 || it.reply.kind is Kind.Blob } ||
                handles.any { handle -> handle.methods.any { it.request.blobCount > 0 || it.reply.kind is Kind.Blob } }

    val hasCallbacks: Boolean
        get() = methods.any { it.hasCallbacks }

    val hasHandles: Boolean
        get() = handles.isNotEmpty()

    val callbackMethodIds: IntArray
        get() = methods.filter { it.hasCallbacks }.map { it.id }.toIntArray()

    val allMethodIds: IntArray
        get() = (methods.map { it.id } + handles.flatMap { handle -> handle.methods.map { it.id } }).toIntArray()

    init {
        require(service.isInterface)
        require(methods.isNotEmpty()) { "portal service ${service.name} has no callable methods" }
    }

    companion object {
        private const val MAX_HANDLE_METHODS: Int = 64
        private const val MAX_CALLBACK_SLOTS_PER_METHOD: Int = 8

        fun compile(service: Class<*>): PortalServiceSchema {
            require(service.isInterface) { "portal codegen requires an interface, got ${service.name}" }
            require(!service.isAnnotationPresent(PortalHandle::class.java)) {
                "portal codegen root contract cannot be annotated with @PortalHandle: ${service.name}"
            }
            require(!service.isAnnotationPresent(PortalCallback::class.java)) {
                "portal codegen root contract cannot be annotated with @PortalCallback: ${service.name}"
            }
            val effective = resolveEffectiveMethods(service)

            val seenIds = linkedMapOf<Int, String>()
            val methods =
                effective.map { method ->
                    compileMethod(
                        owner = service,
                        method = method,
                        id = PortalStubGenerator.methodId(service, method),
                        seenIds = seenIds,
                        allowHandleReturn = true,
                        allowCallbacks = true,
                    )
                }
            val handles = compileHandles(service, methods, seenIds)
            return PortalServiceSchema(service, java.util.List.copyOf(methods), java.util.List.copyOf(handles))
        }

        internal fun resolveEffectiveMethods(service: Class<*>): List<Method> {
            val effective =
                collectEffectiveMethods(service, excludeZeroArgClose = false)
            require(effective.isNotEmpty()) { "portal service ${service.name} has no callable methods" }
            return effective
        }

        private fun collectEffectiveMethods(
            owner: Class<*>,
            excludeZeroArgClose: Boolean,
        ): List<Method> =
            owner.methods
                .asSequence()
                .filterNot { it.isSynthetic || it.isBridge || Modifier.isStatic(it.modifiers) }
                .filterNot { it.declaringClass == Any::class.java }
                .filterNot { excludeZeroArgClose && it.name == "close" && it.parameterCount == 0 }
                .groupBy(::signature)
                .map { (signature, candidates) ->
                    val rootDeclarations = candidates.map { candidate ->
                        candidate.parameters.map { parameter -> parameter.getAnnotation(PortalGrantFrom::class.java)?.root }
                    }
                    require(rootDeclarations.distinct().size == 1) { "portal grant roots conflict on ${owner.name}.$signature" }
                    resolveOverride(owner, signature, candidates)
                }.sortedBy(::signature)

        private fun compileHandles(
            rootService: Class<*>,
            rootMethods: List<PortalMethodSchema>,
            seenIds: MutableMap<Int, String>,
        ): List<PortalHandleSchema> {
            val handleClasses =
                rootMethods
                    .asSequence()
                    .filter { it.reply.kind is Kind.HandleT }
                    .map { it.reply.type as Class<*> }
                    .distinct()
                    .sortedBy { it.name }
                    .toList()
            if (handleClasses.isEmpty()) return emptyList()
            val seenTypeIds = linkedMapOf<Int, String>()
            return handleClasses.mapIndexed { index, handleClass ->
                val typeId = SharedPortalWireSchema.handleTypeId(rootService, handleClass)
                val prevType = seenTypeIds.putIfAbsent(typeId, handleClass.name)
                require(prevType == null) {
                    "portal handle type id collision on ${rootService.name}: ${prevType.orEmpty()} and ${handleClass.name} both map to $typeId"
                }
                val effective = collectEffectiveMethods(handleClass, excludeZeroArgClose = true)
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
                            id = SharedPortalWireSchema.handleMethodId(rootService, handleClass, method),
                            seenIds = seenIds,
                            allowHandleReturn = false,
                            allowCallbacks = false,
                        )
                    }
                PortalHandleSchema(
                    index = index,
                    handleClass = handleClass,
                    handleTypeId = typeId,
                    methods = java.util.List.copyOf(compiledMethods),
                )
            }
        }

        private fun compileMethod(
            owner: Class<*>,
            method: Method,
            id: Int,
            seenIds: MutableMap<Int, String>,
            allowHandleReturn: Boolean,
            allowCallbacks: Boolean,
        ): PortalMethodSchema {
            val nullability = kotlinNullability(owner, method)
            val resolvedTypes = PortalGenericTypeResolver.resolveMethodTypes(owner, method)
            val label = "${owner.name}.${displaySignature(method)}"
            val previous = seenIds.putIfAbsent(id, label)
            require(previous == null) {
                "portal method id collision: ${previous.orEmpty()} and $label both map to $id"
            }
            val returnContext = PathContext.returnType(owner.name, method.name)
            require(
                nullability?.returnHasNullableTypeArg != true &&
                    !SharedBoundaryTypes.hasMethodReturnNullableTypeArgument(method),
            ) {
                "portal boundary ${returnContext.path}: nullable generic type arguments are not supported"
            }
            val returnKind = BoundaryTypes.kindOfResult(resolvedTypes.returnType, returnContext)
            val returnNullable = (nullability?.returnNullable == true) || SharedBoundaryTypes.isMethodReturnNullable(method)
            validateReturnConstraints(owner, method, returnContext, returnKind, returnNullable, allowHandleReturn)
            val parameters =
                method.parameters.mapIndexed { index, parameter ->
                    compileParameter(owner, method, index, parameter, resolvedTypes.parameters[index], nullability)
                }
            validateScopedReadFdSlots(owner, method, parameters)
            val callbackSlots = compileCallbackSlots(owner, method, resolvedTypes.returnType, parameters, allowCallbacks)
            val request = PortalRequestSchema(java.util.List.copyOf(parameters))
            val outboundBlobCount = if (returnKind is Kind.Blob) 1 else 0
            require(request.capabilityCount + request.blobCount + outboundBlobCount <= PortalFrame.MAX_FDS) {
                "portal method ${owner.name}.${method.name} declares ${request.capabilityCount + request.blobCount + outboundBlobCount} FD slots " +
                    "(${request.capabilityCount} ReadFd, ${request.blobCount} inbound PortalBlob, $outboundBlobCount outbound PortalBlob), " +
                    "exceeding limit ${PortalFrame.MAX_FDS}"
            }
            val declaredExceptions = method.exceptionTypes.map { it.asSubclass(Throwable::class.java) }.sortedBy { it.name }
            return PortalMethodSchema(
                method = method,
                id = id,
                request = request,
                reply = PortalReplySchema(resolvedTypes.returnType, returnKind, returnNullable),
                declaredExceptions = java.util.List.copyOf(declaredExceptions),
                callbackSlots = java.util.List.copyOf(callbackSlots),
                callbackArgumentBudgetProfile = computeCallbackArgumentBudgetProfile(callbackSlots),
            )
        }

        private fun validateReturnConstraints(
            owner: Class<*>,
            method: Method,
            returnContext: PathContext,
            returnKind: Kind.Result,
            returnNullable: Boolean,
            allowHandleReturn: Boolean,
        ) {
            if (returnKind is Kind.Blob) {
                require(!returnNullable) {
                    "portal PortalBlob return type must be non-null: ${owner.name}.${method.name}"
                }
            }
            if (returnKind is Kind.HandleT) {
                require(allowHandleReturn) {
                    "portal boundary ${returnContext.path}: sub-handles (@PortalHandle returned from a @PortalHandle method) are deferred to v5.1"
                }
                require(!returnNullable) {
                    "portal @PortalHandle return type must be non-null: ${owner.name}.${method.name}"
                }
            }
        }

        private fun validateScopedReadFdSlots(
            owner: Class<*>,
            method: Method,
            parameters: List<PortalParameterSchema>,
        ) {
            if (parameters.any { it.grantRoot != null }) {
                require(
                    parameters.withIndex().all { (index, parameter) ->
                        parameter.kind !is Kind.ReadFd || method.parameterTypes[index] == Capability.ReadFd::class.java
                    },
                ) { "scoped Portal methods require directly declared ReadFd slots: ${owner.name}.${method.name}" }
            }
        }

        private fun compileCallbackSlots(
            owner: Class<*>,
            method: Method,
            replyType: Type,
            parameters: List<PortalParameterSchema>,
            allowCallbacks: Boolean,
        ): List<PortalCallbackSlotSchema> {
            val callbackParams = parameters.withIndex().filter { it.value.kind is Kind.CallbackT }
            if (callbackParams.isEmpty()) return emptyList()
            require(allowCallbacks && !owner.isAnnotationPresent(PortalHandle::class.java)) {
                "combining @PortalHandle and @PortalCallback on the same method is deferred to v5.1: ${owner.name}.${method.name}"
            }
            require(replyType !is Class<*> || !replyType.isAnnotationPresent(PortalHandle::class.java)) {
                "combining @PortalHandle and @PortalCallback on the same method is deferred to v5.1: ${owner.name}.${method.name}"
            }
            require(callbackParams.size <= MAX_CALLBACK_SLOTS_PER_METHOD) {
                "portal method ${owner.name}.${method.name} declares ${callbackParams.size} @PortalCallback parameters, " +
                    "exceeding limit $MAX_CALLBACK_SLOTS_PER_METHOD"
            }
            return callbackParams.mapIndexed { slotIndex, indexed ->
                val cbKind = indexed.value.kind as Kind.CallbackT
                val cbClass = indexed.value.type as Class<*>
                val byJvmSig = resolveAbstractCallbackMethods(cbClass).associateBy(::jvmMethodSignature)
                val compiledMethods =
                    cbKind.methods.mapIndexed { methodIdx, descriptor ->
                        val reflected =
                            requireNotNull(byJvmSig[descriptor.jvmSignature]) {
                                "callback method mismatch for ${cbClass.name}: ${descriptor.jvmSignature}"
                            }
                        validateCallbackKotlinNullability(cbClass, reflected)
                        val declaredEx =
                            reflected.exceptionTypes
                                .map { it.asSubclass(Throwable::class.java) }
                                .distinct()
                                .sortedBy { it.name }
                        PortalCallbackMethodSchema(
                            index = methodIdx,
                            method = reflected,
                            descriptor = descriptor,
                            declaredExceptions = java.util.List.copyOf(declaredEx),
                        )
                    }
                PortalCallbackSlotSchema(
                    slotIndex = slotIndex,
                    parameterIndex = indexed.index,
                    callbackInterface = cbClass,
                    kind = cbKind,
                    methods = java.util.List.copyOf(compiledMethods),
                )
            }
        }

        private fun resolveAbstractCallbackMethods(cbClass: Class<*>): List<Method> =
            cbClass.methods
                .asSequence()
                .filterNot { it.isSynthetic || it.isBridge || Modifier.isStatic(it.modifiers) }
                .filter { Modifier.isAbstract(it.modifiers) }
                .filterNot { it.declaringClass == Any::class.java }
                .groupBy(::signature)
                .map { (sig, candidates) -> resolveOverride(cbClass, sig, candidates) }
                .sortedBy(::jvmMethodSignature)

        private fun validateCallbackKotlinNullability(
            cbClass: Class<*>,
            method: Method,
        ) {
            val nullability = kotlinNullability(cbClass, method) ?: return
            require(!nullability.returnHasNullableTypeArg) {
                "portal boundary ${cbClass.name}.${method.name}.return: nullable generic type arguments are not supported in @PortalCallback return types"
            }
            nullability.parameterHasNullableTypeArg.forEachIndexed { idx, hasNullableArg ->
                require(!hasNullableArg) {
                    "portal boundary ${cbClass.name}.${method.name}.${method.parameters[idx].name}: " +
                        "nullable generic type arguments are not supported in @PortalCallback parameters"
                }
            }
        }

        private fun computeCallbackArgumentBudgetProfile(slots: List<PortalCallbackSlotSchema>): ReplyBudgetProfile {
            val allFlat =
                slots.all { slot ->
                    slot.kind.methods.all { cbMethod ->
                        cbMethod.parameters.all { param ->
                            SharedBoundaryTypes.replyBudgetProfileFor(param.kind) == ReplyBudgetProfile.FLAT_SCALAR
                        }
                    }
                }
            return if (allFlat) ReplyBudgetProfile.FLAT_SCALAR else ReplyBudgetProfile.STRUCTURED
        }

        private fun jvmMethodSignature(method: Method): String =
            method.name +
                method.parameterTypes.joinToString(
                    prefix = "(",
                    postfix = ")${method.returnType.descriptorString()}",
                    separator = "",
                ) { it.descriptorString() }

        private fun compileParameter(
            service: Class<*>,
            method: Method,
            index: Int,
            parameter: Parameter,
            resolvedType: Type,
            nullability: MethodNullability?,
        ): PortalParameterSchema {
            val context = PathContext.parameter(service.name, method.name, parameter.name)
            require(
                nullability?.parameterHasNullableTypeArg?.get(index) != true &&
                    !SharedBoundaryTypes.hasMethodParameterNullableTypeArgument(method, index),
            ) {
                "portal boundary ${context.path}: nullable generic type arguments are not supported"
            }
            val snapshot = parameter.getAnnotation(dev.mazewall.portal.PortalInputSnapshotAdapter::class.java)
            val kind = BoundaryTypes.kindOfParameter(resolvedType, context, snapshot)
            val nullable =
                (nullability?.parameters?.get(index) == true) ||
                    SharedBoundaryTypes.isMethodParameterNullable(method, index)
            require(kind !is Kind.ReadFd || !nullable) {
                "portal ReadFd parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
            }
            require(kind !is Kind.Blob || !nullable) {
                "portal PortalBlob parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
            }
            require(kind !is Kind.CallbackT || !nullable) {
                "portal @PortalCallback parameter must be non-null: ${service.name}.${method.name}.${parameter.name}"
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
            method: Method,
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

        private fun hasNullableTypeArg(type: KType): Boolean =
            type.arguments.any { arg ->
                arg.type?.let { it.isMarkedNullable || hasNullableTypeArg(it) } == true
            }

        private fun resolveOverride(
            service: Class<*>,
            signature: String,
            candidates: List<Method>,
        ): Method {
            val mostSpecific =
                candidates.filter { candidate ->
                    candidates.all { other ->
                        candidate == other || other.declaringClass.isAssignableFrom(candidate.declaringClass)
                    }
                }
            val direct = candidates.firstOrNull { it.declaringClass == service }
            val identicalReturn = candidates.map(Method::getReturnType).distinct().size == 1
            return when {
                candidates.size == 1 -> candidates.single()
                direct != null -> direct
                mostSpecific.size == 1 -> mostSpecific.single()
                identicalReturn ->
                    candidates.minWith(
                        compareBy<Method>(
                            { it.declaringClass.name },
                            Method::toGenericString,
                        ),
                    )
                else -> resolveCovariantOverride(service, signature, candidates)
            }
        }

        private fun resolveCovariantOverride(
            service: Class<*>,
            signature: String,
            candidates: List<Method>,
        ): Method {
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

        internal fun signature(method: Method): String = method.name + "(" + method.parameterTypes.joinToString(",") { it.name } + ")"

        private fun displaySignature(method: Method): String = signature(method)
    }
}

internal data class PortalMethodSchema(
    val method: Method,
    val id: Int,
    val request: PortalRequestSchema,
    val reply: PortalReplySchema,
    val declaredExceptions: List<Class<out Throwable>> = emptyList(),
    val callbackSlots: List<PortalCallbackSlotSchema> = emptyList(),
    val callbackArgumentBudgetProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
) {
    val hasAuxiliaryDescriptors: Boolean
        get() = request.hasAuxiliaryDescriptors || reply.kind is Kind.Blob

    val hasCallbacks: Boolean
        get() = callbackSlots.isNotEmpty()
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
    val type: Type,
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
