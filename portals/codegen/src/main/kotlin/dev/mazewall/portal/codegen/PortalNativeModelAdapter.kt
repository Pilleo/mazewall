// @ref: docs/architecture/portals.md
@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Adapts JVM/Kotlin contract reflection metadata into shared NativeWorkerModel.
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.codegen

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalGrantFrom
import dev.mazewall.portal.PortalGrantRootId
import dev.mazewall.portal.PortalInputSnapshotAdapter
import dev.mazewall.portal.processor.internal.NativeWorkerModel
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeCatchSpec
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeMethodSpec
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeParamSpec
import dev.mazewall.portal.processor.internal.NativeWorkerModel.NativeWorkerSpec
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.schema.BoundaryTypeName
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.BoundaryTypes.PathContext
import dev.mazewall.portal.spi.schema.PortalGenericTypeResolver
import dev.mazewall.portal.spi.schema.PortalWireMethodDescriptor
import dev.mazewall.portal.spi.schema.PortalWireParameterDescriptor
import dev.mazewall.portal.spi.schema.PortalWireReplyDescriptor
import java.lang.reflect.AnnotatedElement
import java.lang.reflect.GenericArrayType
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.lang.reflect.ParameterizedType
import java.lang.reflect.Type
import java.lang.reflect.TypeVariable
import java.lang.reflect.WildcardType
import java.util.Collections
import java.util.IdentityHashMap
import kotlin.coroutines.Continuation
import kotlin.reflect.KParameter
import kotlin.reflect.KType
import kotlin.reflect.jvm.kotlinFunction
import dev.mazewall.portal.spi.schema.BoundaryTypes as SharedBoundaryTypes
import dev.mazewall.portal.spi.schema.PortalWireSchema as SharedPortalWireSchema

private const val PORTAL_HANDLE_ANNOTATION = "dev.mazewall.portal.PortalHandle"
private const val PORTAL_CALLBACK_ANNOTATION = "dev.mazewall.portal.PortalCallback"

private data class NativeMethodNullability(
    val parameters: List<Boolean>,
    val returnNullable: Boolean,
    val parameterHasNullableTypeArg: List<Boolean>,
    val returnHasNullableTypeArg: Boolean,
)

/**
 * Adapts compiled Kotlin/JVM portal contract interfaces and concrete implementations into
 * `:portals:processor`'s shared [NativeWorkerSpec] so Path A Gradle builds reuse
 * `PortalNativeDispatcherEmitter` verbatim with zero duplicated codec codegen and zero `kapt`.
 */
internal object PortalNativeModelAdapter {
    fun adapt(
        contract: Class<*>,
        implementation: Class<*>,
        entrypointClassName: String? = null,
    ): NativeWorkerSpec {
        validateContractHeader(contract)
        val (generatedPackage, generatedSimpleName) =
            PortalNativeWorkerNaming.resolveEntrypointTarget(
                contractBinaryName = contract.name,
                implementationBinaryName = implementation.name,
                explicitEntrypoint = entrypointClassName,
            )
        validateImplementation(contract, implementation, generatedPackage)

        val effectiveMethods = PortalServiceSchema.resolveEffectiveMethods(contract)
        val constantNames = NativeWorkerModel.computeMethodConstantNames(effectiveMethods.map { it.name })
        val seenIds = linkedMapOf<Int, Method>()
        val compiled =
            effectiveMethods.mapIndexed { index, method ->
                compileMethod(contract, method, constantNames[index], seenIds)
            }
        val fingerprint = SharedPortalWireSchema.fingerprint(contract.name, compiled.map { it.wireDescriptor })
        return NativeWorkerSpec(
            generatedPackage,
            generatedSimpleName,
            BoundaryTypeName.fromClass(contract),
            BoundaryTypeName.fromClass(implementation),
            fingerprint,
            compiled.map { it.nativeSpec },
        )
    }

    private data class CompiledMethod(
        val nativeSpec: NativeMethodSpec,
        val wireDescriptor: PortalWireMethodDescriptor,
    )

    private fun validateContractHeader(contract: Class<*>) {
        require(contract.isInterface && Modifier.isPublic(contract.modifiers)) {
            "portal native worker contract ${contract.name} must be a public interface"
        }
        require(!contract.isLocalClass && !contract.isAnonymousClass) {
            "portal native worker contract ${contract.name} must be a top-level or static nested interface"
        }
        var enclosing = contract.enclosingClass
        while (enclosing != null) {
            require(Modifier.isPublic(enclosing.modifiers)) {
                "portal native worker contract enclosing class ${enclosing.name} must be public"
            }
            enclosing = enclosing.enclosingClass
        }
        require(contract.typeParameters.isEmpty()) {
            "portal native worker contract ${contract.name} must not declare type parameters"
        }
        rejectHandleOrCallbackOnInterfaceHierarchy(contract, mutableSetOf())
    }

    private fun rejectHandleOrCallbackOnInterfaceHierarchy(
        iface: Class<*>,
        visited: MutableSet<Class<*>>,
    ) {
        if (!visited.add(iface)) return
        checkNoForbiddenAnnotation(iface, "contract ${iface.name}")
        for (parent in iface.interfaces) {
            rejectHandleOrCallbackOnInterfaceHierarchy(parent, visited)
        }
    }

    private fun validateImplementation(
        contract: Class<*>,
        impl: Class<*>,
        generatedPackage: String,
    ) {
        require(
            !impl.isInterface &&
                !Modifier.isAbstract(impl.modifiers) &&
                !impl.isEnum &&
                !impl.isPrimitive &&
                !impl.isArray,
        ) {
            "portal native worker implementation ${impl.name} must be a concrete class"
        }
        require(impl.typeParameters.isEmpty()) {
            "portal native worker implementation ${impl.name} must not declare type parameters"
        }
        require(!impl.isLocalClass && !impl.isAnonymousClass) {
            "portal native worker implementation ${impl.name} must be a top-level or static nested class"
        }
        require(!impl.isMemberClass || Modifier.isStatic(impl.modifiers)) {
            "portal native worker implementation ${impl.name} must be static"
        }
        val samePackage = impl.packageName == generatedPackage
        validateImplementationAccessibility(impl, samePackage)
        require(contract.isAssignableFrom(impl)) {
            "portal native worker implementation ${impl.name} does not implement contract ${contract.name}"
        }
        val noArgCtor =
            impl.declaredConstructors.firstOrNull { it.parameterCount == 0 }
                ?: throw IllegalArgumentException(
                    "portal native worker implementation ${impl.name} must declare an accessible no-arg constructor",
                )
        require(!Modifier.isPrivate(noArgCtor.modifiers)) {
            "portal native worker implementation ${impl.name} no-arg constructor must not be private"
        }
        require(samePackage || Modifier.isPublic(noArgCtor.modifiers)) {
            "portal native worker implementation ${impl.name} no-arg constructor must be public when referenced across packages"
        }
        for (thrown in noArgCtor.exceptionTypes) {
            require(!isCheckedException(thrown)) {
                "portal native worker implementation ${impl.name} no-arg constructor must not declare checked exception ${thrown.name}"
            }
        }
    }

    private fun validateImplementationAccessibility(
        impl: Class<*>,
        samePackage: Boolean,
    ) {
        var current: Class<*>? = impl
        while (current != null) {
            require(!Modifier.isPrivate(current.modifiers)) {
                "portal native worker implementation ${impl.name} is not accessible (${current.name} is private)"
            }
            require(samePackage || Modifier.isPublic(current.modifiers)) {
                "portal native worker implementation ${impl.name} must be public when referenced across packages " +
                    "(${current.name} is not public)"
            }
            current = current.enclosingClass
        }
    }

    private fun compileMethod(
        contract: Class<*>,
        method: Method,
        constantName: String,
        seenIds: MutableMap<Int, Method>,
    ): CompiledMethod {
        require(method.typeParameters.isEmpty()) {
            "portal boundary ${contract.name}.${method.name}: generic methods are forbidden"
        }
        checkNoForbiddenAnnotation(method, "${contract.name}.${method.name}")
        val id = SharedPortalWireSchema.methodId(contract, method)
        val previous = seenIds.putIfAbsent(id, method)
        require(previous == null) {
            "portal method id collision on ${contract.name}: ${PortalServiceSchema.signature(checkNotNull(previous))} and " +
                "${PortalServiceSchema.signature(method)} both map to $id"
        }
        val isSuspend =
            method.parameterCount > 0 &&
                method.parameterTypes.last() == Continuation::class.java &&
                method.returnType == Any::class.java
        val resolvedTypes =
            if (isSuspend) {
                PortalGenericTypeResolver.resolveSuspendMethodTypes(contract, method)
            } else {
                PortalGenericTypeResolver.resolveMethodTypes(contract, method)
            }
        val nullability = kotlinNullability(contract, method, isSuspend)

        rejectHandlesAndCallbacksInType(resolvedTypes.returnType, "${contract.name}.${method.name} return")
        val replyKind = resolveReplyKind(contract, method, resolvedTypes.returnType, isSuspend, nullability)
        val replyNullable = resolveReplyNullable(contract, method, resolvedTypes.returnType, replyKind, isSuspend, nullability)

        val compiledParams =
            resolvedTypes.parameters.mapIndexed { index, paramType ->
                compileParameter(contract, method, index, paramType, nullability)
            }
        validateScopedAndFdLimits(contract, method, compiledParams.map { it.first }, replyKind)

        val (exceptionNames, catchClauses) = compileDeclaredExceptions(contract, method)
        val replyPrimitive = !isSuspend && (resolvedTypes.returnType as? Class<*>)?.isPrimitive == true
        val nativeSpec =
            NativeMethodSpec(
                id,
                method.name,
                constantName,
                compiledParams.map { it.first },
                replyKind,
                replyNullable,
                replyPrimitive,
                isSuspend,
                catchClauses,
            )
        val wireDescriptor =
            PortalWireMethodDescriptor(
                id = id,
                name = method.name,
                parameters = compiledParams.map { it.second },
                reply = PortalWireReplyDescriptor(replyKind, replyNullable),
                exceptionTypeNames = exceptionNames,
            )
        return CompiledMethod(nativeSpec, wireDescriptor)
    }

    private fun resolveReplyKind(
        contract: Class<*>,
        method: Method,
        replyType: Type,
        isSuspend: Boolean,
        nullability: NativeMethodNullability?,
    ): Kind.Result {
        val returnContext = PathContext.returnType(contract.name, method.name)
        require(
            nullability?.returnHasNullableTypeArg != true &&
                !SharedBoundaryTypes.hasMethodReturnNullableTypeArgument(method),
        ) {
            "portal boundary ${returnContext.path}: nullable generic type arguments are not supported"
        }
        val rawKind =
            if (isSuspend && (replyType == Unit::class.java || replyType == Void.TYPE || replyType == Void::class.java)) {
                Kind.UnitT
            } else {
                BoundaryTypes.kindOfResult(replyType, returnContext)
            }
        return normalizeResultKind(rawKind, contract.classLoader)
    }

    private fun resolveReplyNullable(
        contract: Class<*>,
        method: Method,
        replyType: Type,
        replyKind: Kind.Result,
        isSuspend: Boolean,
        nullability: NativeMethodNullability?,
    ): Boolean {
        val returnContext = PathContext.returnType(contract.name, method.name)
        val replyNullable =
            if (isSuspend) {
                SharedBoundaryTypes.isMethodReturnNullable(method)
            } else {
                (nullability?.returnNullable == true) || SharedBoundaryTypes.isMethodReturnNullable(method)
            }
        require(!replyNullable || isSuspend || (replyType as? Class<*>)?.isPrimitive != true) {
            "portal boundary ${returnContext.path}: primitive return type cannot be nullable"
        }
        require(replyKind !is Kind.Blob || !replyNullable) {
            "portal PortalBlob return type must be non-null: ${contract.name}.${method.name}"
        }
        return replyNullable
    }

    private fun compileParameter(
        contract: Class<*>,
        method: Method,
        index: Int,
        resolvedType: Type,
        nullability: NativeMethodNullability?,
    ): Pair<NativeParamSpec, PortalWireParameterDescriptor> {
        val parameter = method.parameters[index]
        val context = PathContext.parameter(contract.name, method.name, parameter.name)
        checkNoForbiddenAnnotation(parameter, "${contract.name}.${method.name}.${parameter.name}")
        rejectHandlesAndCallbacksInType(resolvedType, "${contract.name}.${method.name}.${parameter.name}")
        require(
            nullability?.parameterHasNullableTypeArg?.get(index) != true &&
                !SharedBoundaryTypes.hasMethodParameterNullableTypeArgument(method, index),
        ) {
            "portal boundary ${context.path}: nullable generic type arguments are not supported"
        }
        val snapshot = parameter.getAnnotation(PortalInputSnapshotAdapter::class.java)
        val rawKind = BoundaryTypes.kindOfParameter(resolvedType, context, snapshot)
        val kind = normalizeParameterKind(rawKind, contract.classLoader)
        val nullable =
            (nullability?.parameters?.get(index) == true) ||
                SharedBoundaryTypes.isMethodParameterNullable(method, index)
        require(!nullable || (resolvedType as? Class<*>)?.isPrimitive != true) {
            "portal boundary ${context.path}: primitive parameter cannot be nullable"
        }
        require(kind !is Kind.ReadFd || !nullable) {
            "portal ReadFd parameter must be non-null: ${contract.name}.${method.name}.${parameter.name}"
        }
        require(kind !is Kind.Blob || !nullable) {
            "portal PortalBlob parameter must be non-null: ${contract.name}.${method.name}.${parameter.name}"
        }
        val root = validateGrantRoot(contract, method, parameter, kind, nullable)
        val isPrimitive = (resolvedType as? Class<*>)?.isPrimitive == true
        return NativeParamSpec(parameter.name, kind, nullable, isPrimitive, root) to
            PortalWireParameterDescriptor(parameter.name, kind, nullable, root)
    }

    private fun validateGrantRoot(
        contract: Class<*>,
        method: Method,
        parameter: java.lang.reflect.Parameter,
        kind: Kind.Parameter,
        nullable: Boolean,
    ): String? {
        val root = parameter.getAnnotation(PortalGrantFrom::class.java)?.root ?: return null
        val _ = PortalGrantRootId(root)
        require(kind is Kind.ReadFd && parameter.type == Capability.ReadFd::class.java && !nullable) {
            "portal grant root requires a direct non-null Capability.ReadFd: " +
                "${contract.name}.${method.name}.${parameter.name}"
        }
        return root
    }

    private fun validateScopedAndFdLimits(
        contract: Class<*>,
        method: Method,
        params: List<NativeParamSpec>,
        replyKind: Kind.Result,
    ) {
        if (params.any { it.grantRoot() != null }) {
            require(
                params.withIndex().all { (index, param) ->
                    param.kind() !is Kind.ReadFd || method.parameterTypes[index] == Capability.ReadFd::class.java
                },
            ) {
                "scoped Portal methods require directly declared ReadFd slots: ${contract.name}.${method.name}"
            }
        }
        val capCount = params.count { it.kind() is Kind.ReadFd }
        val inboundBlobCount = params.count { it.kind() is Kind.Blob }
        val outboundBlobCount = if (replyKind is Kind.Blob) 1 else 0
        val total = capCount + inboundBlobCount + outboundBlobCount
        require(total <= PortalFrame.MAX_FDS) {
            "portal method ${contract.name}.${method.name} declares $total FD slots " +
                "($capCount ReadFd, $inboundBlobCount inbound PortalBlob, $outboundBlobCount outbound PortalBlob), " +
                "exceeding limit ${PortalFrame.MAX_FDS}"
        }
    }

    private fun compileDeclaredExceptions(
        contract: Class<*>,
        method: Method,
    ): Pair<List<String>, List<NativeCatchSpec>> {
        val sortedThrown =
            method.exceptionTypes
                .map { ex ->
                    val isEx = Exception::class.java.isAssignableFrom(ex)
                    val isErr = Error::class.java.isAssignableFrom(ex)
                    require(isEx || isErr) {
                        "portal method ${contract.name}.${method.name} declares unsupported non-Exception " +
                            "checked Throwable: ${ex.name}"
                    }
                    ex.asSubclass(Throwable::class.java)
                }.sortedBy { it.name }
        val names = sortedThrown.map { it.name }
        val catches = orderMostSpecificExceptionCatches(sortedThrown)
        return names to catches
    }
}

private fun orderMostSpecificExceptionCatches(sortedThrown: List<Class<out Throwable>>): List<NativeCatchSpec> {
    val remaining = mutableListOf<Pair<Int, Class<out Throwable>>>()
    val seenNames = mutableSetOf<String>()
    sortedThrown.forEachIndexed { index, ex ->
        if (Exception::class.java.isAssignableFrom(ex) && seenNames.add(ex.name)) {
            remaining.add(index to ex)
        }
    }
    val ordered = ArrayList<NativeCatchSpec>(remaining.size)
    while (remaining.isNotEmpty()) {
        val pickIndex =
            remaining
                .indexOfFirst { candidate ->
                    remaining.all { other ->
                        other === candidate || !candidate.second.isAssignableFrom(other.second)
                    }
                }.coerceAtLeast(0)
        val (declaredIndex, chosen) = remaining.removeAt(pickIndex)
        ordered.add(NativeCatchSpec(declaredIndex, BoundaryTypeName.fromClass(chosen)))
    }
    return java.util.List.copyOf(ordered)
}

private fun kotlinNullability(
    contract: Class<*>,
    method: Method,
    isSuspend: Boolean,
): NativeMethodNullability? {
    if (method.declaringClass.getAnnotation(Metadata::class.java) == null) return null
    val function =
        method.kotlinFunction
            ?: throw IllegalArgumentException(
                "portal service ${contract.name} method ${PortalServiceSchema.signature(method)} has Kotlin metadata " +
                    "but its nullability cannot be resolved",
            )
    val valueParams = function.parameters.filter { it.kind == KParameter.Kind.VALUE }
    val expectedCount = if (isSuspend) method.parameterCount - 1 else method.parameterCount
    require(valueParams.size == expectedCount) {
        "portal service ${contract.name} method ${PortalServiceSchema.signature(method)} has inconsistent Kotlin parameter metadata"
    }
    return NativeMethodNullability(
        parameters = valueParams.map { it.type.isMarkedNullable },
        returnNullable = function.returnType.isMarkedNullable,
        parameterHasNullableTypeArg = valueParams.map { hasNullableTypeArg(it.type) },
        returnHasNullableTypeArg = hasNullableTypeArg(function.returnType),
    )
}

private fun hasNullableTypeArg(type: KType): Boolean =
    type.arguments.any { arg ->
        arg.type?.let { it.isMarkedNullable || hasNullableTypeArg(it) } == true
    }

private fun rejectHandlesAndCallbacksInType(
    type: Type,
    contextLabel: String,
) {
    val classes = mutableListOf<Class<*>>()
    collectReferencedClasses(type, classes, Collections.newSetFromMap(IdentityHashMap()))
    for (clazz in classes) {
        checkNoForbiddenAnnotation(clazz, "$contextLabel (${clazz.name})")
    }
}

private fun checkNoForbiddenAnnotation(
    element: AnnotatedElement,
    contextLabel: String,
) {
    for (ann in element.annotations) {
        val name = ann.annotationClass.java.name
        require(name != PORTAL_HANDLE_ANNOTATION) {
            "Path A native workers do not support @PortalHandle in $contextLabel"
        }
        require(name != PORTAL_CALLBACK_ANNOTATION) {
            "Path A native workers do not support @PortalCallback in $contextLabel"
        }
    }
}

private fun collectReferencedClasses(
    type: Type,
    out: MutableList<Class<*>>,
    visited: MutableSet<Type>,
) {
    if (!visited.add(type)) return
    when (type) {
        is Class<*> -> out.add(type)
        is ParameterizedType -> {
            (type.rawType as? Class<*>)?.let(out::add)
            type.actualTypeArguments.forEach { collectReferencedClasses(it, out, visited) }
        }
        is WildcardType -> {
            type.upperBounds.forEach { collectReferencedClasses(it, out, visited) }
            type.lowerBounds.forEach { collectReferencedClasses(it, out, visited) }
        }
        is GenericArrayType -> collectReferencedClasses(type.genericComponentType, out, visited)
        is TypeVariable<*> -> type.bounds.forEach { collectReferencedClasses(it, out, visited) }
    }
}

private fun normalizeParameterKind(
    kind: Kind.Parameter,
    loader: ClassLoader?,
): Kind.Parameter =
    when (kind) {
        Kind.ReadFd, Kind.Blob, is Kind.InputSnapshot -> kind
        is Kind.CallbackT ->
            throw IllegalArgumentException(
                "Path A native workers do not support @PortalCallback parameters ('${kind.typeName.binaryName}')",
            )
        is Kind.Value -> normalizeValueKind(kind, loader)
    }

private fun normalizeResultKind(
    kind: Kind.Result,
    loader: ClassLoader?,
): Kind.Result =
    when (kind) {
        Kind.UnitT, Kind.Blob -> kind
        is Kind.HandleT ->
            throw IllegalArgumentException(
                "Path A native workers do not support @PortalHandle return types ('${kind.typeName.binaryName}')",
            )
        is Kind.Value -> normalizeValueKind(kind, loader)
    }

private fun normalizeValueKind(
    kind: Kind.Value,
    loader: ClassLoader?,
): Kind.Value =
    when (kind) {
        is Kind.RecordT -> normalizeRecordKind(kind, loader)
        is Kind.SealedT ->
            Kind.SealedT(
                kind.typeName,
                kind.subtypes.map { sub -> Kind.Subtype(sub.tag, normalizeValueKind(sub.kind, loader)) },
            )
        is Kind.NullableT -> Kind.NullableT(normalizeValueKind(kind.element, loader))
        is Kind.OptionalT -> Kind.OptionalT(normalizeValueKind(kind.element, loader))
        is Kind.ListT -> Kind.ListT(normalizeValueKind(kind.element, loader))
        is Kind.SetT -> Kind.SetT(normalizeValueKind(kind.element, loader))
        is Kind.MapT -> Kind.MapT(normalizeValueKind(kind.key, loader), normalizeValueKind(kind.value, loader))
        is Kind.AdaptedT ->
            throw IllegalArgumentException(
                "Path A native workers do not support PortalTypeAdapter '${kind.adapterId}'",
            )
        Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
        Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
        Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
        Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
        Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
        Kind.UriT, Kind.BigIntegerT,
        Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
        is Kind.EmptyObjectT, is Kind.EnumT,
        -> kind
    }

private fun normalizeRecordKind(
    record: Kind.RecordT,
    loader: ClassLoader?,
): Kind.RecordT {
    val recordClass = Class.forName(record.typeName.binaryName, false, loader)
    validateRecordConstructorThrows(recordClass)
    val normalizedComponents =
        record.components.map { comp ->
            val normalizedKind = normalizeValueKind(comp.kind, loader)
            val normalizedReader =
                if (recordClass.isRecord && comp.reader is Kind.Reader.KotlinProperty) {
                    Kind.Reader.Method(comp.reader.name)
                } else {
                    comp.reader
                }
            Kind.Component(comp.name, normalizedKind, normalizedReader, comp.genericType)
        }
    return Kind.RecordT(record.typeName, java.util.List.copyOf(normalizedComponents))
}

private fun validateRecordConstructorThrows(recordClass: Class<*>) {
    val ctor =
        if (recordClass.isRecord) {
            SharedBoundaryTypes.findRecordCanonicalConstructor(recordClass)
        } else {
            recordClass.constructors.singleOrNull { Modifier.isPublic(it.modifiers) && it.parameterCount > 0 }
        }
            ?: return
    for (thrown in ctor.exceptionTypes) {
        require(!isCheckedException(thrown)) {
            "portal boundary DTO ${recordClass.name} constructor must not declare checked exception ${thrown.name}"
        }
    }
}

private fun isCheckedException(type: Class<*>): Boolean = !RuntimeException::class.java.isAssignableFrom(type) && !Error::class.java.isAssignableFrom(type)
