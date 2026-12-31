@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen stub/dispatcher emitter consumes java.lang.reflect Method/Type contract metadata.

package dev.mazewall.portal.codegen

import com.squareup.kotlinpoet.AnnotationSpec
import com.squareup.kotlinpoet.ClassName
import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.DelicateKotlinPoetApi
import com.squareup.kotlinpoet.FileSpec
import com.squareup.kotlinpoet.FunSpec
import com.squareup.kotlinpoet.KModifier
import com.squareup.kotlinpoet.LIST
import com.squareup.kotlinpoet.LambdaTypeName
import com.squareup.kotlinpoet.MAP
import com.squareup.kotlinpoet.MUTABLE_LIST
import com.squareup.kotlinpoet.MUTABLE_MAP
import com.squareup.kotlinpoet.MUTABLE_SET
import com.squareup.kotlinpoet.MemberName
import com.squareup.kotlinpoet.NameAllocator
import com.squareup.kotlinpoet.ParameterSpec
import com.squareup.kotlinpoet.ParameterizedTypeName.Companion.parameterizedBy
import com.squareup.kotlinpoet.PropertySpec
import com.squareup.kotlinpoet.SET
import com.squareup.kotlinpoet.TypeName
import com.squareup.kotlinpoet.TypeSpec
import com.squareup.kotlinpoet.UNIT
import com.squareup.kotlinpoet.asClassName
import com.squareup.kotlinpoet.asTypeName
import dev.mazewall.portal.spi.PortalGeneratedNames
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import java.io.File
import java.lang.reflect.Method
import java.lang.reflect.ParameterizedType
import java.lang.reflect.Type
import java.util.Locale
import kotlin.reflect.KClass
import kotlin.reflect.KParameter
import kotlin.reflect.KType
import kotlin.reflect.KTypeParameter
import kotlin.reflect.jvm.kotlinFunction

internal data class PortalGeneratedSources(
    val hostStub: FileSpec,
    val workerDispatcher: FileSpec,
)

internal data class PortalConstantNames(
    val rootMethods: Map<Method, String>,
    val handleTypes: Map<Class<*>, String>,
    val handleMethods: Map<Pair<Class<*>, Method>, String>,
)

@OptIn(DelicateKotlinPoetApi::class)
internal object PortalStubGenerator {
    private val portalWireBroker = ClassName("dev.mazewall.portal.wire", "PortalWireBroker")
    private val replyBudgetProfile = ClassName("dev.mazewall.portal.wire", "ReplyBudgetProfile")
    private val portalMethod = ClassName("dev.mazewall.portal.wire", "PortalMethod")
    private val generatedPortalMethod = portalMethod.nestedClass("Generated")
    private val capability = ClassName("dev.mazewall.portal", "Capability")
    private val readFd = capability.nestedClass("ReadFd")
    private val callbackSink = ClassName("dev.mazewall.portal.wire", "PortalWorkerCallbackSink")

    fun generate(service: Class<*>): List<FileSpec> {
        val sources = generate(ResolvedPortalContract.compile(service))
        return listOf(sources.hostStub, sources.workerDispatcher)
    }

    fun generate(schema: PortalServiceSchema): PortalGeneratedSources {
        val schemaId = PortalWireSchema.fingerprint(schema)
        return PortalGeneratedSources(hostStub(schema, schemaId), dispatcher(schema, schemaId))
    }

    fun write(
        service: Class<*>,
        stubDir: File,
        dispatcherDir: File,
    ) {
        val sources = generate(ResolvedPortalContract.compile(service))
        sources.hostStub.writeTo(stubDir)
        sources.workerDispatcher.writeTo(dispatcherDir)
    }

    fun methodId(
        service: Class<*>,
        method: Method,
    ): Int =
        dev.mazewall.portal.spi.schema.PortalWireSchema
            .methodId(service, method)

    private fun hostStub(
        schema: PortalServiceSchema,
        schemaId: String,
    ): FileSpec {
        val service = schema.service
        val stubName = PortalGeneratedNames.stubBinaryName(service).substringAfterLast('.')
        val companionClass = ClassName(service.packageName, stubName).nestedClass("Companion")
        val memberNames = NameAllocator()
        val brokerName = memberNames.newName("broker", Any())
        val constants = allocateConstantNames(schema)
        val handleStubNames = PortalHandleStubGenerator.allocateHandleStubNames(schema, memberNames)
        val type =
            TypeSpec
                .classBuilder(stubName)
                .addModifiers(KModifier.PUBLIC)
                .addSuperinterface(service.asClassName())
                .primaryConstructor(
                    FunSpec.constructorBuilder().addParameter(ParameterSpec.builder(brokerName, portalWireBroker).build()).build(),
                ).addProperty(
                    PropertySpec
                        .builder(brokerName, portalWireBroker)
                        .initializer("%N", brokerName)
                        .addModifiers(KModifier.PRIVATE)
                        .build(),
                )
        val companion = TypeSpec.companionObjectBuilder()
        PortalOperationGenerator.addGrantRoots(schema, companion)
        val _ = type.addSchemaIdentity(schemaId, hasBlob = schema.hasBlobParameters)
        emitHostRootMembers(schema, schemaId, type, companion, brokerName, constants, handleStubNames, companionClass, memberNames)
        emitHostHandleMembers(schema, type, companion, constants, handleStubNames, companionClass)
        type.addType(companion.build())
        return FileSpec.builder(service.packageName, stubName).addType(type.build()).build()
    }

    private fun emitHostRootMembers(
        schema: PortalServiceSchema,
        schemaId: String,
        type: TypeSpec.Builder,
        companion: TypeSpec.Builder,
        brokerName: String,
        constants: PortalConstantNames,
        handleStubNames: Map<Class<*>, String>,
        companionClass: ClassName,
        memberNames: NameAllocator,
    ) {
        schema.methods.forEach { method ->
            val constantName = constants.rootMethods.getValue(method.method)
            companion.addProperty(methodIdProperty(constantName, method.id))
            if (method.reply.kind is Kind.HandleT) {
                val handleClass = method.reply.type as Class<*>
                type.addFunction(
                    PortalHandleStubGenerator.emitHandleOpenHostMethod(
                        service = schema.service,
                        method = method,
                        brokerName = brokerName,
                        constantName = constantName,
                        handleTypeConstant = constants.handleTypes.getValue(handleClass),
                        handleStubName = handleStubNames.getValue(handleClass),
                        companionClass = companionClass,
                    ),
                )
            } else if (method.hasCallbacks) {
                val helperName = memberNames.newName("callbackSpec_${constantName.lowercase(Locale.ROOT)}", method)
                val (overrideFn, helperFn) =
                    PortalCallbackCodegenEmitter.emitHostCallbackMethod(
                        service = schema.service,
                        method = method,
                        brokerName = brokerName,
                        constantName = constantName,
                        specHelperName = helperName,
                        companionClass = companionClass,
                    )
                type.addFunction(overrideFn)
                type.addFunction(helperFn)
            } else {
                type.addFunction(hostMethod(schema.service, method, brokerName, constantName, companionClass))
            }
            if (PortalOperationGenerator.supportsOperation(method)) {
                val operationName = constantName.removeSuffix("_METHOD_ID") + "_OPERATION"
                companion.addProperty(PortalOperationGenerator.property(schema.service, method, operationName, schemaId, type))
            }
        }
    }

    private fun emitHostHandleMembers(
        schema: PortalServiceSchema,
        type: TypeSpec.Builder,
        companion: TypeSpec.Builder,
        constants: PortalConstantNames,
        handleStubNames: Map<Class<*>, String>,
        companionClass: ClassName,
    ) {
        schema.handles.forEach { handle ->
            companion.addProperty(methodIdProperty(constants.handleTypes.getValue(handle.handleClass), handle.handleTypeId))
            handle.methods.forEach { handleMethod ->
                companion.addProperty(methodIdProperty(constants.handleMethods.getValue(handle.handleClass to handleMethod.method), handleMethod.id))
            }
            type.addType(
                PortalHandleStubGenerator.emitHandleStubClass(
                    handle = handle,
                    stubClassName = handleStubNames.getValue(handle.handleClass),
                    handleMethodConstants = constants.handleMethods,
                    companionClass = companionClass,
                ),
            )
        }
    }

    private fun hostMethod(
        service: Class<*>,
        method: PortalMethodSchema,
        brokerName: String,
        constantName: String,
        companionClass: ClassName,
    ): FunSpec {
        val kotlinTypes = resolveMethodKotlinTypes(service, method.method)
        val names = NameAllocator()
        val parameterNames = method.request.parameters.associateWith { parameter -> names.newName(parameter.sourceName, parameter) }
        val resultName = names.newName("result", HostLocal.Result)
        val readerName = names.newName("reader", HostLocal.Reader)
        val decodedName = names.newName("decoded", HostLocal.Decoded)
        val returnContext = "${service.name}.${method.method.name}.return"
        val spec =
            FunSpec
                .builder(method.method.name)
                .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                .returns(typeName(method.reply.type, kotlinTypes.returnType, kotlinTypes.bindings).copy(nullable = method.reply.nullable))
        method.request.parameters.forEachIndexed { index, parameter ->
            spec.addParameter(
                parameterNames.getValue(parameter),
                typeName(parameter.type, kotlinTypes.parameters.getOrNull(index), kotlinTypes.bindings).copy(nullable = parameter.nullable),
            )
        }

        val encodedParameters = method.request.parameters.filterNot { it.kind is Kind.ReadFd }
        val granted =
            method.request.parameters
                .filter { it.kind is Kind.ReadFd }
                .map { CodeBlock.of("%N", parameterNames.getValue(it)) }
        val invocation = CodeBlock.builder()
        if (method.reply.kind is Kind.Blob) {
            invocation.add("return this.%N.invokeOutboundBlob(%T.Generated(%T.%N)", brokerName, portalMethod, companionClass, constantName)
            granted.forEach { invocation.add(", %L", it) }
            appendEncodeLambda(invocation, method, encodedParameters, parameterNames, names)
            invocation.add(")\n")
            spec.addCode(invocation.build())
            return spec.build()
        }
        val entry = HostEntryPoint.select(spec, reconstruct = PortalCodecEmitter.containsRecord(method.reply.kind), hasEncodedParameters = encodedParameters.isNotEmpty())
        invocation.add("this.%N.%L(%T.Generated(%T.%N)", brokerName, entry.methodName, portalMethod, companionClass, constantName)
        if (entry == HostEntryPoint.VALIDATED) invocation.add(", ByteArray(0)")
        granted.forEach { invocation.add(", %L", it) }
        if (entry != HostEntryPoint.RECONSTRUCTED) {
            val profile = BoundaryTypes.replyBudgetProfileFor(method.reply.kind)
            invocation.add(", replyProfile = %T.%L", replyBudgetProfile, profile.name)
        }
        appendEncodeLambda(invocation, method, encodedParameters, parameterNames, names)
        val invocationHeader = invocation.add(") { %N ->\n", resultName).build()
        addHostInvocationBody(
            spec = spec,
            invocationHeader = invocationHeader,
            method = method,
            kotlinTypes = kotlinTypes,
            names = names,
            resultName = resultName,
            readerName = readerName,
            decodedName = decodedName,
            returnContext = returnContext,
            materializeDeferred = false,
        )
        return spec.build()
    }

    private fun dispatcher(
        schema: PortalServiceSchema,
        schemaId: String,
    ): FileSpec {
        val service = schema.service
        val name = PortalGeneratedNames.dispatcherBinaryName(service).substringAfterLast('.')
        val constants = allocateConstantNames(schema)
        val callbackProxyNames = PortalCallbackCodegenEmitter.allocateCallbackProxyNames(schema)
        val outerNames = NameAllocator()
        val implName = outerNames.newName("impl", DispatcherOuter.Impl)
        val methodName = outerNames.newName("method", DispatcherOuter.Method)
        val payloadName = outerNames.newName("payload", DispatcherOuter.Payload)
        val grantedName = outerNames.newName("granted", DispatcherOuter.Granted)
        val callbackSinkName = if (schema.hasCallbacks) outerNames.newName("callbackSink", DispatcherOuter.CallbackSink) else null
        val handle =
            FunSpec
                .builder("handle")
                .addModifiers(KModifier.PUBLIC)
                .addParameter(implName, service.asClassName())
                .addParameter(methodName, generatedPortalMethod)
                .addParameter(payloadName, ByteArray::class)
                .addParameter(grantedName, LIST.parameterizedBy(readFd))
                .apply {
                    if (callbackSinkName != null) {
                        addParameter(callbackSinkName, callbackSink.copy(nullable = true))
                    }
                }.returns(ByteArray::class)
                .beginControlFlow("when (%N.wire)", methodName)

        schema.methods.forEach { method ->
            addDispatcherMethodBranch(
                DispatcherBranchContext(
                    handle = handle,
                    service = service,
                    method = method,
                    constantName = constants.rootMethods.getValue(method.method),
                    handleTypeConstant = (method.reply.kind as? Kind.HandleT)?.let { constants.handleTypes.getValue(method.reply.type as Class<*>) },
                    outerNames = outerNames,
                    implName = implName,
                    payloadName = payloadName,
                    grantedName = grantedName,
                    callbackSinkName = callbackSinkName,
                    callbackProxyNames = callbackProxyNames,
                ),
            )
        }
        schema.handles.forEach { handleSchema ->
            val handleTypeConstant = constants.handleTypes.getValue(handleSchema.handleClass)
            handleSchema.methods.forEach { handleMethod ->
                PortalHandleStubGenerator.emitHandleDispatcherBranch(
                    HandleDispatcherBranchContext(
                        handleBuilder = handle,
                        handle = handleSchema,
                        method = handleMethod,
                        handleTypeConstant = handleTypeConstant,
                        methodConstant = constants.handleMethods.getValue(handleSchema.handleClass to handleMethod.method),
                        outerNames = outerNames,
                        payloadName = payloadName,
                        grantedName = grantedName,
                    ),
                )
            }
        }
        handle.addStatement("else -> error(%P)", "unknown generated portal method \${$methodName.wire}")
        handle.endControlFlow()

        val type =
            buildDispatcherType(
                schema = schema,
                schemaId = schemaId,
                name = name,
                constants = constants,
                handleFun = handle.build(),
                implName = implName,
                methodName = methodName,
                payloadName = payloadName,
                grantedName = grantedName,
                callbackProxyNames = callbackProxyNames,
            )
        return FileSpec.builder(service.packageName, name).addType(type).build()
    }

    private fun buildDispatcherType(
        schema: PortalServiceSchema,
        schemaId: String,
        name: String,
        constants: PortalConstantNames,
        handleFun: FunSpec,
        implName: String,
        methodName: String,
        payloadName: String,
        grantedName: String,
        callbackProxyNames: Map<Class<*>, String>,
    ): TypeSpec {
        val allMethodConstants =
            schema.methods.map { CodeBlock.of("%N", constants.rootMethods.getValue(it.method)) } +
                schema.handles.flatMap { h -> h.methods.map { CodeBlock.of("%N", constants.handleMethods.getValue(h.handleClass to it.method)) } }
        val builder =
            TypeSpec
                .objectBuilder(name)
                .addModifiers(KModifier.PUBLIC)
                .addSchemaIdentity(schemaId, hasBlob = schema.hasBlobParameters)
        schema.methods.forEach {
            builder.addProperty(methodIdProperty(constants.rootMethods.getValue(it.method), it.id, visibility = KModifier.PUBLIC))
        }
        schema.handles.forEach { h ->
            builder.addProperty(methodIdProperty(constants.handleTypes.getValue(h.handleClass), h.handleTypeId, visibility = KModifier.PUBLIC))
            h.methods.forEach { hm ->
                builder.addProperty(methodIdProperty(constants.handleMethods.getValue(h.handleClass to hm.method), hm.id, visibility = KModifier.PUBLIC))
            }
        }
        builder.addProperty(
            PropertySpec
                .builder("METHOD_IDS", IntArray::class, KModifier.PUBLIC)
                .initializer("intArrayOf(%L)", allMethodConstants.joinToCode())
                .build(),
        )
        if (schema.hasCallbacks) {
            val callbackConstants =
                schema.methods
                    .filter { it.hasCallbacks }
                    .map { CodeBlock.of("%N", constants.rootMethods.getValue(it.method)) }
                    .joinToCode()
            builder.addProperty(
                PropertySpec
                    .builder("CALLBACK_METHOD_IDS", IntArray::class, KModifier.PUBLIC)
                    .initializer("intArrayOf(%L)", callbackConstants)
                    .build(),
            )
        }
        builder.addFunction(handleFun)
        if (schema.hasCallbacks) {
            builder.addFunction(
                FunSpec
                    .builder("handle")
                    .addModifiers(KModifier.PUBLIC)
                    .addParameter(implName, schema.service.asClassName())
                    .addParameter(methodName, generatedPortalMethod)
                    .addParameter(payloadName, ByteArray::class)
                    .addParameter(grantedName, LIST.parameterizedBy(readFd))
                    .returns(ByteArray::class)
                    .addStatement("return handle(%N, %N, %N, %N, null)", implName, methodName, payloadName, grantedName)
                    .build(),
            )
            PortalCallbackCodegenEmitter.emitWorkerCallbackProxies(schema, callbackProxyNames).forEach(builder::addType)
        }
        return builder.build()
    }

    internal fun typeName(
        type: Type,
        kotlinType: KType? = null,
        bindings: Map<KTypeParameter, KType> = emptyMap(),
    ): TypeName {
        val resolvedKotlinType = PortalCodecEmitter.resolveKotlinType(kotlinType, bindings)
        return when (type) {
            is ParameterizedType -> parameterizedTypeName(type, resolvedKotlinType, bindings)
            else -> scalarTypeName(type)
        }
    }

    private fun parameterizedTypeName(
        type: ParameterizedType,
        kotlinType: KType?,
        bindings: Map<KTypeParameter, KType>,
    ): TypeName {
        val kotlinArguments = kotlinType?.arguments?.map { it.type }
        val renderedArguments =
            type.actualTypeArguments.mapIndexed { index, argument ->
                typeName(argument, kotlinArguments?.getOrNull(index), bindings)
            }
        return when (type.rawType) {
            List::class.java -> {
                val collectionType = if (PortalCodecEmitter.isMutableKotlinCollection(kotlinType, "kotlin.collections.MutableList")) MUTABLE_LIST else LIST
                collectionType.parameterizedBy(renderedArguments)
            }
            Set::class.java -> {
                val collectionType = if (PortalCodecEmitter.isMutableKotlinCollection(kotlinType, "kotlin.collections.MutableSet")) MUTABLE_SET else SET
                collectionType.parameterizedBy(renderedArguments)
            }
            java.util.Optional::class.java -> java.util.Optional::class.asClassName().parameterizedBy(renderedArguments)
            Map::class.java -> {
                val mapType = if (PortalCodecEmitter.isMutableKotlinCollection(kotlinType, "kotlin.collections.MutableMap")) MUTABLE_MAP else MAP
                mapType.parameterizedBy(renderedArguments)
            }
            else -> throw IllegalArgumentException("Unsupported parameterized boundary raw type: ${type.rawType}")
        }
    }

    internal fun resolveMethodKotlinTypes(
        service: Class<*>,
        method: Method,
    ): MethodKotlinTypes {
        val empty = MethodKotlinTypes(List(method.parameterCount) { null }, null, emptyMap())
        val function =
            method.declaringClass
                .takeIf { it.getAnnotation(Metadata::class.java) != null }
                ?.let { method.kotlinFunction }
                ?: return empty
        val valueParameters = function.parameters.filter { it.kind == KParameter.Kind.VALUE }
        val bindings =
            if (service.getAnnotation(Metadata::class.java) != null) {
                findKotlinTypeBindings(service.kotlin, method.declaringClass.kotlin).orEmpty()
            } else {
                emptyMap()
            }
        return MethodKotlinTypes(valueParameters.map { it.type }, function.returnType, bindings)
    }

    private fun findKotlinTypeBindings(
        current: KClass<*>,
        target: KClass<*>,
        inherited: Map<KTypeParameter, KType> = emptyMap(),
    ): Map<KTypeParameter, KType>? {
        if (current == target) return inherited
        return current.supertypes.firstNotNullOfOrNull { supertype ->
            val raw = supertype.classifier as? KClass<*>
            val args = supertype.arguments.mapNotNull { it.type?.let { type -> PortalCodecEmitter.resolveKotlinType(type, inherited) } }
            if (raw != null && raw.typeParameters.size == args.size) {
                val next = inherited + raw.typeParameters.zip(args).toMap()
                if (raw == target) next else findKotlinTypeBindings(raw, target, next)
            } else {
                null
            }
        }
    }

    internal fun scalarTypeName(type: Type): TypeName =
        when (type) {
            Void.TYPE, Void::class.java -> UNIT
            Boolean::class.javaPrimitiveType, Boolean::class.javaObjectType -> Boolean::class.asTypeName()
            Byte::class.javaPrimitiveType, Byte::class.javaObjectType -> Byte::class.asTypeName()
            Short::class.javaPrimitiveType, Short::class.javaObjectType -> Short::class.asTypeName()
            Int::class.javaPrimitiveType, Int::class.javaObjectType -> Int::class.asTypeName()
            Long::class.javaPrimitiveType, Long::class.javaObjectType -> Long::class.asTypeName()
            Float::class.javaPrimitiveType, Float::class.javaObjectType -> Float::class.asTypeName()
            Double::class.javaPrimitiveType, Double::class.javaObjectType -> Double::class.asTypeName()
            Char::class.javaPrimitiveType, Char::class.javaObjectType -> Char::class.asTypeName()
            String::class.java -> String::class.asTypeName()
            ByteArray::class.java -> ByteArray::class.asTypeName()
            is Class<*> -> type.asTypeName()
            else -> throw IllegalArgumentException("Unsupported scalar boundary type: $type")
        }

    internal data class MethodKotlinTypes(
        val parameters: List<KType?>,
        val returnType: KType?,
        val bindings: Map<KTypeParameter, KType>,
    )

    private enum class HostEntryPoint(
        val methodName: String,
    ) {
        ENCODED("invokeEncoded"),
        VALIDATED("invokeValidated"),
        RECONSTRUCTED("invokeReconstructed"),
        ;

        companion object {
            fun select(
                spec: FunSpec.Builder,
                reconstruct: Boolean,
                hasEncodedParameters: Boolean,
            ): HostEntryPoint {
                if (reconstruct) {
                    spec.addAnnotation(
                        AnnotationSpec
                            .builder(ClassName("kotlin", "OptIn"))
                            .addMember("%T::class", ClassName("dev.mazewall.platform.lifecycle", "MazewallInternal"))
                            .build(),
                    )
                    return RECONSTRUCTED
                }
                return if (hasEncodedParameters) ENCODED else VALIDATED
            }
        }
    }
}

internal enum class HostLocal { Result, Reader, Decoded, Writer }

private enum class DispatcherOuter { Impl, Method, Payload, Granted, CallbackSink }

internal enum class DispatcherLocal { Reader, Return, Writer, OutboundSlot, ActiveCallbackSink }

private val stubCodecReaderClass = ClassName("dev.mazewall.portal.wire", "PortalCodec").nestedClass("Reader")

private fun allocateConstantNames(schema: PortalServiceSchema): PortalConstantNames {
    val allocator = NameAllocator()
    val rootMethods =
        schema.methods.associate { methodSchema ->
            methodSchema.method to allocator.newName(methodSchema.method.name.uppercase(Locale.ROOT) + "_METHOD_ID", methodSchema.method)
        }
    val handleTypes = linkedMapOf<Class<*>, String>()
    val handleMethods = linkedMapOf<Pair<Class<*>, Method>, String>()
    schema.handles.forEach { handle ->
        val rawName = handle.handleClass.simpleName.ifBlank { "HANDLE" }
        val prefix = rawName.uppercase(Locale.ROOT)
        handleTypes[handle.handleClass] = allocator.newName("${prefix}_HANDLE_TYPE_ID", handle)
        handle.methods.forEach { handleMethod ->
            val key = handle.handleClass to handleMethod.method
            handleMethods[key] = allocator.newName("${prefix}_${handleMethod.method.name.uppercase(Locale.ROOT)}_METHOD_ID", key)
        }
    }
    return PortalConstantNames(rootMethods, handleTypes, handleMethods)
}

private fun methodIdProperty(
    name: String,
    id: Int,
    visibility: KModifier = KModifier.PRIVATE,
): PropertySpec = PropertySpec.builder(name, Int::class, visibility, KModifier.CONST).initializer("%L", id).build()

internal fun addHostInvocationBody(
    spec: FunSpec.Builder,
    invocationHeader: CodeBlock,
    method: PortalMethodSchema,
    kotlinTypes: PortalStubGenerator.MethodKotlinTypes,
    names: NameAllocator,
    resultName: String,
    readerName: String,
    decodedName: String,
    returnContext: String,
    materializeDeferred: Boolean,
) {
    when (val kind = method.reply.kind) {
        Kind.UnitT -> {
            val block =
                CodeBlock
                    .builder()
                    .add(invocationHeader)
                    .indent()
                    .addStatement("%T(%N, %S).requireExhausted()", stubCodecReaderClass, resultName, returnContext)
                    .unindent()
                    .add("}\n")
                    .build()
            spec.addCode(block)
        }
        Kind.Blob -> error("outbound PortalBlob uses invokeOutboundBlob")
        is Kind.HandleT -> error("@PortalHandle open uses invokeHandleOpen")
        is Kind.Value ->
            if (PortalCodecEmitter.containsRecord(kind)) {
                val returnTypeName =
                    PortalStubGenerator
                        .typeName(method.reply.type, kotlinTypes.returnType, kotlinTypes.bindings)
                        .copy(nullable = method.reply.nullable)
                val buildLambdaType = LambdaTypeName.get(returnType = returnTypeName)
                val finalReturnStmt = if (materializeDeferred) "%N()" else "%N"
                val block =
                    CodeBlock
                        .builder()
                        .add("return %L", invocationHeader)
                        .indent()
                        .addStatement("val %N = %T(%N, %S)", readerName, stubCodecReaderClass, resultName, returnContext)
                        .addStatement(
                            "val %N: %T = %L",
                            decodedName,
                            buildLambdaType,
                            PortalCodecEmitter.decodeDeferred(
                                kind,
                                CodeBlock.of("%N", readerName),
                                method.reply.nullable,
                                kotlinTypes.returnType,
                                kotlinTypes.bindings,
                                names,
                            ),
                        ).addStatement("%N.requireExhausted()", readerName)
                        .addStatement(finalReturnStmt, decodedName)
                        .unindent()
                        .add("}\n")
                        .build()
                spec.addCode(block)
            } else {
                val block =
                    CodeBlock
                        .builder()
                        .add("return %L", invocationHeader)
                        .indent()
                        .addStatement("val %N = %T(%N, %S)", readerName, stubCodecReaderClass, resultName, returnContext)
                        .addStatement(
                            "val %N = %L",
                            decodedName,
                            PortalCodecEmitter.decode(
                                kind,
                                CodeBlock.of("%N", readerName),
                                method.reply.nullable,
                                kotlinTypes.returnType,
                                kotlinTypes.bindings,
                            ),
                        ).addStatement("%N.requireExhausted()", readerName)
                        .addStatement("%N", decodedName)
                        .unindent()
                        .add("}\n")
                        .build()
                spec.addCode(block)
            }
    }
}

internal fun appendEncodeLambda(
    invocation: CodeBlock.Builder,
    method: PortalMethodSchema,
    encodedParameters: List<PortalParameterSchema>,
    parameterNames: Map<PortalParameterSchema, String>,
    names: NameAllocator,
) {
    if (encodedParameters.isEmpty()) return
    val writerName = names.newName("writer", HostLocal.Writer)
    invocation.add(", encode = { %N ->\n", writerName).indent()
    if (method.request.blobCount > 0 && encodedParameters.any { it.kind is Kind.InputSnapshot }) {
        invocation.addStatement("%N.%M(%L)", writerName, MemberName("dev.mazewall.portal.wire", "reserveBlobSlots"), method.request.blobCount)
    }
    encodedParameters.forEach { parameter ->
        invocation.add(
            PortalCodecEmitter.writeEncoded(
                kind = parameter.kind,
                writer = CodeBlock.of("%N", writerName),
                expression = CodeBlock.of("%N", parameterNames.getValue(parameter)),
                nullable = parameter.nullable,
                names = names,
                isLocalVariable = true,
            ),
        )
    }
    invocation.unindent().add("}")
}

private fun TypeSpec.Builder.addSchemaIdentity(
    schemaId: String,
    hasBlob: Boolean = false,
): TypeSpec.Builder =
    addAnnotation(
        AnnotationSpec
            .builder(ClassName("kotlin", "OptIn"))
            .addMember("%T::class", ClassName("dev.mazewall.platform.lifecycle", "MazewallInternal"))
            .apply {
                if (hasBlob) {
                    addMember("%T::class", ClassName("dev.mazewall.enforcer.api", "MazewallExperimental"))
                }
            }.build(),
    ).addAnnotation(
        AnnotationSpec
            .builder(ClassName("dev.mazewall.portal.wire", "PortalGeneratedContract"))
            .addMember("%S", schemaId)
            .build(),
    )
