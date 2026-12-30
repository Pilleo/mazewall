@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen stub/dispatcher emitter consumes java.lang.reflect Method/Type contract metadata.

package io.mazewall.portal.codegen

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
import io.mazewall.portal.spi.PortalGeneratedNames
import io.mazewall.portal.spi.schema.BoundaryTypes
import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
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

@OptIn(DelicateKotlinPoetApi::class)
internal object PortalStubGenerator {
    private val portalWireBroker = ClassName("io.mazewall.portal.wire", "PortalWireBroker")
    private val replyBudgetProfile = ClassName("io.mazewall.portal.wire", "ReplyBudgetProfile")
    private val portalMethod = ClassName("io.mazewall.portal.wire", "PortalMethod")
    private val generatedPortalMethod = portalMethod.nestedClass("Generated")
    private val portalCodec = ClassName("io.mazewall.portal.wire", "PortalCodec")
    private val capability = ClassName("io.mazewall.portal", "Capability")
    private val readFd = capability.nestedClass("ReadFd")
    private val codecReader = portalCodec.nestedClass("Reader")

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
        io.mazewall.portal.spi.schema.PortalWireSchema
        .methodId(service, method)

    private fun hostStub(
        schema: PortalServiceSchema,
        schemaId: String,
    ): FileSpec {
        val service = schema.service
        val stubName = PortalGeneratedNames.stubBinaryName(service).substringAfterLast('.')
        val companionClass = ClassName(service.packageName, stubName).nestedClass("Companion")
        val memberNames = NameAllocator()
        val brokerTag = Any()
        val brokerName = memberNames.newName("broker", brokerTag)
        val constants = constantNames(schema.methods)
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
        schema.methods.forEach { method ->
            companion.addProperty(methodIdProperty(constants.getValue(method.method), method.id))
            type.addFunction(hostMethod(schema.service, method, brokerName, constants.getValue(method.method), companionClass))
            if (method.request.parameters.none { it.kind is Kind.InputSnapshot || it.kind is Kind.Blob } && method.reply.kind !is Kind.Blob) {
                val operationName = constants.getValue(method.method).removeSuffix("_METHOD_ID") + "_OPERATION"
                companion.addProperty(PortalOperationGenerator.property(schema.service, method, operationName, schemaId, type))
            }
        }
        type.addType(companion.build())
        return FileSpec.builder(service.packageName, stubName).addType(type.build()).build()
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
        val parameterNames =
            method.request.parameters.associateWith { parameter -> names.newName(parameter.sourceName, parameter) }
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
        )
        return spec.build()
    }

    private fun addHostInvocationBody(
        spec: FunSpec.Builder,
        invocationHeader: CodeBlock,
        method: PortalMethodSchema,
        kotlinTypes: MethodKotlinTypes,
        names: NameAllocator,
        resultName: String,
        readerName: String,
        decodedName: String,
        returnContext: String,
    ) {
        when (val kind = method.reply.kind) {
            Kind.UnitT -> {
                val block =
                    CodeBlock
                        .builder()
                        .add(invocationHeader)
                        .indent()
                        .addStatement("%T(%N, %S).requireExhausted()", codecReader, resultName, returnContext)
                        .unindent()
                        .add("}\n")
                        .build()
                spec.addCode(block)
            }
            Kind.Blob -> error("outbound PortalBlob uses invokeOutboundBlob")
            is Kind.HandleT -> error("@PortalHandle codegen is not enabled yet")
            is Kind.Value ->
                if (PortalCodecEmitter.containsRecord(kind)) {
                    val returnTypeName = typeName(method.reply.type, kotlinTypes.returnType, kotlinTypes.bindings)
                        .copy(nullable = method.reply.nullable)
                    val buildLambdaType = LambdaTypeName.get(returnType = returnTypeName)
                    val block =
                        CodeBlock
                            .builder()
                            .add("return %L", invocationHeader)
                            .indent()
                            .addStatement("val %N = %T(%N, %S)", readerName, codecReader, resultName, returnContext)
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
                            .addStatement("%N", decodedName)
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
                            .addStatement("val %N = %T(%N, %S)", readerName, codecReader, resultName, returnContext)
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

    private fun dispatcher(
        schema: PortalServiceSchema,
        schemaId: String,
    ): FileSpec {
        val service = schema.service
        val name = PortalGeneratedNames.dispatcherBinaryName(service).substringAfterLast('.')
        val constants = constantNames(schema.methods)
        val outerNames = NameAllocator()
        val implName = outerNames.newName("impl", DispatcherOuter.Impl)
        val methodName = outerNames.newName("method", DispatcherOuter.Method)
        val payloadName = outerNames.newName("payload", DispatcherOuter.Payload)
        val grantedName = outerNames.newName("granted", DispatcherOuter.Granted)
        val handle =
            FunSpec
                .builder("handle")
                .addModifiers(KModifier.PUBLIC)
                .addParameter(implName, service.asClassName())
                .addParameter(methodName, generatedPortalMethod)
                .addParameter(payloadName, ByteArray::class)
                .addParameter(grantedName, LIST.parameterizedBy(readFd))
                .returns(ByteArray::class)
                .beginControlFlow("when (%N.wire)", methodName)

        schema.methods.forEach { method ->
            addDispatcherMethodBranch(
                handle = handle,
                service = service,
                method = method,
                constantName = constants.getValue(method.method),
                outerNames = outerNames,
                implName = implName,
                payloadName = payloadName,
                grantedName = grantedName,
            )
        }
        handle.addStatement("else -> error(%P)", "unknown generated portal method \${$methodName.wire}")
        handle.endControlFlow()

        val methodIds = schema.methods.map { CodeBlock.of("%N", constants.getValue(it.method)) }.joinToCode()
        val idsProperty =
            PropertySpec
                .builder("METHOD_IDS", IntArray::class, KModifier.PUBLIC)
                .initializer("intArrayOf(%L)", methodIds)
                .build()
        val type =
            TypeSpec
                .objectBuilder(name)
                .addModifiers(KModifier.PUBLIC)
                .addSchemaIdentity(schemaId, hasBlob = schema.hasBlobParameters)
                .apply {
                    schema.methods.forEach { addProperty(methodIdProperty(constants.getValue(it.method), it.id, visibility = KModifier.PUBLIC)) }
                }.addProperty(idsProperty)
                .addFunction(handle.build())
                .build()
        return FileSpec.builder(service.packageName, name).addType(type).build()
    }

    private fun addDispatcherMethodBranch(
        handle: FunSpec.Builder,
        service: Class<*>,
        method: PortalMethodSchema,
        constantName: String,
        outerNames: NameAllocator,
        implName: String,
        payloadName: String,
        grantedName: String,
    ) {
        val kotlinTypes = resolveMethodKotlinTypes(service, method.method)
        val names = outerNames.copy()
        val argumentNames = method.request.parameters.associateWith { names.newName(it.sourceName, it) }
        val readerName = names.newName("reader", DispatcherLocal.Reader)
        val returnName = names.newName("ret", DispatcherLocal.Return)
        val methodContext = "${service.name}.${method.method.name}"
        var descriptorIndex = 0
        handle.beginControlFlow("%N ->", constantName)
        emitDispatcherReaderInit(handle, method, readerName, payloadName, grantedName, methodContext)
        val reader = CodeBlock.of("%N", readerName)
        val arguments = method.request.parameters
            .mapIndexed { index, parameter ->
            val argumentName = argumentNames.getValue(parameter)
            when (val kind = parameter.kind) {
                Kind.ReadFd -> {
                    handle.addComment("Capability slot %L: %N", descriptorIndex, argumentName)
                    handle.addStatement("val %N = %N[%L]", argumentName, grantedName, descriptorIndex++)
                    CodeBlock.of("%N", argumentName)
                }
                is Kind.CallbackT -> error("@PortalCallback codegen is not enabled yet")
                Kind.Blob, is Kind.InputSnapshot, is Kind.Value ->
                    if (PortalCodecEmitter.containsRecord(kind)) {
                        val decode = PortalCodecEmitter.decodeDeferred(
                            kind,
                            reader,
                            parameter.nullable,
                            kotlinTypes.parameters.getOrNull(index),
                            kotlinTypes.bindings,
                            names,
                        )
                        handle.addStatement("val %N = %N.inContext(%S) { %L }", argumentName, readerName, parameter.sourceName, decode)
                        CodeBlock.of("%N()", argumentName)
                    } else {
                        val decode = PortalCodecEmitter.decode(kind, reader, parameter.nullable, kotlinTypes.parameters.getOrNull(index), kotlinTypes.bindings)
                        handle.addStatement("val %N = %N.inContext(%S) { %L }", argumentName, readerName, parameter.sourceName, decode)
                        CodeBlock.of("%N", argumentName)
                    }
            }
        }.joinToCode()
        val outboundSlotName =
            if (method.reply.kind is Kind.Blob) {
                names.newName("outboundSlot", DispatcherLocal.OutboundSlot).also { slotName ->
                    handle.addStatement(
                        "val %N = %N.%M()",
                        slotName,
                        readerName,
                        com.squareup.kotlinpoet.MemberName("io.mazewall.portal.wire", "consumeOutboundBlobSlot"),
                    )
                }
            } else {
                null
            }
        handle.addStatement("%N.requireExhausted()", readerName)
        emitDispatcherReply(
            handle = handle,
            method = method,
            returnTypeName = typeName(method.reply.type, kotlinTypes.returnType, kotlinTypes.bindings).copy(nullable = method.reply.nullable),
            implName = implName,
            arguments = arguments,
            returnName = returnName,
            outboundSlotName = outboundSlotName,
            names = names,
        )
        if (method.hasAuxiliaryDescriptors) {
            handle.nextControlFlow("finally")
            handle.addStatement(
                "%N.%M()",
                readerName,
                com.squareup.kotlinpoet.MemberName("io.mazewall.portal.wire", "closeAuxiliaryBlobs"),
            )
            handle.endControlFlow()
        }
        handle.endControlFlow()
    }

    private fun emitDispatcherReaderInit(
        handle: FunSpec.Builder,
        method: PortalMethodSchema,
        readerName: String,
        payloadName: String,
        grantedName: String,
        methodContext: String,
    ) {
        if (method.hasAuxiliaryDescriptors) {
            handle.addStatement(
                "%T.requireMinCapabilityCount(%N.size, %L, %S)",
                portalCodec,
                grantedName,
                method.request.capabilityCount,
                methodContext,
            )
            handle.addStatement(
                "val %N = %T(%N, %S).%M(%N, %L)",
                readerName,
                codecReader,
                payloadName,
                methodContext,
                com.squareup.kotlinpoet.MemberName("io.mazewall.portal.wire", "withAuxiliaryDescriptors"),
                grantedName,
                method.request.capabilityCount,
            )
            handle.beginControlFlow("try")
        } else {
            handle.addStatement(
                "%T.requireCapabilityCount(%N.size, %L, %S)",
                portalCodec,
                grantedName,
                method.request.capabilityCount,
                methodContext,
            )
            handle.addStatement("val %N = %T(%N, %S)", readerName, codecReader, payloadName, methodContext)
        }
    }

    private fun constantNames(methods: List<PortalMethodSchema>): Map<Method, String> {
        val allocator = NameAllocator()
        return methods.associate { schema ->
            schema.method to allocator.newName(schema.method.name.uppercase(Locale.ROOT) + "_METHOD_ID", schema.method)
        }
    }

    private fun methodIdProperty(
        name: String,
        id: Int,
        visibility: KModifier = KModifier.PRIVATE,
    ): PropertySpec = PropertySpec.builder(name, Int::class, visibility, KModifier.CONST).initializer("%L", id).build()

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
                            .addMember("%T::class", ClassName("io.mazewall.platform.lifecycle", "MazewallInternal"))
                            .build(),
                    )
                    return RECONSTRUCTED
                }
                return if (hasEncodedParameters) ENCODED else VALIDATED
            }
        }
    }
}

private enum class HostLocal { Result, Reader, Decoded, Writer }

private enum class DispatcherOuter { Impl, Method, Payload, Granted }

private enum class DispatcherLocal { Reader, Return, Writer, OutboundSlot }

private fun appendEncodeLambda(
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
        invocation.addStatement(
            "%N.%M(%L)",
            writerName,
            com.squareup.kotlinpoet.MemberName("io.mazewall.portal.wire", "reserveBlobSlots"),
            method.request.blobCount,
        )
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

private fun emitDispatcherReply(
    handle: FunSpec.Builder,
    method: PortalMethodSchema,
    returnTypeName: TypeName,
    implName: String,
    arguments: CodeBlock,
    returnName: String,
    outboundSlotName: String?,
    names: NameAllocator,
) {
    val requestWriter = ClassName("io.mazewall.portal.wire", "PortalRequestWriter")
    when (val replyKind = method.reply.kind) {
        Kind.UnitT -> {
            handle.addStatement("%N.%N(%L)", implName, method.method.name, arguments)
            handle.addStatement("return ByteArray(0)")
        }
        Kind.Blob -> {
            handle.addStatement(
                "val %N: %T = %N.%N(%L)",
                returnName,
                returnTypeName,
                implName,
                method.method.name,
                arguments,
            )
            handle.addStatement(
                "return %M(%N, %N)",
                com.squareup.kotlinpoet.MemberName("io.mazewall.portal.wire", "encodeOutboundBlob"),
                checkNotNull(outboundSlotName),
                returnName,
            )
        }
        is Kind.HandleT -> error("@PortalHandle codegen is not enabled yet")
        is Kind.Value -> {
            val replyWriterName = names.newName("writer", DispatcherLocal.Writer)
            handle.addStatement(
                "val %N: %T = %N.%N(%L)",
                returnName,
                returnTypeName,
                implName,
                method.method.name,
                arguments,
            )
            handle.addStatement("val %N = %T.forReply()", replyWriterName, requestWriter)
            handle.addCode(
                PortalCodecEmitter.writeEncoded(
                    kind = replyKind,
                    writer = CodeBlock.of("%N", replyWriterName),
                    expression = CodeBlock.of("%N", returnName),
                    nullable = method.reply.nullable,
                    names = names,
                    isLocalVariable = true,
                ),
            )
            handle.addStatement("return %N.toByteArray()", replyWriterName)
        }
    }
}

private fun TypeSpec.Builder.addSchemaIdentity(
    schemaId: String,
    hasBlob: Boolean = false,
): TypeSpec.Builder =
    addAnnotation(
        AnnotationSpec
            .builder(ClassName("kotlin", "OptIn"))
            .addMember("%T::class", ClassName("io.mazewall.platform.lifecycle", "MazewallInternal"))
            .apply {
                if (hasBlob) {
                    addMember("%T::class", ClassName("io.mazewall.enforcer.api", "MazewallExperimental"))
                }
            }.build(),
    ).addAnnotation(
        AnnotationSpec
            .builder(ClassName("io.mazewall.portal.wire", "PortalGeneratedContract"))
            .addMember("%S", schemaId)
            .build(),
    )
