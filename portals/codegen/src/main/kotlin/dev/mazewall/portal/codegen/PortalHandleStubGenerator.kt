@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen handle stub/dispatcher emitter inspects java.lang.reflect Method/Type contract metadata.

package dev.mazewall.portal.codegen

import com.squareup.kotlinpoet.ClassName
import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.DelicateKotlinPoetApi
import com.squareup.kotlinpoet.FunSpec
import com.squareup.kotlinpoet.KModifier
import com.squareup.kotlinpoet.MemberName
import com.squareup.kotlinpoet.NameAllocator
import com.squareup.kotlinpoet.ParameterSpec
import com.squareup.kotlinpoet.PropertySpec
import com.squareup.kotlinpoet.TypeName
import com.squareup.kotlinpoet.TypeSpec
import com.squareup.kotlinpoet.asClassName
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import java.lang.reflect.Method

@OptIn(DelicateKotlinPoetApi::class)
internal object PortalHandleStubGenerator {
    private val portalWireBroker = ClassName("dev.mazewall.portal.wire", "PortalWireBroker")
    private val replyBudgetProfile = ClassName("dev.mazewall.portal.wire", "ReplyBudgetProfile")
    private val portalMethod = ClassName("dev.mazewall.portal.wire", "PortalMethod")
    private val portalHandlePin = ClassName("dev.mazewall.portal", "PortalHandlePin")
    private val portalHandleProxy = ClassName("dev.mazewall.portal.wire", "PortalHandleProxy")
    private val portalHandleStubFactory = ClassName("dev.mazewall.portal.wire", "PortalHandleStubFactory")
    private val portalHandleTableScope = ClassName("dev.mazewall.portal.wire", "PortalHandleTableScope")
    private val consumeOutboundBlobSlot = com.squareup.kotlinpoet.MemberName("dev.mazewall.portal.wire", "consumeOutboundBlobSlot")
    private val closeAuxiliaryBlobs = com.squareup.kotlinpoet.MemberName("dev.mazewall.portal.wire", "closeAuxiliaryBlobs")

    fun allocateHandleStubNames(
        schema: PortalServiceSchema,
        memberNames: NameAllocator,
    ): Map<Class<*>, String> =
        schema.handles.associate { handle ->
            val baseName = "${handle.handleClass.simpleName.ifBlank { "Handle" }}HandleStub"
            handle.handleClass to memberNames.newName(baseName, handle)
        }

    fun emitHandleOpenHostMethod(
        service: Class<*>,
        method: PortalMethodSchema,
        brokerName: String,
        constantName: String,
        handleTypeConstant: String,
        handleStubName: String,
        companionClass: ClassName,
    ): FunSpec {
        val handleClass = method.reply.type as Class<*>
        val kotlinTypes = PortalStubGenerator.resolveMethodKotlinTypes(service, method.method)
        val names = NameAllocator()
        val parameterNames = method.request.parameters.associateWith { parameter -> names.newName(parameter.sourceName, parameter) }
        val spec =
            FunSpec
                .builder(method.method.name)
                .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                .returns(handleClass.asClassName())
        method.request.parameters.forEachIndexed { index, parameter ->
            spec.addParameter(
                parameterNames.getValue(parameter),
                PortalStubGenerator
                    .typeName(parameter.type, kotlinTypes.parameters.getOrNull(index), kotlinTypes.bindings)
                    .copy(nullable = parameter.nullable),
            )
        }
        val encodedParameters = method.request.parameters.filterNot { it.kind is Kind.ReadFd }
        val granted =
            method.request.parameters
                .filter { it.kind is Kind.ReadFd }
                .map { CodeBlock.of("%N", parameterNames.getValue(it)) }
        val handleBrokerName = names.newName("handleBroker", HandleLocal.Broker)
        val pinName = names.newName("pin", HandleLocal.Pin)
        val invocation = CodeBlock.builder()
        invocation.add(
            "return this.%N.invokeHandleOpen(%T.Generated(%T.%N), %T.%N, %S",
            brokerName,
            portalMethod,
            companionClass,
            constantName,
            companionClass,
            handleTypeConstant,
            handleClass.name,
        )
        granted.forEach { invocation.add(", %L", it) }
        appendEncodeLambda(invocation, method, encodedParameters, parameterNames, names)
        invocation.add(
            ", factory = %T<%T> { %N, %N -> %N(%N, %N) })\n",
            portalHandleStubFactory,
            handleClass.asClassName(),
            handleBrokerName,
            pinName,
            handleStubName,
            handleBrokerName,
            pinName,
        )
        spec.addCode(invocation.build())
        return spec.build()
    }

    fun emitHandleStubClass(
        handle: PortalHandleSchema,
        stubClassName: String,
        handleMethodConstants: Map<Pair<Class<*>, Method>, String>,
        companionClass: ClassName,
    ): TypeSpec {
        val handleClass = handle.handleClass
        val fieldNames = NameAllocator()
        handle.methods.forEach { method -> fieldNames.newName(method.method.name, method) }
        val brokerName = fieldNames.newName("portalBroker", HandleField.Broker)
        val pinName = fieldNames.newName("portalPin", HandleField.Pin)
        val simpleName = handleClass.simpleName.ifBlank { handleClass.name }

        val type =
            TypeSpec
                .classBuilder(stubClassName)
                .addModifiers(KModifier.PRIVATE)
                .addSuperinterface(handleClass.asClassName())
                .addSuperinterface(portalHandleProxy)
                .primaryConstructor(
                    FunSpec
                        .constructorBuilder()
                        .addParameter(ParameterSpec.builder(brokerName, portalWireBroker).build())
                        .addParameter(ParameterSpec.builder(pinName, portalHandlePin).build())
                        .build(),
                ).addProperty(
                    PropertySpec
                        .builder(brokerName, portalWireBroker, KModifier.PRIVATE)
                        .initializer("%N", brokerName)
                        .build(),
                ).addProperty(
                    PropertySpec
                        .builder(pinName, portalHandlePin, KModifier.PRIVATE)
                        .initializer("%N", pinName)
                        .build(),
                ).addFunction(
                    FunSpec
                        .builder("portalHandlePin")
                        .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                        .returns(portalHandlePin)
                        .addStatement("return this.%N", pinName)
                        .build(),
                ).addFunction(
                    FunSpec
                        .builder("close")
                        .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                        .addStatement("this.%N.close()", pinName)
                        .build(),
                ).addFunction(
                    FunSpec
                        .builder("toString")
                        .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                        .returns(String::class)
                        .addStatement("return %T.formatProxyToString(%S, this.%N)", portalHandleTableScope, simpleName, pinName)
                        .build(),
                )

        handle.methods.forEach { method ->
            val constantName = handleMethodConstants.getValue(handleClass to method.method)
            type.addFunction(emitPinnedHostMethod(handleClass, method, brokerName, pinName, constantName, companionClass))
        }
        return type.build()
    }

    private fun emitPinnedHostMethod(
        handleClass: Class<*>,
        method: PortalMethodSchema,
        brokerName: String,
        pinName: String,
        constantName: String,
        companionClass: ClassName,
    ): FunSpec {
        val kotlinTypes = PortalStubGenerator.resolveMethodKotlinTypes(handleClass, method.method)
        val names = NameAllocator()
        val parameterNames = method.request.parameters.associateWith { parameter -> names.newName(parameter.sourceName, parameter) }
        val resultName = names.newName("result", HostLocal.Result)
        val readerName = names.newName("reader", HostLocal.Reader)
        val decodedName = names.newName("decoded", HostLocal.Decoded)
        val returnContext = "${handleClass.name}.${method.method.name}.return"
        val spec =
            FunSpec
                .builder(method.method.name)
                .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                .returns(
                    PortalStubGenerator
                        .typeName(method.reply.type, kotlinTypes.returnType, kotlinTypes.bindings)
                        .copy(nullable = method.reply.nullable),
                )
        method.request.parameters.forEachIndexed { index, parameter ->
            spec.addParameter(
                parameterNames.getValue(parameter),
                PortalStubGenerator
                    .typeName(parameter.type, kotlinTypes.parameters.getOrNull(index), kotlinTypes.bindings)
                    .copy(nullable = parameter.nullable),
            )
        }
        val encodedParameters = method.request.parameters.filterNot { it.kind is Kind.ReadFd }
        val granted =
            method.request.parameters
                .filter { it.kind is Kind.ReadFd }
                .map { CodeBlock.of("%N", parameterNames.getValue(it)) }
        val invocation = CodeBlock.builder()
        if (method.reply.kind is Kind.Blob) {
            invocation.add(
                "return this.%N.invokePinnedOutboundBlob(this.%N, %T.Generated(%T.%N)",
                brokerName,
                pinName,
                portalMethod,
                companionClass,
                constantName,
            )
            granted.forEach { invocation.add(", %L", it) }
            appendEncodeLambda(invocation, method, encodedParameters, parameterNames, names)
            invocation.add(")\n")
            spec.addCode(invocation.build())
            return spec.build()
        }
        val reconstruct = PortalCodecEmitter.containsRecord(method.reply.kind)
        val entryName =
            when {
                reconstruct -> "invokePinnedReconstructed"
                encodedParameters.isNotEmpty() -> "invokePinnedEncoded"
                else -> "invokePinnedValidated"
            }
        invocation.add(
            "this.%N.%L(this.%N, %T.Generated(%T.%N)",
            brokerName,
            entryName,
            pinName,
            portalMethod,
            companionClass,
            constantName,
        )
        granted.forEach { invocation.add(", %L", it) }
        if (!reconstruct) {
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

    fun emitHandleDispatcherBranch(context: HandleDispatcherBranchContext) {
        val handleClass = context.handle.handleClass
        val method = context.method
        val handle = context.handleBuilder
        val kotlinTypes = PortalStubGenerator.resolveMethodKotlinTypes(handleClass, method.method)
        val names = context.outerNames.copy()
        val argumentNames = method.request.parameters.associateWith { names.newName(it.sourceName, it) }
        val readerName = names.newName("reader", DispatcherLocal.Reader)
        val slotIdName = names.newName("slotId", HandleDispatcherLocal.SlotId)
        val targetName = names.newName("target", HandleDispatcherLocal.Target)
        val returnName = names.newName("ret", DispatcherLocal.Return)
        val methodContext = "${handleClass.name}.${method.method.name}"

        handle.beginControlFlow("%N ->", context.methodConstant)
        emitDispatcherReaderInit(handle, method, readerName, context.payloadName, context.grantedName, methodContext)
        handle.addStatement("val %N = %N.int()", slotIdName, readerName)
        handle.addStatement(
            "val %N = %T.lookup(%N, %N, %T::class.java)",
            targetName,
            portalHandleTableScope,
            slotIdName,
            context.handleTypeConstant,
            handleClass.asClassName(),
        )
        val arguments =
            emitDispatcherParameterDecodes(
                handle = handle,
                method = method,
                kotlinTypes = kotlinTypes,
                argumentNames = argumentNames,
                readerName = readerName,
                grantedName = context.grantedName,
                callbackSinkName = null,
                callbackProxyNames = emptyMap(),
                names = names,
            )
        val outboundSlotName =
            if (method.reply.kind is Kind.Blob) {
                names.newName("outboundSlot", DispatcherLocal.OutboundSlot).also { slotName ->
                    handle.addStatement("val %N = %N.%M()", slotName, readerName, consumeOutboundBlobSlot)
                }
            } else {
                null
            }
        handle.addStatement("%N.requireExhausted()", readerName)
        emitDispatcherReply(
            handle = handle,
            method = method,
            returnTypeName =
                PortalStubGenerator
                    .typeName(method.reply.type, kotlinTypes.returnType, kotlinTypes.bindings)
                    .copy(nullable = method.reply.nullable),
            receiverName = targetName,
            arguments = arguments,
            returnName = returnName,
            outboundSlotName = outboundSlotName,
            handleTypeConstant = null,
            names = names,
        )
        if (method.hasAuxiliaryDescriptors) {
            handle.nextControlFlow("finally")
            handle.addStatement("%N.%M()", readerName, closeAuxiliaryBlobs)
            handle.endControlFlow()
        }
        handle.endControlFlow()
    }
}

internal data class HandleDispatcherBranchContext(
    val handleBuilder: FunSpec.Builder,
    val handle: PortalHandleSchema,
    val method: PortalMethodSchema,
    val handleTypeConstant: String,
    val methodConstant: String,
    val outerNames: NameAllocator,
    val payloadName: String,
    val grantedName: String,
)

private enum class HandleLocal { Broker, Pin }

private enum class HandleField { Broker, Pin }

private enum class HandleDispatcherLocal { SlotId, Target }

internal data class DispatcherBranchContext(
    val handle: FunSpec.Builder,
    val service: Class<*>,
    val method: PortalMethodSchema,
    val constantName: String,
    val handleTypeConstant: String?,
    val outerNames: NameAllocator,
    val implName: String,
    val payloadName: String,
    val grantedName: String,
    val callbackSinkName: String?,
    val callbackProxyNames: Map<Class<*>, String>,
)

private val portalCodecClass = ClassName("dev.mazewall.portal.wire", "PortalCodec")
private val codecReaderClass = portalCodecClass.nestedClass("Reader")
private val portalHandleTableScopeClass = ClassName("dev.mazewall.portal.wire", "PortalHandleTableScope")
private val malformedPayloadClass = ClassName("dev.mazewall.portal", "PortalMalformedPayloadException")

internal fun addDispatcherMethodBranch(context: DispatcherBranchContext) {
    val handle = context.handle
    val method = context.method
    val kotlinTypes = PortalStubGenerator.resolveMethodKotlinTypes(context.service, method.method)
    val names = context.outerNames.copy()
    val argumentNames = method.request.parameters.associateWith { names.newName(it.sourceName, it) }
    val readerName = names.newName("reader", DispatcherLocal.Reader)
    val returnName = names.newName("ret", DispatcherLocal.Return)
    val methodContext = "${context.service.name}.${method.method.name}"

    handle.beginControlFlow("%N ->", context.constantName)
    emitDispatcherReaderInit(handle, method, readerName, context.payloadName, context.grantedName, methodContext)
    val activeSinkName =
        if (method.hasCallbacks) {
            val sinkParam = checkNotNull(context.callbackSinkName) { "missing callback sink parameter for $methodContext" }
            names.newName("activeCallbackSink", DispatcherLocal.ActiveCallbackSink).also { activeName ->
                handle.addStatement(
                    "val %N = %N ?: throw %T(%S, null, null)",
                    activeName,
                    sinkParam,
                    malformedPayloadClass,
                    "missing worker callback sink for $methodContext",
                )
            }
        } else {
            null
        }
    val arguments =
        emitDispatcherParameterDecodes(
            handle = handle,
            method = method,
            kotlinTypes = kotlinTypes,
            argumentNames = argumentNames,
            readerName = readerName,
            grantedName = context.grantedName,
            callbackSinkName = activeSinkName,
            callbackProxyNames = context.callbackProxyNames,
            names = names,
        )
    val outboundSlotName =
        if (method.reply.kind is Kind.Blob) {
            names.newName("outboundSlot", DispatcherLocal.OutboundSlot).also { slotName ->
                handle.addStatement("val %N = %N.%M()", slotName, readerName, MemberName("dev.mazewall.portal.wire", "consumeOutboundBlobSlot"))
            }
        } else {
            null
        }
    handle.addStatement("%N.requireExhausted()", readerName)
    emitDispatcherReply(
        handle = handle,
        method = method,
        returnTypeName =
            PortalStubGenerator
                .typeName(method.reply.type, kotlinTypes.returnType, kotlinTypes.bindings)
                .copy(nullable = method.reply.nullable),
        receiverName = context.implName,
        arguments = arguments,
        returnName = returnName,
        outboundSlotName = outboundSlotName,
        handleTypeConstant = context.handleTypeConstant,
        names = names,
    )
    if (method.hasAuxiliaryDescriptors) {
        handle.nextControlFlow("finally")
        handle.addStatement("%N.%M()", readerName, MemberName("dev.mazewall.portal.wire", "closeAuxiliaryBlobs"))
        handle.endControlFlow()
    }
    handle.endControlFlow()
}

internal fun emitDispatcherParameterDecodes(
    handle: FunSpec.Builder,
    method: PortalMethodSchema,
    kotlinTypes: PortalStubGenerator.MethodKotlinTypes,
    argumentNames: Map<PortalParameterSchema, String>,
    readerName: String,
    grantedName: String,
    callbackSinkName: String?,
    callbackProxyNames: Map<Class<*>, String>,
    names: NameAllocator,
): CodeBlock {
    val reader = CodeBlock.of("%N", readerName)
    var descriptorIndex = 0
    var callbackSlotIndex = 0
    return method.request.parameters
        .mapIndexed { index, parameter ->
            val argumentName = argumentNames.getValue(parameter)
            when (val kind = parameter.kind) {
                Kind.ReadFd -> {
                    handle.addComment("Capability slot %L: %N", descriptorIndex, argumentName)
                    handle.addStatement("val %N = %N[%L]", argumentName, grantedName, descriptorIndex++)
                    CodeBlock.of("%N", argumentName)
                }
                is Kind.CallbackT -> {
                    val proxyName = callbackProxyNames.getValue(parameter.type as Class<*>)
                    val sink = checkNotNull(callbackSinkName) { "missing active callback sink for ${parameter.sourceName}" }
                    handle.addStatement("val %N = %N(%N, %L)", argumentName, proxyName, sink, callbackSlotIndex++)
                    CodeBlock.of("%N", argumentName)
                }
                Kind.Blob, is Kind.InputSnapshot, is Kind.Value ->
                    if (PortalCodecEmitter.containsRecord(kind)) {
                        val decode =
                            PortalCodecEmitter.decodeDeferred(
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
                        val decode =
                            PortalCodecEmitter.decode(
                                kind,
                                reader,
                                parameter.nullable,
                                kotlinTypes.parameters.getOrNull(index),
                                kotlinTypes.bindings,
                            )
                        handle.addStatement("val %N = %N.inContext(%S) { %L }", argumentName, readerName, parameter.sourceName, decode)
                        CodeBlock.of("%N", argumentName)
                    }
            }
        }.joinToCode()
}

internal fun emitDispatcherReaderInit(
    handle: FunSpec.Builder,
    method: PortalMethodSchema,
    readerName: String,
    payloadName: String,
    grantedName: String,
    methodContext: String,
) {
    if (method.hasAuxiliaryDescriptors) {
        handle.addStatement("%T.requireMinCapabilityCount(%N.size, %L, %S)", portalCodecClass, grantedName, method.request.capabilityCount, methodContext)
        handle.addStatement(
            "val %N = %T(%N, %S).%M(%N, %L)",
            readerName,
            codecReaderClass,
            payloadName,
            methodContext,
            MemberName("dev.mazewall.portal.wire", "withAuxiliaryDescriptors"),
            grantedName,
            method.request.capabilityCount,
        )
        handle.beginControlFlow("try")
    } else {
        handle.addStatement("%T.requireCapabilityCount(%N.size, %L, %S)", portalCodecClass, grantedName, method.request.capabilityCount, methodContext)
        handle.addStatement("val %N = %T(%N, %S)", readerName, codecReaderClass, payloadName, methodContext)
    }
}

internal fun emitDispatcherReply(
    handle: FunSpec.Builder,
    method: PortalMethodSchema,
    returnTypeName: TypeName,
    receiverName: String,
    arguments: CodeBlock,
    returnName: String,
    outboundSlotName: String?,
    handleTypeConstant: String?,
    names: NameAllocator,
) {
    val requestWriter = ClassName("dev.mazewall.portal.wire", "PortalRequestWriter")
    when (val replyKind = method.reply.kind) {
        Kind.UnitT -> {
            handle.addStatement("%N.%N(%L)", receiverName, method.method.name, arguments)
            handle.addStatement("return ByteArray(0)")
        }
        Kind.Blob -> {
            handle.addStatement("val %N: %T = %N.%N(%L)", returnName, returnTypeName, receiverName, method.method.name, arguments)
            handle.addStatement(
                "return %M(%N, %N)",
                MemberName("dev.mazewall.portal.wire", "encodeOutboundBlob"),
                checkNotNull(outboundSlotName),
                returnName,
            )
        }
        is Kind.HandleT -> {
            handle.addStatement("val %N: %T = %N.%N(%L)", returnName, returnTypeName, receiverName, method.method.name, arguments)
            handle.addStatement(
                "return %T.registerAndEncode(%N, %N)",
                portalHandleTableScopeClass,
                returnName,
                checkNotNull(handleTypeConstant),
            )
        }
        is Kind.Value -> {
            val replyWriterName = names.newName("writer", DispatcherLocal.Writer)
            handle.addStatement("val %N: %T = %N.%N(%L)", returnName, returnTypeName, receiverName, method.method.name, arguments)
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
