@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Codegen callback stub/dispatcher emitter inspects java.lang.reflect Method/Type contract metadata.

package dev.mazewall.portal.codegen

import com.squareup.kotlinpoet.ClassName
import com.squareup.kotlinpoet.CodeBlock
import com.squareup.kotlinpoet.DelicateKotlinPoetApi
import com.squareup.kotlinpoet.FunSpec
import com.squareup.kotlinpoet.KModifier
import com.squareup.kotlinpoet.LambdaTypeName
import com.squareup.kotlinpoet.NameAllocator
import com.squareup.kotlinpoet.ParameterSpec
import com.squareup.kotlinpoet.ParameterizedTypeName.Companion.parameterizedBy
import com.squareup.kotlinpoet.PropertySpec
import com.squareup.kotlinpoet.TypeName
import com.squareup.kotlinpoet.TypeSpec
import com.squareup.kotlinpoet.UNIT
import com.squareup.kotlinpoet.WildcardTypeName
import com.squareup.kotlinpoet.asClassName
import com.squareup.kotlinpoet.asTypeName
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.PortalGenericTypeResolver
import java.lang.reflect.Type
import java.util.Objects

@OptIn(DelicateKotlinPoetApi::class)
internal object PortalCallbackCodegenEmitter {
    private val portalMethod = ClassName("dev.mazewall.portal.wire", "PortalMethod")
    private val replyBudgetProfile = ClassName("dev.mazewall.portal.wire", "ReplyBudgetProfile")
    private val requestWriter = ClassName("dev.mazewall.portal.wire", "PortalRequestWriter")
    private val callbackSpec = ClassName("dev.mazewall.portal.wire", "PortalCallbackSpec")
    private val callbackDispatcher = ClassName("dev.mazewall.portal.wire", "PortalCallbackDispatcher")
    private val callbackOutcome = ClassName("dev.mazewall.portal.wire", "PortalCallbackOutcome")
    private val callbackOutcomeOk = callbackOutcome.nestedClass("Ok")
    private val callbackOutcomeDeclaredError = callbackOutcome.nestedClass("DeclaredError")
    private val callbackWire = ClassName("dev.mazewall.portal.wire", "PortalCallbackWire")
    private val callbackSink = ClassName("dev.mazewall.portal.wire", "PortalWorkerCallbackSink")
    private val malformedException = ClassName("dev.mazewall.portal", "PortalMalformedPayloadException")

    fun emitHostCallbackMethod(
        service: Class<*>,
        method: PortalMethodSchema,
        brokerName: String,
        constantName: String,
        specHelperName: String,
        companionClass: ClassName,
    ): Pair<FunSpec, FunSpec> {
        val kotlinTypes = PortalStubGenerator.resolveMethodKotlinTypes(service, method.method)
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
        method.callbackSlots.forEach { slot ->
            val param = method.request.parameters[slot.parameterIndex]
            val paramName = parameterNames.getValue(param)
            spec.addStatement("%T.requireNonNull(%N, %S)", Objects::class.asClassName(), paramName, "${param.sourceName} must not be null")
        }
        val callbackArgs =
            method.callbackSlots
                .map { slot -> CodeBlock.of("%N", parameterNames.getValue(method.request.parameters[slot.parameterIndex])) }
                .joinToCode()
        val encodedParameters = method.request.parameters.filterNot { it.kind is Kind.ReadFd || it.kind is Kind.CallbackT }
        val granted =
            method.request.parameters
                .filter { it.kind is Kind.ReadFd }
                .map { CodeBlock.of("%N", parameterNames.getValue(it)) }
        val invocation = CodeBlock.builder()
        if (method.reply.kind is Kind.Blob) {
            invocation.add("return this.%N.invokeOutboundBlobWithCallbacks(%T.Generated(%T.%N)", brokerName, portalMethod, companionClass, constantName)
            granted.forEach { invocation.add(", %L", it) }
            appendEncodeLambda(invocation, method, encodedParameters, parameterNames, names)
            invocation.add(", callbacks = %N(%L))\n", specHelperName, callbackArgs)
            spec.addCode(invocation.build())
        } else {
            val profile = BoundaryTypes.replyBudgetProfileFor(method.reply.kind)
            invocation.add("this.%N.invokeWithCallbacks(%T.Generated(%T.%N)", brokerName, portalMethod, companionClass, constantName)
            granted.forEach { invocation.add(", %L", it) }
            invocation.add(", replyProfile = %T.%L", replyBudgetProfile, profile.name)
            appendEncodeLambda(invocation, method, encodedParameters, parameterNames, names)
            invocation.add(", callbacks = %N(%L)) { %N ->\n", specHelperName, callbackArgs, resultName)
            addHostInvocationBody(
                spec = spec,
                invocationHeader = invocation.build(),
                method = method,
                kotlinTypes = kotlinTypes,
                names = names,
                resultName = resultName,
                readerName = readerName,
                decodedName = decodedName,
                returnContext = returnContext,
                materializeDeferred = true,
            )
        }
        val specHelper = emitCallbackSpecHelper(service, method, specHelperName)
        return spec.build() to specHelper
    }

    private fun emitCallbackSpecHelper(
        service: Class<*>,
        method: PortalMethodSchema,
        helperName: String,
    ): FunSpec {
        val names = NameAllocator()
        val slotParamNames = method.callbackSlots.associateWith { slot -> names.newName("cb${slot.slotIndex}", slot) }
        val readerName = names.newName("cbReader", CallbackHostLocal.Reader)
        val maxRespName = names.newName("maxResponseBytes", CallbackHostLocal.MaxResponseBytes)
        val slotIndexName = names.newName("slotIndex", CallbackHostLocal.SlotIndex)
        val methodIndexName = names.newName("methodIndex", CallbackHostLocal.MethodIndex)

        val fn =
            FunSpec
                .builder(helperName)
                .addModifiers(KModifier.PRIVATE)
                .returns(callbackSpec)
        method.callbackSlots.forEach { slot ->
            fn.addParameter(slotParamNames.getValue(slot), slot.callbackInterface.asClassName())
        }

        val body = CodeBlock.builder()
        body.add("return %T(\n", callbackSpec).indent()
        body.add("dispatcher = %T { %N, %N ->\n", callbackDispatcher, readerName, maxRespName).indent()
        body.addStatement("val %N = %N.varint()", slotIndexName, readerName)
        body.addStatement("val %N = %N.varint()", methodIndexName, readerName)
        body.beginControlFlow("when (%N)", slotIndexName)
        method.callbackSlots.forEach { slot ->
            val cbParamName = slotParamNames.getValue(slot)
            body.beginControlFlow("%L -> when (%N)", slot.slotIndex, methodIndexName)
            slot.methods.forEach { cbMethod ->
                emitCallbackMethodDispatchBranch(
                    body = body,
                    slot = slot,
                    cbMethod = cbMethod,
                    cbParamName = cbParamName,
                    readerName = readerName,
                    maxRespName = maxRespName,
                    outerNames = names,
                )
            }
            body.addStatement(
                "else -> throw %T(%S, null, null)",
                malformedException,
                "callback method index out of range for ${slot.callbackInterface.name}",
            )
            body.endControlFlow()
        }
        body.addStatement(
            "else -> throw %T(%S, null, null)",
            malformedException,
            "callback slot index out of range for ${service.name}.${method.method.name}",
        )
        body.endControlFlow()
        body.unindent().add("},\n")
        body.add("argumentBudgetProfile = %T.%L,\n", replyBudgetProfile, method.callbackArgumentBudgetProfile.name)
        body.unindent().add(")\n")
        fn.addCode(body.build())
        return fn.build()
    }

    private fun emitCallbackMethodDispatchBranch(
        body: CodeBlock.Builder,
        slot: PortalCallbackSlotSchema,
        cbMethod: PortalCallbackMethodSchema,
        cbParamName: String,
        readerName: String,
        maxRespName: String,
        outerNames: NameAllocator,
    ) {
        val branchNames = outerNames.copy()
        val kotlinTypes = PortalStubGenerator.resolveMethodKotlinTypes(slot.callbackInterface, cbMethod.method)
        val rawArgNames = cbMethod.descriptor.parameters.map { param -> branchNames.newName(param.name, param) }
        val materializedArgNames =
            cbMethod.descriptor.parameters.mapIndexed { idx, param ->
                if (PortalCodecEmitter.containsRecord(param.kind)) {
                    branchNames.newName("${param.name}Value", Any())
                } else {
                    rawArgNames[idx]
                }
            }
        body.beginControlFlow("%L ->", cbMethod.index)
        cbMethod.descriptor.parameters.forEachIndexed { idx, param ->
            val rawName = rawArgNames[idx]
            val readerExpr = CodeBlock.of("%N", readerName)
            val decodeExpr =
                if (PortalCodecEmitter.containsRecord(param.kind)) {
                    PortalCodecEmitter.decodeDeferred(
                        kind = param.kind,
                        reader = readerExpr,
                        nullable = param.nullable,
                        kotlinType = kotlinTypes.parameters.getOrNull(idx),
                        bindings = kotlinTypes.bindings,
                        names = branchNames,
                    )
                } else {
                    PortalCodecEmitter.decode(
                        kind = param.kind,
                        reader = readerExpr,
                        nullable = param.nullable,
                        kotlinType = kotlinTypes.parameters.getOrNull(idx),
                        bindings = kotlinTypes.bindings,
                    )
                }
            body.addStatement("val %N = %N.inContext(%S) { %L }", rawName, readerName, param.name, decodeExpr)
        }
        body.addStatement("%N.requireExhausted()", readerName)
        cbMethod.descriptor.parameters.forEachIndexed { idx, param ->
            if (PortalCodecEmitter.containsRecord(param.kind)) {
                body.addStatement("val %N = %N()", materializedArgNames[idx], rawArgNames[idx])
            }
        }
        val invokeArgs = materializedArgNames.map { CodeBlock.of("%N", it) }.joinToCode()
        emitCallbackPhase2Thunk(body, cbMethod, cbParamName, invokeArgs, maxRespName, branchNames)
        body.endControlFlow()
    }

    private fun emitCallbackPhase2Thunk(
        body: CodeBlock.Builder,
        cbMethod: PortalCallbackMethodSchema,
        cbParamName: String,
        invokeArgs: CodeBlock,
        maxRespName: String,
        names: NameAllocator,
    ) {
        val catchEntries =
            orderMostSpecificFirst(
                cbMethod.declaredExceptions.withIndex().filter { Exception::class.java.isAssignableFrom(it.value) },
            )
        val thunkName = names.newName("invoke", CallbackHostLocal.Thunk)
        val thunkType = LambdaTypeName.get(returnType = callbackOutcome)
        body.beginControlFlow("val %N: %T =", thunkName, thunkType)
        if (catchEntries.isNotEmpty()) {
            body.beginControlFlow("try")
        }
        emitCallbackInvokeAndEncode(body, cbMethod, cbParamName, invokeArgs, maxRespName, names)
        catchEntries.forEach { entry ->
            val exName = names.newName("ex", entry)
            body.nextControlFlow("catch (%N: %T)", exName, entry.value.asClassName())
            body.addStatement(
                "%T(%L, %T.sanitizeDeclaredErrorMessage(%N.message))",
                callbackOutcomeDeclaredError,
                entry.index,
                callbackWire,
                exName,
            )
        }
        if (catchEntries.isNotEmpty()) {
            body.endControlFlow()
        }
        body.endControlFlow()
        body.addStatement("%N", thunkName)
    }

    private fun emitCallbackInvokeAndEncode(
        body: CodeBlock.Builder,
        cbMethod: PortalCallbackMethodSchema,
        cbParamName: String,
        invokeArgs: CodeBlock,
        maxRespName: String,
        names: NameAllocator,
    ) {
        when (val replyKind = cbMethod.descriptor.replyKind) {
            Kind.UnitT -> {
                body.addStatement("%N.%N(%L)", cbParamName, cbMethod.method.name, invokeArgs)
                body.addStatement("%T(ByteArray(0))", callbackOutcomeOk)
            }
            Kind.Blob -> error("PortalBlob is not supported as a @PortalCallback return")
            is Kind.HandleT -> error("@PortalHandle is not supported as a @PortalCallback return")
            is Kind.Value -> {
                val retName = names.newName("ret", CallbackHostLocal.Return)
                val writerName = names.newName("writer", CallbackHostLocal.Writer)
                body.addStatement("val %N = %N.%N(%L)", retName, cbParamName, cbMethod.method.name, invokeArgs)
                body.addStatement("val %N = %T(%N)", writerName, requestWriter, maxRespName)
                body.add(
                    PortalCodecEmitter.writeEncoded(
                        kind = replyKind,
                        writer = CodeBlock.of("%N", writerName),
                        expression = CodeBlock.of("%N", retName),
                        nullable = cbMethod.descriptor.replyNullable,
                        names = names,
                        isLocalVariable = true,
                    ),
                )
                body.addStatement("%T(%N.toByteArray())", callbackOutcomeOk, writerName)
            }
        }
    }

    fun allocateCallbackProxyNames(schema: PortalServiceSchema): Map<Class<*>, String> {
        val allocator = NameAllocator()
        val result = linkedMapOf<Class<*>, String>()
        schema.methods.forEach { method ->
            method.callbackSlots.forEach { slot ->
                if (slot.callbackInterface !in result) {
                    val base = "${slot.callbackInterface.simpleName.ifBlank { "Callback" }}CallbackProxy"
                    result[slot.callbackInterface] = allocator.newName(base, slot.callbackInterface)
                }
            }
        }
        return result
    }

    fun emitWorkerCallbackProxies(
        schema: PortalServiceSchema,
        proxyNames: Map<Class<*>, String>,
    ): List<TypeSpec> {
        val emitted = linkedSetOf<Class<*>>()
        val specs = mutableListOf<TypeSpec>()
        schema.methods.forEach { method ->
            method.callbackSlots.forEach { slot ->
                if (emitted.add(slot.callbackInterface)) {
                    specs.add(emitWorkerCallbackProxy(slot, proxyNames.getValue(slot.callbackInterface)))
                }
            }
        }
        return specs
    }

    private fun emitWorkerCallbackProxy(
        slot: PortalCallbackSlotSchema,
        proxyClassName: String,
    ): TypeSpec {
        val cbClass = slot.callbackInterface
        val fieldNames = NameAllocator()
        slot.methods.forEach { cbMethod -> fieldNames.newName(cbMethod.method.name, cbMethod) }
        val sinkName = fieldNames.newName("portalSink", CallbackProxyField.Sink)
        val slotIndexName = fieldNames.newName("portalSlotIndex", CallbackProxyField.SlotIndex)
        val simpleName = cbClass.simpleName.ifBlank { cbClass.name }

        val type =
            TypeSpec
                .classBuilder(proxyClassName)
                .addModifiers(KModifier.PRIVATE)
                .addSuperinterface(cbClass.asClassName())
                .primaryConstructor(
                    FunSpec
                        .constructorBuilder()
                        .addParameter(ParameterSpec.builder(sinkName, callbackSink).build())
                        .addParameter(ParameterSpec.builder(slotIndexName, Int::class).build())
                        .build(),
                ).addProperty(
                    PropertySpec
                        .builder(sinkName, callbackSink, KModifier.PRIVATE)
                        .initializer("%N", sinkName)
                        .build(),
                ).addProperty(
                    PropertySpec
                        .builder(slotIndexName, Int::class, KModifier.PRIVATE)
                        .initializer("%N", slotIndexName)
                        .build(),
                ).addFunction(
                    FunSpec
                        .builder("toString")
                        .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                        .returns(String::class)
                        .addStatement("return %S", "PortalCallbackProxy($simpleName)")
                        .build(),
                )

        val exceptionMethods = slot.methods.filter { it.declaredExceptions.isNotEmpty() }
        if (exceptionMethods.isNotEmpty()) {
            val classOfThrowable = Class::class.asClassName().parameterizedBy(WildcardTypeName.producerOf(Throwable::class))
            val exArrayType = Array::class.asClassName().parameterizedBy(classOfThrowable)
            val companion = TypeSpec.companionObjectBuilder().addModifiers(KModifier.PRIVATE)
            exceptionMethods.forEach { cbMethod ->
                val entries = cbMethod.declaredExceptions.map { CodeBlock.of("%T::class.java", it.asClassName()) }.joinToCode()
                companion.addProperty(
                    PropertySpec
                        .builder("DECLARED_EX_${cbMethod.index}", exArrayType, KModifier.PRIVATE)
                        .initializer("arrayOf(%L)", entries)
                        .build(),
                )
            }
            type.addType(companion.build())
        }

        slot.methods.forEach { cbMethod ->
            type.addFunction(emitWorkerCallbackProxyMethod(cbClass, cbMethod, sinkName, slotIndexName))
        }
        return type.build()
    }

    private fun emitWorkerCallbackProxyMethod(
        cbClass: Class<*>,
        cbMethod: PortalCallbackMethodSchema,
        sinkName: String,
        slotIndexName: String,
    ): FunSpec {
        val resolved = PortalGenericTypeResolver.resolveMethodTypes(cbClass, cbMethod.method)
        val kotlinTypes = PortalStubGenerator.resolveMethodKotlinTypes(cbClass, cbMethod.method)
        val names = NameAllocator()
        val paramNames = cbMethod.descriptor.parameters.map { param -> names.newName(param.name, param) }
        val writerName = names.newName("writer", CallbackProxyLocal.Writer)
        val readerName = names.newName("reader", CallbackProxyLocal.Reader)
        val decodedName = names.newName("decoded", CallbackProxyLocal.Decoded)

        val isBoxedVoid = cbMethod.method.returnType == Void::class.java
        val returnTypeName: TypeName =
            when (cbMethod.descriptor.replyKind) {
                Kind.UnitT -> if (isBoxedVoid) Void::class.asTypeName().copy(nullable = true) else UNIT
                Kind.Blob -> error("PortalBlob is not supported as a @PortalCallback return")
                is Kind.HandleT -> error("@PortalHandle is not supported as a @PortalCallback return")
                is Kind.Value ->
                    PortalStubGenerator
                        .typeName(resolved.returnType, kotlinTypes.returnType, kotlinTypes.bindings)
                        .copy(nullable = cbMethod.descriptor.replyNullable)
            }

        val fn =
            FunSpec
                .builder(cbMethod.method.name)
                .addModifiers(KModifier.PUBLIC, KModifier.OVERRIDE)
                .returns(returnTypeName)
        cbMethod.descriptor.parameters.forEachIndexed { idx, param ->
            val paramType: Type = resolved.parameters[idx]
            fn.addParameter(
                paramNames[idx],
                PortalStubGenerator
                    .typeName(paramType, kotlinTypes.parameters.getOrNull(idx), kotlinTypes.bindings)
                    .copy(nullable = param.nullable),
            )
        }

        fn.addStatement("val %N = this.%N.newRequestWriter(this.%N, %L)", writerName, sinkName, slotIndexName, cbMethod.index)
        cbMethod.descriptor.parameters.forEachIndexed { idx, param ->
            fn.addCode(
                PortalCodecEmitter.writeEncoded(
                    kind = param.kind,
                    writer = CodeBlock.of("%N", writerName),
                    expression = CodeBlock.of("%N", paramNames[idx]),
                    nullable = param.nullable,
                    names = names,
                    isLocalVariable = true,
                ),
            )
        }
        val declaredExRef =
            if (cbMethod.declaredExceptions.isNotEmpty()) {
                CodeBlock.of("DECLARED_EX_%L", cbMethod.index)
            } else {
                CodeBlock.of("null")
            }
        fn.addStatement("val %N = this.%N.invoke(%N, %L)", readerName, sinkName, writerName, declaredExRef)
        emitWorkerCallbackProxyDecode(fn, cbMethod, kotlinTypes, readerName, decodedName, isBoxedVoid, names)
        return fn.build()
    }

    private fun emitWorkerCallbackProxyDecode(
        fn: FunSpec.Builder,
        cbMethod: PortalCallbackMethodSchema,
        kotlinTypes: PortalStubGenerator.MethodKotlinTypes,
        readerName: String,
        decodedName: String,
        isBoxedVoid: Boolean,
        names: NameAllocator,
    ) {
        when (val replyKind = cbMethod.descriptor.replyKind) {
            Kind.UnitT -> {
                fn.addStatement("%N.requireExhausted()", readerName)
                if (isBoxedVoid) {
                    fn.addStatement("return null")
                }
            }
            Kind.Blob -> error("PortalBlob is not supported as a @PortalCallback return")
            is Kind.HandleT -> error("@PortalHandle is not supported as a @PortalCallback return")
            is Kind.Value -> {
                val readerExpr = CodeBlock.of("%N", readerName)
                if (PortalCodecEmitter.containsRecord(replyKind)) {
                    fn.addStatement(
                        "val %N = %L",
                        decodedName,
                        PortalCodecEmitter.decodeDeferred(
                            kind = replyKind,
                            reader = readerExpr,
                            nullable = cbMethod.descriptor.replyNullable,
                            kotlinType = kotlinTypes.returnType,
                            bindings = kotlinTypes.bindings,
                            names = names,
                        ),
                    )
                    fn.addStatement("%N.requireExhausted()", readerName)
                    fn.addStatement("return %N()", decodedName)
                } else {
                    fn.addStatement(
                        "val %N = %L",
                        decodedName,
                        PortalCodecEmitter.decode(
                            kind = replyKind,
                            reader = readerExpr,
                            nullable = cbMethod.descriptor.replyNullable,
                            kotlinType = kotlinTypes.returnType,
                            bindings = kotlinTypes.bindings,
                        ),
                    )
                    fn.addStatement("%N.requireExhausted()", readerName)
                    fn.addStatement("return %N", decodedName)
                }
            }
        }
    }

    private fun orderMostSpecificFirst(types: List<IndexedValue<Class<out Throwable>>>): List<IndexedValue<Class<out Throwable>>> {
        val remaining = types.toMutableList()
        val ordered = ArrayList<IndexedValue<Class<out Throwable>>>(types.size)
        while (remaining.isNotEmpty()) {
            val idx =
                remaining.indexOfFirst { candidate ->
                    remaining.all { other -> other.value === candidate.value || !candidate.value.isAssignableFrom(other.value) }
                }
            ordered.add(remaining.removeAt(if (idx >= 0) idx else 0))
        }
        return ordered
    }
}

private enum class CallbackHostLocal { Reader, MaxResponseBytes, SlotIndex, MethodIndex, Return, Writer, Thunk }

private enum class CallbackProxyField { Sink, SlotIndex }

private enum class CallbackProxyLocal { Writer, Reader, Decoded }
