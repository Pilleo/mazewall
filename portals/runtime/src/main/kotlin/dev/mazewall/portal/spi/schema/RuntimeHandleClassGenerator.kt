// @ref: docs/architecture/portals.md
@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [classfile-synthesis] Inspects reflected @PortalHandle interface methods to synthesize zero-reflection host stubs and worker dispatchers.
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.PortalHandlePin
import dev.mazewall.portal.PortalTypeAdapter
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_AUX_CODEC
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BROKER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_GENERATED_METHOD
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_HANDLE_PIN
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_HANDLE_PROXY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_HANDLE_TABLE_SCOPE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_REPLY_BUDGET_PROFILE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SUSPEND_BRIDGE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_PINNED_ENCODED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_PINNED_OUTBOUND_BLOB
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_PINNED_RECONSTRUCTED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_PINNED_VALIDATED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_CONSUME_OUTBOUND_BLOB_SLOT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_HANDLE_FORMAT_TO_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_HANDLE_LOOKUP
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_SUSPEND_SUBMIT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.orderMostSpecificFirst
import dev.mazewall.portal.wire.PortalHandleStubFactory
import dev.mazewall.portal.wire.PortalWireBroker
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType

/**
 * Zero-reflection JDK 25 `java.lang.classfile` synthesizer for `@PortalHandle` host stubs
 * (`$$Handle_<Name>_<idx>`) and worker handle method dispatchers.
 */
internal object RuntimeHandleClassGenerator {
    private const val ACC_PUBLIC = ClassFile.ACC_PUBLIC
    private const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
    private const val ACC_STATIC = ClassFile.ACC_STATIC
    private const val ACC_FINAL = ClassFile.ACC_FINAL
    private const val ACC_SUPER = ClassFile.ACC_SUPER
    private const val BROKER_FIELD = "broker"
    private const val PIN_FIELD = "pin"
    private const val ADAPTERS_FIELD = "adapters"
    private const val CTOR_BROKER_SLOT = 1
    private const val CTOR_PIN_SLOT = 2
    private const val CTOR_ADAPTERS_SLOT = 3
    private const val SUSPEND_BROKER_PARAM = 0
    private const val SUSPEND_PIN_PARAM = 1
    private const val SUSPEND_ADAPTERS_PARAM = 2
    internal val HANDLE_FACTORY_ARRAY_CLASS: Class<Array<PortalHandleStubFactory<*>>> =
        emptyArray<PortalHandleStubFactory<*>>().javaClass

    fun synthesizeHandleFactories(schema: RuntimeServiceSchema): Array<PortalHandleStubFactory<*>> {
        val hasAdapters = schema.adapters.isNotEmpty()
        val adapterArray =
            if (hasAdapters) {
                Array<PortalTypeAdapter<*, *>>(schema.adapters.size) { schema.adapters[it].adapter }
            } else {
                null
            }
        return Array(schema.handles.size) { index ->
            synthesizeSingleFactory(schema, schema.handles[index], adapterArray)
        }
    }

    private fun synthesizeSingleFactory(
        schema: RuntimeServiceSchema,
        handle: RuntimeHandleSchema,
        adapterArray: Array<PortalTypeAdapter<*, *>>?,
    ): PortalHandleStubFactory<AutoCloseable> {
        val hasAdapters = adapterArray != null
        val simpleName = handle.handleClass.simpleName.ifBlank { "Handle" }
        val className = "${schema.service.name}\$\$Handle_${simpleName}_${handle.index}"
        val stubDesc = ClassDesc.of(className)
        val bytes = buildHandleStubBytes(schema, handle, stubDesc, hasAdapters)
        val (lookup, defined) = RuntimeCodecClassGenerator.definePortalClass(schema.service, className, bytes)
        val ctorHandle =
            if (!hasAdapters) {
                lookup.findConstructor(
                    defined,
                    MethodType.methodType(Void.TYPE, PortalWireBroker::class.java, PortalHandlePin::class.java),
                )
            } else {
                val raw =
                    lookup.findConstructor(
                        defined,
                        MethodType.methodType(
                            Void.TYPE,
                            PortalWireBroker::class.java,
                            PortalHandlePin::class.java,
                            RuntimeCodecClassGenerator.ADAPTER_ARRAY_CLASS,
                        ),
                    )
                MethodHandles.insertArguments(raw, 2, adapterArray)
            }
        val adapted =
            ctorHandle.asType(
                MethodType.methodType(AutoCloseable::class.java, PortalWireBroker::class.java, PortalHandlePin::class.java),
            )
        return PortalHandleStubFactory { broker, pin -> adapted.invoke(broker, pin) as AutoCloseable }
    }

    private fun buildHandleStubBytes(
        schema: RuntimeServiceSchema,
        handle: RuntimeHandleSchema,
        stubDesc: ClassDesc,
        hasAdapters: Boolean,
    ): ByteArray {
        val handleClass = handle.handleClass
        val handleDesc = classDescOf(handleClass)
        val adapterCtx = RuntimeAdapterCodecCtx(schema.adapterIndexById)
        val helperEmitter = RuntimeCodecHelperEmitter(stubDesc, schema.service.classLoader, adapterCtx)
        val exceptionMethods = handle.methods.withIndex().filter { it.value.declaredExceptions.isNotEmpty() }
        return RuntimeCodecClassGenerator.classFileFor(schema.service.classLoader).build(stubDesc) { clb ->
            clb.withFlags(ACC_PUBLIC or ACC_FINAL or ACC_SUPER)
            clb.withSuperclass(ConstantDescs.CD_Object)
            clb.withInterfaceSymbols(handleDesc, CD_HANDLE_PROXY)
            clb.withField(BROKER_FIELD, CD_BROKER, ACC_PRIVATE or ACC_FINAL)
            clb.withField(PIN_FIELD, CD_HANDLE_PIN, ACC_PRIVATE or ACC_FINAL)
            if (hasAdapters) clb.withField(ADAPTERS_FIELD, CD_ADAPTER_ARRAY, ACC_PRIVATE or ACC_FINAL)
            exceptionMethods.forEach { (idx, _) ->
                clb.withField(declaredExField(idx), CD_CLASS_ARRAY, ACC_PRIVATE or ACC_STATIC or ACC_FINAL)
            }
            if (exceptionMethods.isNotEmpty()) {
                RuntimeCodecClassGenerator.emitStubClinit(clb, stubDesc, exceptionMethods)
            }
            emitHandleStubConstructor(clb, stubDesc, hasAdapters)
            emitHandleLifecycleMethods(clb, stubDesc, handleClass.simpleName.ifBlank { handleClass.name })
            handle.methods.forEachIndexed { index, method ->
                emitHandleStubMethod(clb, stubDesc, method, index, adapterCtx, helperEmitter)
            }
            helperEmitter.flush(clb)
        }
    }

    private fun declaredExField(methodIndex: Int): String = "DECLARED_EX_$methodIndex"

    private fun emitHandleStubConstructor(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        hasAdapters: Boolean,
    ) {
        val mtd =
            if (hasAdapters) {
                MethodTypeDesc.of(CD_VOID, CD_BROKER, CD_HANDLE_PIN, CD_ADAPTER_ARRAY)
            } else {
                MethodTypeDesc.of(CD_VOID, CD_BROKER, CD_HANDLE_PIN)
            }
        clb.withMethodBody(ConstantDescs.INIT_NAME, mtd, ACC_PUBLIC) { cb ->
            cb.aload(0)
            cb.invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME, MTD_VOID)
            cb.aload(0)
            cb.aload(CTOR_BROKER_SLOT)
            cb.putfield(stubDesc, BROKER_FIELD, CD_BROKER)
            cb.aload(0)
            cb.aload(CTOR_PIN_SLOT)
            cb.putfield(stubDesc, PIN_FIELD, CD_HANDLE_PIN)
            if (hasAdapters) {
                cb.aload(0)
                cb.aload(CTOR_ADAPTERS_SLOT)
                cb.putfield(stubDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
            }
            cb.return_()
        }
    }

    private fun emitHandleLifecycleMethods(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        simpleName: String,
    ) {
        clb.withMethodBody("portalHandlePin", MethodTypeDesc.of(CD_HANDLE_PIN), ACC_PUBLIC) { cb ->
            cb.aload(0)
            cb.getfield(stubDesc, PIN_FIELD, CD_HANDLE_PIN)
            cb.areturn()
        }
        clb.withMethodBody("close", MTD_VOID, ACC_PUBLIC) { cb ->
            cb.aload(0)
            cb.getfield(stubDesc, PIN_FIELD, CD_HANDLE_PIN)
            cb.invokevirtual(CD_HANDLE_PIN, "close", MTD_VOID)
            cb.return_()
        }
        clb.withMethodBody("toString", MethodTypeDesc.of(CD_STRING), ACC_PUBLIC) { cb ->
            cb.ldcString(simpleName)
            cb.aload(0)
            cb.getfield(stubDesc, PIN_FIELD, CD_HANDLE_PIN)
            cb.invokestatic(CD_HANDLE_TABLE_SCOPE, "formatProxyToString", MTD_HANDLE_FORMAT_TO_STRING)
            cb.areturn()
        }
    }

    private fun emitHandleStubMethod(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        method: RuntimeMethodSchema,
        methodIndex: Int,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val encodeName = "encodeMethod_$methodIndex"
        val decodeName = "decodeMethod_$methodIndex"
        val encodedParams = method.parameters.withIndex().filter { it.value.kind !is Kind.ReadFd }
        val grantedParams = method.parameters.withIndex().filter { it.value.kind is Kind.ReadFd }
        val isOutboundBlob = method.replyKind is Kind.Blob
        val reconstruct = !isOutboundBlob && containsRecord(method.replyKind)
        val adapterPrefix = if (adapterCtx.hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
        val capturedDescs = adapterPrefix + encodedParams.map { classDescOf(method.method.parameterTypes[it.index]) }
        val encodeImplType = MethodTypeDesc.of(CD_OBJECT, capturedDescs + CD_WRITER)

        if (encodedParams.isNotEmpty()) {
            RuntimeCodecClassGenerator.emitStubEncodeHelper(clb, encodeName, encodeImplType, method, encodedParams, adapterCtx, helpers)
        }
        if (!isOutboundBlob) {
            RuntimeCodecClassGenerator.emitStubDecodeHelper(clb, stubDesc, decodeName, method, reconstruct, adapterCtx, helpers)
        }
        val spec =
            StubCallSpec(
                stubDesc = stubDesc,
                method = method,
                methodIndex = methodIndex,
                encodeName = encodeName,
                decodeName = decodeName,
                encodeImplType = encodeImplType,
                encodedIndices = encodedParams.map { it.index },
                grantedIndices = grantedParams.map { it.index },
                reconstruct = reconstruct,
                isOutboundBlob = isOutboundBlob,
                isHandleOpen = false,
                handleIndex = -1,
                handleTypeId = 0,
                handleContractName = "",
                hasAdapters = adapterCtx.hasAdapters,
            )
        if (method.isSuspend) {
            emitHandleSuspendInvocation(clb, spec, methodIndex)
        } else {
            emitHandleSyncInvocation(clb, spec, methodIndex)
        }
    }

    private fun emitHandleSuspendInvocation(
        clb: ClassBuilder,
        spec: StubCallSpec,
        methodIndex: Int,
    ) {
        val method = spec.method
        val businessDescs = method.parameters.indices.map { classDescOf(method.method.parameterTypes[it]) }
        val adapterPrefix = if (spec.hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
        val callHelperName = "callSuspend_$methodIndex"
        val captured = listOf(CD_BROKER, CD_HANDLE_PIN) + adapterPrefix + businessDescs
        val callHelperType = MethodTypeDesc.of(CD_OBJECT, captured)
        val paramOffset = if (spec.hasAdapters) SUSPEND_ADAPTERS_PARAM + 1 else SUSPEND_ADAPTERS_PARAM
        clb.withMethodBody(callHelperName, callHelperType, ACC_PRIVATE or ACC_STATIC) { cb ->
            emitPinnedBrokerCall(
                cb = cb,
                spec = spec,
                loadBroker = { cb.aload(cb.parameterSlot(SUSPEND_BROKER_PARAM)) },
                loadPin = { cb.aload(cb.parameterSlot(SUSPEND_PIN_PARAM)) },
                loadAdapters = { cb.aload(cb.parameterSlot(SUSPEND_ADAPTERS_PARAM)) },
                loadParam = { idx -> cb.loadLocal(TypeKind.from(businessDescs[idx]), cb.parameterSlot(paramOffset + idx)) },
            )
            cb.areturn()
        }
        val mtd = methodTypeDescOf(method.method)
        clb.withMethodBody(method.method.name, mtd, ACC_PUBLIC) { cb ->
            cb.aload(cb.parameterSlot(method.parameters.size))
            if (method.declaredExceptions.isNotEmpty()) {
                cb.getstatic(spec.stubDesc, declaredExField(methodIndex), CD_CLASS_ARRAY)
            } else {
                cb.aconst_null()
            }
            cb.aload(0)
            cb.getfield(spec.stubDesc, BROKER_FIELD, CD_BROKER)
            cb.aload(0)
            cb.getfield(spec.stubDesc, PIN_FIELD, CD_HANDLE_PIN)
            if (spec.hasAdapters) {
                cb.aload(0)
                cb.getfield(spec.stubDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
            }
            businessDescs.forEachIndexed { idx, desc ->
                cb.loadLocal(TypeKind.from(desc), cb.parameterSlot(idx))
            }
            val factoryType = MethodTypeDesc.of(CD_FUNCTION0, captured)
            emitLambda(cb, spec.stubDesc, "invoke", factoryType, MTD_FN0_SAM, callHelperName, callHelperType, MTD_FN0_SAM)
            cb.invokestatic(CD_SUSPEND_BRIDGE, "submit", MTD_SUSPEND_SUBMIT)
            cb.areturn()
        }
    }

    private fun emitHandleSyncInvocation(
        clb: ClassBuilder,
        spec: StubCallSpec,
        methodIndex: Int,
    ) {
        val method = spec.method
        val mtd = methodTypeDescOf(method.method)
        val hasDeclared = method.declaredExceptions.isNotEmpty()
        clb.withMethodBody(method.method.name, mtd, ACC_PUBLIC) { cb ->
            val tryStart = if (hasDeclared) cb.newLabel() else null
            val tryEnd = if (hasDeclared) cb.newLabel() else null
            if (tryStart != null) cb.labelBinding(tryStart)
            emitPinnedBrokerCall(
                cb = cb,
                spec = spec,
                loadBroker = {
                    cb.aload(0)
                    cb.getfield(spec.stubDesc, BROKER_FIELD, CD_BROKER)
                },
                loadPin = {
                    cb.aload(0)
                    cb.getfield(spec.stubDesc, PIN_FIELD, CD_HANDLE_PIN)
                },
                loadAdapters = {
                    cb.aload(0)
                    cb.getfield(spec.stubDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
                },
                loadParam = { idx ->
                    cb.loadLocal(TypeKind.from(classDescOf(method.method.parameterTypes[idx])), cb.parameterSlot(idx))
                },
            )
            if (tryEnd != null) cb.labelBinding(tryEnd)
            emitUnboxOrCast(cb, method.method.returnType)
            cb.return_(TypeKind.from(mtd.returnType()))
            if (tryStart != null && tryEnd != null) {
                RuntimeCodecClassGenerator.emitDeclaredExceptionHandler(cb, spec.stubDesc, methodIndex, tryStart, tryEnd)
            }
        }
    }

    private fun emitPinnedBrokerCall(
        cb: CodeBuilder,
        spec: StubCallSpec,
        loadBroker: () -> Unit,
        loadPin: () -> Unit,
        loadAdapters: () -> Unit,
        loadParam: (Int) -> Unit,
    ) {
        val hasEncoded = spec.encodedIndices.isNotEmpty()
        loadBroker()
        loadPin()
        cb.new_(CD_GENERATED_METHOD)
        cb.dup()
        cb.loadConstant(spec.method.id)
        cb.invokespecial(CD_GENERATED_METHOD, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
        if (spec.isOutboundBlob) {
            emitGrantedArray(cb, spec.grantedIndices, loadParam)
            emitOptionalEncodeArg(cb, spec, hasEncoded, loadAdapters, loadParam)
            cb.loadConstant(PortalWireBroker.DEFAULT_MAX_BULK_OUTPUT_BYTES)
            cb.invokeinterface(CD_BROKER, "invokePinnedOutboundBlob", MTD_BROKER_PINNED_OUTBOUND_BLOB)
            return
        }
        emitGrantedArray(cb, spec.grantedIndices, loadParam)
        if (!spec.reconstruct) {
            val profile = BoundaryTypes.replyBudgetProfileFor(spec.method.replyKind)
            cb.getstatic(CD_REPLY_BUDGET_PROFILE, profile.name, CD_REPLY_BUDGET_PROFILE)
        }
        if (spec.reconstruct || hasEncoded) {
            emitOptionalEncodeArg(cb, spec, hasEncoded, loadAdapters, loadParam)
        }
        emitDecodeLambda(cb, spec, loadAdapters, RuntimeCodecClassGenerator.MTD_DECODE_BYTES, RuntimeCodecClassGenerator.MTD_DECODE_ADAPTED)
        val (targetName, targetType) =
            when {
                spec.reconstruct -> "invokePinnedReconstructed" to MTD_BROKER_PINNED_RECONSTRUCTED
                hasEncoded -> "invokePinnedEncoded" to MTD_BROKER_PINNED_ENCODED
                else -> "invokePinnedValidated" to MTD_BROKER_PINNED_VALIDATED
            }
        cb.invokeinterface(CD_BROKER, targetName, targetType)
    }

    fun handleDispatchMethodName(
        handleIndex: Int,
        methodIndex: Int,
    ): String = "dispatchHandle_${handleIndex}_$methodIndex"

    fun emitHandleDispatcherMethod(
        clb: ClassBuilder,
        ctx: RuntimeDispatcherClassGenerator.DispatcherCtx,
        handle: RuntimeHandleSchema,
        method: RuntimeMethodSchema,
        methodIndex: Int,
    ) {
        val dispatchName = handleDispatchMethodName(handle.index, methodIndex)
        val mtd = ctx.dispatchMethodMtd(CD_BYTE_ARRAY)
        val handleDesc = classDescOf(handle.handleClass)
        val suspendTargetName =
            if (method.isSuspend) {
                RuntimeDispatcherClassGenerator.emitSuspendTargetHelper(
                    clb,
                    handleDesc,
                    method,
                    "invokeHandleSuspend_${handle.index}_$methodIndex",
                )
            } else {
                null
            }
        val catchEntries =
            orderMostSpecificFirst(
                method.declaredExceptions.withIndex().filter { Exception::class.java.isAssignableFrom(it.value) },
            )
        val hasAuxiliary =
            method.replyKind is Kind.Blob ||
                method.parameters.any { it.kind is Kind.Blob || it.kind is Kind.InputSnapshot }
        if (hasAuxiliary) {
            emitAuxiliaryHandleDispatcherMethod(clb, ctx, handle, method, methodIndex, dispatchName, mtd, handleDesc, suspendTargetName, catchEntries)
            return
        }
        clb.withMethodBody(dispatchName, mtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = if (ctx.adapterCtx.hasAdapters) cb.parameterSlot(ctx.methodAdaptersParam) else -1
            val methodContext = "${handle.handleClass.name}.${method.method.name}"
            val readerSlot = RuntimeDispatcherClassGenerator.emitDispatcherReaderSetup(cb, methodContext, method.capabilityCount, hasAuxiliary = false)
            val targetSlot = emitLookupHandleTarget(cb, readerSlot, handle, handleDesc)
            val (argSlots, argDeferred) = RuntimeDispatcherClassGenerator.emitDecodeParameters(cb, ctx, method, readerSlot, -1, adaptersSlot)
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
            RuntimeDispatcherClassGenerator.emitGuardedTargetCall(
                cb,
                ctx.dispatcherDesc,
                handleDesc,
                method,
                suspendTargetName,
                catchEntries,
                RuntimeDispatcherClassGenerator.TargetCallSlots(argSlots, argDeferred, adaptersSlot, -1, targetSlot),
                ctx.helpers,
                ctx.handleTypeIds,
            )
        }
    }

    private fun emitAuxiliaryHandleDispatcherMethod(
        clb: ClassBuilder,
        ctx: RuntimeDispatcherClassGenerator.DispatcherCtx,
        handle: RuntimeHandleSchema,
        method: RuntimeMethodSchema,
        methodIndex: Int,
        dispatchName: String,
        mtd: MethodTypeDesc,
        handleDesc: ClassDesc,
        suspendTargetName: String?,
        catchEntries: List<IndexedValue<Class<out Throwable>>>,
    ) {
        val bodyMtd = ctx.dispatchMethodMtd(CD_READER)
        val bodyName = "dispatchHandleBody_${handle.index}_$methodIndex"
        clb.withMethodBody(bodyName, bodyMtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = if (ctx.adapterCtx.hasAdapters) cb.parameterSlot(ctx.methodAdaptersParam) else -1
            val readerSlot = cb.parameterSlot(1)
            val targetSlot = emitLookupHandleTarget(cb, readerSlot, handle, handleDesc)
            val (argSlots, argDeferred) = RuntimeDispatcherClassGenerator.emitDecodeParameters(cb, ctx, method, readerSlot, -1, adaptersSlot)
            val outboundSlotLocal =
                if (method.replyKind is Kind.Blob) {
                    cb.aload(readerSlot)
                    cb.invokestatic(CD_AUX_CODEC, "consumeOutboundBlobSlot", MTD_CONSUME_OUTBOUND_BLOB_SLOT)
                    cb.allocateLocal(TypeKind.REFERENCE).also { cb.astore(it) }
                } else {
                    -1
                }
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
            RuntimeDispatcherClassGenerator.emitGuardedTargetCall(
                cb,
                ctx.dispatcherDesc,
                handleDesc,
                method,
                suspendTargetName,
                catchEntries,
                RuntimeDispatcherClassGenerator.TargetCallSlots(argSlots, argDeferred, adaptersSlot, outboundSlotLocal, targetSlot),
                ctx.helpers,
                ctx.handleTypeIds,
            )
        }
        RuntimeDispatcherClassGenerator.emitAuxiliaryBodyDispatch(
            clb = clb,
            ctx = ctx,
            dispatchName = dispatchName,
            dispatchMtd = mtd,
            bodyName = bodyName,
            bodyMtd = bodyMtd,
            methodContext = "${handle.handleClass.name}.${method.method.name}",
            capabilityCount = method.capabilityCount,
        )
    }

    private fun emitLookupHandleTarget(
        cb: CodeBuilder,
        readerSlot: Int,
        handle: RuntimeHandleSchema,
        handleDesc: ClassDesc,
    ): Int {
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "int", MethodTypeDesc.of(CD_INT))
        cb.loadConstant(handle.handleTypeId)
        cb.ldc(handleDesc)
        cb.invokestatic(CD_HANDLE_TABLE_SCOPE, "lookup", MTD_HANDLE_LOOKUP)
        cb.checkcast(handleDesc)
        val targetSlot = cb.allocateLocal(TypeKind.REFERENCE)
        cb.astore(targetSlot)
        return targetSlot
    }
}
