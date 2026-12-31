package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_AUX_CODEC
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CODEC
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CONTINUATION
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_EXCEPTION_MAPPER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_HANDLE_TABLE_SCOPE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_PORTAL_BLOB
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READ_FD
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SUSPEND_BRIDGE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WORKER_CALLBACK_SINK
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_CONSUME_OUTBOUND_BLOB_SLOT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_DISPATCH
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_DISPATCH_ADAPTED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_DISPATCH_CALLBACK
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_DISPATCH_CALLBACK_ADAPTED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_ENCODE_OUTBOUND_BLOB
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN1_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_HANDLE_REGISTER_ENCODE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_SUSPEND_WORKER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_WRAP_DECLARED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitThrowMalformed
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.orderMostSpecificFirst
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.classfile.instruction.SwitchCase
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc

/** Synthesizes worker-side portal dispatcher bytecode via JDK 25 `java.lang.classfile`. */
internal object RuntimeDispatcherClassGenerator {
    private const val ACC_PUBLIC = ClassFile.ACC_PUBLIC
    private const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
    private const val ACC_STATIC = ClassFile.ACC_STATIC
    private const val ACC_FINAL = ClassFile.ACC_FINAL
    private const val ACC_SUPER = ClassFile.ACC_SUPER
    private const val DISPATCH_METHOD_ID_PARAM = 1
    private const val DISPATCH_PAYLOAD_PARAM = 2
    private const val DISPATCH_GRANTED_PARAM = 3
    private const val DISPATCH_CALLBACK_PARAM = 4
    private const val DISPATCH_METHOD_GRANTED_PARAM = 2
    private const val DISPATCH_METHOD_CALLBACK_PARAM = 3

    internal class DispatcherCtx(
        val dispatcherDesc: ClassDesc,
        val contract: Class<*>,
        val hasCallbacks: Boolean,
        val callbackProxyDescs: Map<Class<*>, ClassDesc>,
        val adapterCtx: RuntimeAdapterCodecCtx,
        val helpers: RuntimeCodecHelperEmitter,
        val handleTypeIds: Map<Class<*>, Int> = emptyMap(),
    ) {
        val dispatchAdaptersParam: Int = if (hasCallbacks) DISPATCH_CALLBACK_PARAM + 1 else DISPATCH_CALLBACK_PARAM
        val methodAdaptersParam: Int = if (hasCallbacks) DISPATCH_METHOD_CALLBACK_PARAM + 1 else DISPATCH_METHOD_CALLBACK_PARAM

        fun dispatchMethodMtd(secondArg: ClassDesc): MethodTypeDesc {
            val params = ArrayList<ClassDesc>(5)
            params.add(CD_OBJECT)
            params.add(secondArg)
            params.add(CD_LIST)
            if (hasCallbacks) params.add(CD_WORKER_CALLBACK_SINK)
            if (adapterCtx.hasAdapters) params.add(CD_ADAPTER_ARRAY)
            return MethodTypeDesc.of(CD_BYTE_ARRAY, params)
        }
    }

    fun buildDispatcherBytes(
        schema: RuntimeServiceSchema,
        dispatcherDesc: ClassDesc,
        hasAdapters: Boolean,
        callbackProxyDescs: Map<Class<*>, ClassDesc> = emptyMap(),
        loader: ClassLoader = schema.service.classLoader,
    ): ByteArray {
        val contract = schema.service
        val adapterCtx = RuntimeAdapterCodecCtx(schema.adapterIndexById)
        val helperEmitter = RuntimeCodecHelperEmitter(dispatcherDesc, loader, adapterCtx)
        val handleTypeIds = schema.handles.associate { handle -> handle.handleClass to handle.handleTypeId }
        val ctx = DispatcherCtx(dispatcherDesc, contract, schema.hasCallbacks, callbackProxyDescs, adapterCtx, helperEmitter, handleTypeIds)
        return RuntimeCodecClassGenerator.classFileFor(loader).build(dispatcherDesc) { clb ->
            clb.withFlags(ACC_PUBLIC or ACC_FINAL or ACC_SUPER)
            clb.withSuperclass(ConstantDescs.CD_Object)
            schema.methods.forEachIndexed { index, method ->
                emitDispatcherMethod(clb, ctx, method, index)
            }
            schema.handles.forEach { handle ->
                handle.methods.forEachIndexed { methodIndex, method ->
                    RuntimeHandleClassGenerator.emitHandleDispatcherMethod(clb, ctx, handle, method, methodIndex)
                }
            }
            emitDispatchSwitch(clb, ctx, schema, hasAdapters)
            helperEmitter.flush(clb)
        }
    }

    private fun emitDispatchSwitch(
        clb: ClassBuilder,
        ctx: DispatcherCtx,
        schema: RuntimeServiceSchema,
        hasAdapters: Boolean,
    ) {
        val switchMtd =
            when {
                ctx.hasCallbacks && hasAdapters -> MTD_DISPATCH_CALLBACK_ADAPTED
                ctx.hasCallbacks -> MTD_DISPATCH_CALLBACK
                hasAdapters -> MTD_DISPATCH_ADAPTED
                else -> MTD_DISPATCH
            }
        val targetMtd = ctx.dispatchMethodMtd(CD_BYTE_ARRAY)
        val targets =
            buildList {
                schema.methods.forEachIndexed { index, method -> add(method.id to "dispatchMethod_$index") }
                schema.handles.forEach { handle ->
                    handle.methods.forEachIndexed { methodIndex, method ->
                        add(method.id to RuntimeHandleClassGenerator.handleDispatchMethodName(handle.index, methodIndex))
                    }
                }
            }.sortedBy { it.first }
        clb.withMethodBody("dispatch", switchMtd, ACC_PUBLIC or ACC_STATIC) { cb ->
            val defaultLabel = cb.newLabel()
            val labels = targets.map { cb.newLabel() }
            val cases = targets.mapIndexed { idx, entry -> SwitchCase.of(entry.first, labels[idx]) }
            cb.iload(cb.parameterSlot(DISPATCH_METHOD_ID_PARAM))
            cb.lookupswitch(defaultLabel, cases)
            targets.forEachIndexed { idx, entry ->
                cb.labelBinding(labels[idx])
                cb.aload(cb.parameterSlot(0))
                cb.aload(cb.parameterSlot(DISPATCH_PAYLOAD_PARAM))
                cb.aload(cb.parameterSlot(DISPATCH_GRANTED_PARAM))
                if (ctx.hasCallbacks) cb.aload(cb.parameterSlot(DISPATCH_CALLBACK_PARAM))
                if (hasAdapters) cb.aload(cb.parameterSlot(ctx.dispatchAdaptersParam))
                cb.invokestatic(ctx.dispatcherDesc, entry.second, targetMtd)
                cb.areturn()
            }
            cb.labelBinding(defaultLabel)
            emitThrowMalformed(cb, "unknown runtime portal method")
        }
    }

    private fun emitDispatcherMethod(
        clb: ClassBuilder,
        ctx: DispatcherCtx,
        method: RuntimeMethodSchema,
        methodIndex: Int,
    ) {
        val mtd = ctx.dispatchMethodMtd(CD_BYTE_ARRAY)
        val contractDesc = classDescOf(ctx.contract)
        val suspendTargetName = if (method.isSuspend) emitSuspendTargetHelper(clb, contractDesc, method, "invokeSuspendTarget_$methodIndex") else null
        val catchEntries =
            orderMostSpecificFirst(
                method.declaredExceptions.withIndex().filter { Exception::class.java.isAssignableFrom(it.value) },
            )
        val hasAuxiliary =
            method.replyKind is Kind.Blob ||
                method.parameters.any { it.kind is Kind.Blob || it.kind is Kind.InputSnapshot }
        if (hasAuxiliary) {
            val target = DispatchMethodSpec(ctx.contract, method, methodIndex, mtd, contractDesc, suspendTargetName, catchEntries)
            emitAuxiliaryDispatcherMethod(clb, ctx, target)
            return
        }
        clb.withMethodBody("dispatchMethod_$methodIndex", mtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val callbackSinkSlot = if (ctx.hasCallbacks) cb.parameterSlot(DISPATCH_METHOD_CALLBACK_PARAM) else -1
            val adaptersSlot = if (ctx.adapterCtx.hasAdapters) cb.parameterSlot(ctx.methodAdaptersParam) else -1
            val readerSlot = emitDispatcherReaderSetup(cb, "${ctx.contract.name}.${method.method.name}", method.capabilityCount, hasAuxiliary = false)
            val (argSlots, argDeferred) = emitDecodeParameters(cb, ctx, method, readerSlot, callbackSinkSlot, adaptersSlot)
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
            emitGuardedTargetCall(
                cb,
                ctx.dispatcherDesc,
                contractDesc,
                method,
                suspendTargetName,
                catchEntries,
                TargetCallSlots(argSlots, argDeferred, adaptersSlot, -1),
                ctx.helpers,
                ctx.handleTypeIds,
            )
        }
    }

    private class DispatchMethodSpec(
        val contract: Class<*>,
        val method: RuntimeMethodSchema,
        val methodIndex: Int,
        val mtd: MethodTypeDesc,
        val contractDesc: ClassDesc,
        val suspendTargetName: String?,
        val catchEntries: List<IndexedValue<Class<out Throwable>>>,
    )

    private fun emitAuxiliaryDispatcherMethod(
        clb: ClassBuilder,
        ctx: DispatcherCtx,
        spec: DispatchMethodSpec,
    ) {
        val bodyMtd = ctx.dispatchMethodMtd(CD_READER)
        val bodyName = "dispatchMethodBody_${spec.methodIndex}"
        clb.withMethodBody(bodyName, bodyMtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val callbackSinkSlot = if (ctx.hasCallbacks) cb.parameterSlot(DISPATCH_METHOD_CALLBACK_PARAM) else -1
            val adaptersSlot = if (ctx.adapterCtx.hasAdapters) cb.parameterSlot(ctx.methodAdaptersParam) else -1
            val readerSlot = cb.parameterSlot(1)
            val (argSlots, argDeferred) = emitDecodeParameters(cb, ctx, spec.method, readerSlot, callbackSinkSlot, adaptersSlot)
            val outboundSlotLocal =
                if (spec.method.replyKind is Kind.Blob) {
                    cb.aload(readerSlot)
                    cb.invokestatic(CD_AUX_CODEC, "consumeOutboundBlobSlot", MTD_CONSUME_OUTBOUND_BLOB_SLOT)
                    cb.allocateLocal(TypeKind.REFERENCE).also { cb.astore(it) }
                } else {
                    -1
                }
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
            emitGuardedTargetCall(
                cb,
                ctx.dispatcherDesc,
                spec.contractDesc,
                spec.method,
                spec.suspendTargetName,
                spec.catchEntries,
                TargetCallSlots(argSlots, argDeferred, adaptersSlot, outboundSlotLocal),
                ctx.helpers,
                ctx.handleTypeIds,
            )
        }
        emitAuxiliaryBodyDispatch(
            clb = clb,
            ctx = ctx,
            dispatchName = "dispatchMethod_${spec.methodIndex}",
            dispatchMtd = spec.mtd,
            bodyName = bodyName,
            bodyMtd = bodyMtd,
            methodContext = "${spec.contract.name}.${spec.method.method.name}",
            capabilityCount = spec.method.capabilityCount,
        )
    }

    internal fun emitAuxiliaryBodyDispatch(
        clb: ClassBuilder,
        ctx: DispatcherCtx,
        dispatchName: String,
        dispatchMtd: MethodTypeDesc,
        bodyName: String,
        bodyMtd: MethodTypeDesc,
        methodContext: String,
        capabilityCount: Int,
    ) {
        clb.withMethodBody(dispatchName, dispatchMtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val readerSlot = emitDispatcherReaderSetup(cb, methodContext, capabilityCount, hasAuxiliary = true)
            val tryStart = cb.newLabel()
            val tryEnd = cb.newLabel()
            val catchAll = cb.newLabel()
            cb.labelBinding(tryStart)
            cb.aload(cb.parameterSlot(0))
            cb.aload(readerSlot)
            cb.aload(cb.parameterSlot(DISPATCH_METHOD_GRANTED_PARAM))
            if (ctx.hasCallbacks) cb.aload(cb.parameterSlot(DISPATCH_METHOD_CALLBACK_PARAM))
            if (ctx.adapterCtx.hasAdapters) cb.aload(cb.parameterSlot(ctx.methodAdaptersParam))
            cb.invokestatic(ctx.dispatcherDesc, bodyName, bodyMtd)
            cb.labelBinding(tryEnd)
            val resultSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(resultSlot)
            cb.aload(readerSlot)
            cb.invokestatic(CD_AUX_CODEC, "closeAuxiliaryBlobs", MethodTypeDesc.of(CD_VOID, CD_READER))
            cb.aload(resultSlot)
            cb.areturn()
            cb.labelBinding(catchAll)
            val errSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(errSlot)
            cb.aload(readerSlot)
            cb.invokestatic(CD_AUX_CODEC, "closeAuxiliaryBlobs", MethodTypeDesc.of(CD_VOID, CD_READER))
            cb.aload(errSlot)
            cb.athrow()
            cb.exceptionCatchAll(tryStart, tryEnd, catchAll)
        }
    }

    internal fun emitDispatcherReaderSetup(
        cb: CodeBuilder,
        methodContext: String,
        capabilityCount: Int,
        hasAuxiliary: Boolean,
    ): Int {
        cb.getstatic(CD_CODEC, "INSTANCE", CD_CODEC)
        cb.aload(cb.parameterSlot(DISPATCH_METHOD_GRANTED_PARAM))
        cb.invokeinterface(CD_LIST, "size", MethodTypeDesc.of(CD_INT))
        cb.loadConstant(capabilityCount)
        cb.ldcString(methodContext)
        val countCheck = if (hasAuxiliary) "requireMinCapabilityCount" else "requireCapabilityCount"
        cb.invokevirtual(CD_CODEC, countCheck, MethodTypeDesc.of(CD_VOID, CD_INT, CD_INT, CD_STRING))

        cb.new_(CD_READER)
        cb.dup()
        cb.aload(cb.parameterSlot(1))
        cb.ldcString(methodContext)
        cb.invokespecial(CD_READER, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_BYTE_ARRAY, CD_STRING))
        if (hasAuxiliary) {
            cb.aload(cb.parameterSlot(DISPATCH_METHOD_GRANTED_PARAM))
            cb.loadConstant(capabilityCount)
            cb.invokestatic(CD_AUX_CODEC, "withAuxiliaryDescriptors", MethodTypeDesc.of(CD_READER, CD_READER, CD_LIST, CD_INT))
        }
        val readerSlot = cb.allocateLocal(TypeKind.REFERENCE)
        cb.astore(readerSlot)
        return readerSlot
    }

    internal fun emitDecodeParameters(
        cb: CodeBuilder,
        ctx: DispatcherCtx,
        method: RuntimeMethodSchema,
        readerSlot: Int,
        callbackSinkSlot: Int,
        adaptersSlot: Int,
    ): Pair<IntArray, BooleanArray> {
        var fdSlot = 0
        var cbSlot = 0
        val argSlots = IntArray(method.parameters.size)
        val argDeferred = BooleanArray(method.parameters.size)
        method.parameters.forEachIndexed { index, param ->
            val localSlot = cb.allocateLocal(TypeKind.REFERENCE)
            argSlots[index] = localSlot
            when (val kind = param.kind) {
                Kind.ReadFd -> {
                    cb.aload(cb.parameterSlot(DISPATCH_METHOD_GRANTED_PARAM))
                    cb.loadConstant(fdSlot++)
                    cb.invokeinterface(CD_LIST, "get", MethodTypeDesc.of(CD_OBJECT, CD_INT))
                    cb.checkcast(CD_READ_FD)
                    cb.astore(localSlot)
                }
                is Kind.CallbackT -> {
                    check(callbackSinkSlot >= 0) { "missing callback sink slot for ${method.method.name}" }
                    val nonNullLabel = cb.newLabel()
                    cb.aload(callbackSinkSlot)
                    cb.ifnonnull(nonNullLabel)
                    emitThrowMalformed(cb, "missing worker callback sink for ${method.method.declaringClass.name}.${method.method.name}")
                    cb.labelBinding(nonNullLabel)
                    val proxyDesc = ctx.callbackProxyDescs.getValue(param.type as Class<*>)
                    cb.new_(proxyDesc)
                    cb.dup()
                    cb.aload(callbackSinkSlot)
                    cb.loadConstant(cbSlot++)
                    ctx.adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.invokespecial(proxyDesc, ConstantDescs.INIT_NAME, RuntimeCallbackWorkerEmitter.proxyConstructorMtd(ctx.adapterCtx.hasAdapters))
                    cb.astore(localSlot)
                }
                Kind.Blob, is Kind.InputSnapshot, is Kind.Value -> {
                    val deferred = containsRecord(kind)
                    argDeferred[index] = deferred
                    val readFnName = ctx.helpers.emitParamReadFn(kind, param.nullable, deferred)
                    cb.aload(readerSlot)
                    cb.ldcString(param.sourceName)
                    ctx.adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.aload(readerSlot)
                    emitLambda(cb, ctx.dispatcherDesc, "invoke", ctx.adapterCtx.readFactoryType, MTD_FN0_SAM, readFnName, ctx.adapterCtx.readImplType)
                    cb.invokevirtual(CD_READER, "inContext", MethodTypeDesc.of(CD_OBJECT, CD_STRING, CD_FUNCTION0))
                    cb.astore(localSlot)
                }
            }
        }
        return argSlots to argDeferred
    }

    internal class TargetCallSlots(
        val argSlots: IntArray,
        val argDeferred: BooleanArray,
        val adaptersSlot: Int,
        val outboundSlotLocal: Int,
        val targetSlot: Int = -1,
    )

    internal fun emitGuardedTargetCall(
        cb: CodeBuilder,
        dispatcherDesc: ClassDesc,
        contractDesc: ClassDesc,
        method: RuntimeMethodSchema,
        suspendTargetName: String?,
        catchEntries: List<IndexedValue<Class<out Throwable>>>,
        slots: TargetCallSlots,
        helpers: RuntimeCodecHelperEmitter,
        handleTypeIds: Map<Class<*>, Int> = emptyMap(),
    ) {
        val tryStart = if (catchEntries.isNotEmpty()) cb.newLabel() else null
        val tryEnd = if (catchEntries.isNotEmpty()) cb.newLabel() else null
        if (tryStart != null) cb.labelBinding(tryStart)
        if (suspendTargetName != null) {
            emitInvokeSuspendTarget(cb, dispatcherDesc, contractDesc, method, suspendTargetName, slots)
        } else {
            emitInvokeDirectTarget(cb, contractDesc, method, slots)
        }
        if (tryEnd != null) cb.labelBinding(tryEnd)
        emitDispatcherReturn(cb, slots.adaptersSlot, slots.outboundSlotLocal, method, helpers, handleTypeIds)
        if (tryStart != null && tryEnd != null) {
            catchEntries.forEach { entry ->
                val handler = cb.newLabel()
                cb.labelBinding(handler)
                val exSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(exSlot)
                cb.aload(exSlot)
                cb.loadConstant(entry.index)
                cb.invokestatic(CD_EXCEPTION_MAPPER, "wrapDeclared", MTD_WRAP_DECLARED)
                cb.pop()
                cb.aload(exSlot)
                cb.athrow()
                cb.exceptionCatch(tryStart, tryEnd, handler, classDescOf(entry.value))
            }
        }
    }

    private fun emitInvokeDirectTarget(
        cb: CodeBuilder,
        contractDesc: ClassDesc,
        method: RuntimeMethodSchema,
        slots: TargetCallSlots,
    ) {
        if (slots.targetSlot >= 0) {
            cb.aload(slots.targetSlot)
        } else {
            cb.aload(cb.parameterSlot(0))
            cb.checkcast(contractDesc)
        }
        method.parameters.forEachIndexed { index, _ ->
            cb.aload(slots.argSlots[index])
            if (slots.argDeferred[index]) {
                cb.checkcast(CD_FUNCTION0)
                cb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
            }
            emitUnboxOrCast(cb, method.method.parameterTypes[index])
        }
        cb.invokeinterface(contractDesc, method.method.name, methodTypeDescOf(method.method))
    }

    internal fun emitSuspendTargetHelper(
        clb: ClassBuilder,
        contractDesc: ClassDesc,
        method: RuntimeMethodSchema,
        helperName: String,
    ): String {
        val businessDescs = method.parameters.indices.map { classDescOf(method.method.parameterTypes[it]) }
        val helperType = MethodTypeDesc.of(CD_OBJECT, listOf(contractDesc) + businessDescs + CD_CONTINUATION)
        clb.withMethodBody(helperName, helperType, ACC_PRIVATE or ACC_STATIC) { cb ->
            cb.aload(cb.parameterSlot(0))
            businessDescs.forEachIndexed { idx, desc ->
                cb.loadLocal(TypeKind.from(desc), cb.parameterSlot(1 + idx))
            }
            cb.aload(cb.parameterSlot(1 + businessDescs.size))
            cb.invokeinterface(contractDesc, method.method.name, methodTypeDescOf(method.method))
            cb.areturn()
        }
        return helperName
    }

    private fun emitInvokeSuspendTarget(
        cb: CodeBuilder,
        dispatcherDesc: ClassDesc,
        contractDesc: ClassDesc,
        method: RuntimeMethodSchema,
        helperName: String,
        slots: TargetCallSlots,
    ) {
        val businessDescs = method.parameters.indices.map { classDescOf(method.method.parameterTypes[it]) }
        val helperType = MethodTypeDesc.of(CD_OBJECT, listOf(contractDesc) + businessDescs + CD_CONTINUATION)
        val factoryType = MethodTypeDesc.of(CD_FUNCTION1, listOf(contractDesc) + businessDescs)
        emitLoadArgsForSuspend(cb, contractDesc, method, slots)
        emitLambda(
            cb = cb,
            owner = dispatcherDesc,
            interfaceMethodName = "invoke",
            factoryType = factoryType,
            samMethodType = MTD_FN1_SAM,
            implName = helperName,
            implType = helperType,
            instantiatedType = MethodTypeDesc.of(CD_OBJECT, CD_CONTINUATION),
        )
        cb.invokestatic(CD_SUSPEND_BRIDGE, "invokeWorkerSuspend", MTD_SUSPEND_WORKER)
    }

    private fun emitLoadArgsForSuspend(
        cb: CodeBuilder,
        contractDesc: ClassDesc,
        method: RuntimeMethodSchema,
        slots: TargetCallSlots,
    ) {
        if (slots.targetSlot >= 0) {
            cb.aload(slots.targetSlot)
        } else {
            cb.aload(cb.parameterSlot(0))
            cb.checkcast(contractDesc)
        }
        method.parameters.forEachIndexed { index, _ ->
            cb.aload(slots.argSlots[index])
            if (slots.argDeferred[index]) {
                cb.checkcast(CD_FUNCTION0)
                cb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
            }
            emitUnboxOrCast(cb, method.method.parameterTypes[index])
        }
    }

    private fun emitDispatcherReturn(
        cb: CodeBuilder,
        adaptersSlot: Int,
        outboundSlotLocal: Int,
        method: RuntimeMethodSchema,
        helpers: RuntimeCodecHelperEmitter,
        handleTypeIds: Map<Class<*>, Int>,
    ) {
        when (val replyKind = method.replyKind) {
            Kind.UnitT -> {
                if (method.isSuspend) cb.pop()
                cb.iconst_0()
                cb.newarray(TypeKind.BYTE)
                cb.areturn()
            }
            Kind.Blob -> {
                cb.checkcast(CD_PORTAL_BLOB)
                val blobLocal = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(blobLocal)
                cb.aload(outboundSlotLocal)
                cb.aload(blobLocal)
                cb.invokestatic(CD_AUX_CODEC, "encodeOutboundBlob", MTD_ENCODE_OUTBOUND_BLOB)
                cb.areturn()
            }
            is Kind.HandleT -> {
                val handleTypeId = handleTypeIds.getValue(method.replyType as Class<*>)
                cb.loadConstant(handleTypeId)
                cb.invokestatic(CD_HANDLE_TABLE_SCOPE, "registerAndEncode", MTD_HANDLE_REGISTER_ENCODE)
                cb.areturn()
            }
            is Kind.Value -> {
                emitBox(cb, method.method.returnType)
                val returnSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(returnSlot)
                cb.invokestatic(CD_WRITER, "forReply", MethodTypeDesc.of(CD_WRITER))
                val writerSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(writerSlot)
                helpers.emitEncodeValue(cb, adaptersSlot, writerSlot, returnSlot, replyKind, method.replyNullable)
                cb.aload(writerSlot)
                cb.invokevirtual(CD_WRITER, "toByteArray", MethodTypeDesc.of(CD_BYTE_ARRAY))
                cb.areturn()
            }
        }
    }
}
