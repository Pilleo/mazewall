package io.mazewall.portal.spi.schema

import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_AUX_CODEC
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CODEC
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CONTINUATION
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_EXCEPTION_MAPPER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MALFORMED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_PORTAL_BLOB
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READ_FD
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SUSPEND_BRIDGE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_CONSUME_OUTBOUND_BLOB_SLOT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_DISPATCH
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_DISPATCH_ADAPTED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_ENCODE_OUTBOUND_BLOB
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN1_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_SUSPEND_WORKER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_VOID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_WRAP_DECLARED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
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
    private const val DISPATCH_ADAPTERS_PARAM = 4
    private const val DISPATCH_METHOD_GRANTED_PARAM = 2
    private const val DISPATCH_METHOD_ADAPTERS_PARAM = 3

    fun buildDispatcherBytes(
        schema: RuntimeServiceSchema,
        dispatcherDesc: ClassDesc,
        hasAdapters: Boolean,
    ): ByteArray {
        val contract = schema.service
        val adapterCtx = RuntimeAdapterCodecCtx(schema.adapterIndexById)
        val helperEmitter = RuntimeCodecHelperEmitter(dispatcherDesc, contract.classLoader, adapterCtx)
        return RuntimeCodecClassGenerator.classFileFor(contract.classLoader).build(dispatcherDesc) { clb ->
            clb.withFlags(ACC_PUBLIC or ACC_FINAL or ACC_SUPER)
            clb.withSuperclass(ConstantDescs.CD_Object)
            schema.methods.forEachIndexed { index, method ->
                emitDispatcherMethod(clb, dispatcherDesc, contract, method, index, adapterCtx, helperEmitter)
            }
            emitDispatchSwitch(clb, dispatcherDesc, schema.methods, hasAdapters)
            helperEmitter.flush(clb)
        }
    }

    private fun emitDispatchSwitch(
        clb: ClassBuilder,
        dispatcherDesc: ClassDesc,
        methods: List<RuntimeMethodSchema>,
        hasAdapters: Boolean,
    ) {
        val switchMtd = if (hasAdapters) MTD_DISPATCH_ADAPTED else MTD_DISPATCH
        val targetMtd =
            if (hasAdapters) {
                MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_BYTE_ARRAY, CD_LIST, CD_ADAPTER_ARRAY)
            } else {
                MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_BYTE_ARRAY, CD_LIST)
            }
        clb.withMethodBody("dispatch", switchMtd, ACC_PUBLIC or ACC_STATIC) { cb ->
            val defaultLabel = cb.newLabel()
            val sorted = methods.withIndex().sortedBy { it.value.id }
            val labels = sorted.map { cb.newLabel() }
            val cases = sorted.mapIndexed { idx, entry -> SwitchCase.of(entry.value.id, labels[idx]) }
            cb.iload(cb.parameterSlot(DISPATCH_METHOD_ID_PARAM))
            cb.lookupswitch(defaultLabel, cases)
            sorted.forEachIndexed { idx, entry ->
                cb.labelBinding(labels[idx])
                cb.aload(cb.parameterSlot(0))
                cb.aload(cb.parameterSlot(DISPATCH_PAYLOAD_PARAM))
                cb.aload(cb.parameterSlot(DISPATCH_GRANTED_PARAM))
                if (hasAdapters) cb.aload(cb.parameterSlot(DISPATCH_ADAPTERS_PARAM))
                cb.invokestatic(dispatcherDesc, "dispatchMethod_${entry.index}", targetMtd)
                cb.areturn()
            }
            cb.labelBinding(defaultLabel)
            cb.new_(CD_MALFORMED)
            cb.dup()
            cb.ldcString("unknown runtime portal method")
            cb.aconst_null()
            cb.aconst_null()
            cb.invokespecial(CD_MALFORMED, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_STRING, CD_STRING, ConstantDescs.CD_Throwable))
            cb.athrow()
        }
    }

    private fun emitDispatcherMethod(
        clb: ClassBuilder,
        dispatcherDesc: ClassDesc,
        contract: Class<*>,
        method: RuntimeMethodSchema,
        methodIndex: Int,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val mtd =
            if (adapterCtx.hasAdapters) {
                MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_BYTE_ARRAY, CD_LIST, CD_ADAPTER_ARRAY)
            } else {
                MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_BYTE_ARRAY, CD_LIST)
            }
        val contractDesc = classDescOf(contract)
        val suspendTargetName = if (method.isSuspend) emitSuspendTargetHelper(clb, contractDesc, method, methodIndex) else null
        val catchEntries =
            orderMostSpecificFirst(
                method.declaredExceptions.withIndex().filter { Exception::class.java.isAssignableFrom(it.value) },
            )
        val hasAuxiliary =
            method.replyKind is Kind.Blob ||
                method.parameters.any { it.kind is Kind.Blob || it.kind is Kind.InputSnapshot }
        if (hasAuxiliary) {
            val target = DispatchMethodSpec(contract, method, methodIndex, mtd, contractDesc, suspendTargetName, catchEntries)
            emitAuxiliaryDispatcherMethod(clb, dispatcherDesc, target, adapterCtx, helpers)
            return
        }
        clb.withMethodBody("dispatchMethod_$methodIndex", mtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = if (adapterCtx.hasAdapters) cb.parameterSlot(DISPATCH_METHOD_ADAPTERS_PARAM) else -1
            val readerSlot = emitDispatcherReaderSetup(cb, "${contract.name}.${method.method.name}", method.capabilityCount, hasAuxiliary = false)
            val (argSlots, argDeferred) = emitDecodeParameters(cb, dispatcherDesc, method, readerSlot, adaptersSlot, adapterCtx, helpers)
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
            emitGuardedTargetCall(
                cb,
                dispatcherDesc,
                contractDesc,
                method,
                suspendTargetName,
                catchEntries,
                TargetCallSlots(argSlots, argDeferred, adaptersSlot, -1),
                helpers,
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
        dispatcherDesc: ClassDesc,
        spec: DispatchMethodSpec,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val bodyMtd =
            if (adapterCtx.hasAdapters) {
                MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_READER, CD_LIST, CD_ADAPTER_ARRAY)
            } else {
                MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_READER, CD_LIST)
            }
        val bodyName = "dispatchMethodBody_${spec.methodIndex}"
        clb.withMethodBody(bodyName, bodyMtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = if (adapterCtx.hasAdapters) cb.parameterSlot(DISPATCH_METHOD_ADAPTERS_PARAM) else -1
            val readerSlot = cb.parameterSlot(1)
            val (argSlots, argDeferred) = emitDecodeParameters(cb, dispatcherDesc, spec.method, readerSlot, adaptersSlot, adapterCtx, helpers)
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
                dispatcherDesc,
                spec.contractDesc,
                spec.method,
                spec.suspendTargetName,
                spec.catchEntries,
                TargetCallSlots(argSlots, argDeferred, adaptersSlot, outboundSlotLocal),
                helpers,
            )
        }
        clb.withMethodBody("dispatchMethod_${spec.methodIndex}", spec.mtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val readerSlot = emitDispatcherReaderSetup(cb, "${spec.contract.name}.${spec.method.method.name}", spec.method.capabilityCount, hasAuxiliary = true)
            val tryStart = cb.newLabel()
            val tryEnd = cb.newLabel()
            val catchAll = cb.newLabel()
            cb.labelBinding(tryStart)
            cb.aload(cb.parameterSlot(0))
            cb.aload(readerSlot)
            cb.aload(cb.parameterSlot(DISPATCH_METHOD_GRANTED_PARAM))
            if (adapterCtx.hasAdapters) cb.aload(cb.parameterSlot(DISPATCH_METHOD_ADAPTERS_PARAM))
            cb.invokestatic(dispatcherDesc, bodyName, bodyMtd)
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

    private fun emitDispatcherReaderSetup(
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

    private fun emitDecodeParameters(
        cb: CodeBuilder,
        dispatcherDesc: ClassDesc,
        method: RuntimeMethodSchema,
        readerSlot: Int,
        adaptersSlot: Int,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ): Pair<IntArray, BooleanArray> {
        var fdSlot = 0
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
                Kind.Blob, is Kind.InputSnapshot, is Kind.Value -> {
                    val deferred = containsRecord(kind)
                    argDeferred[index] = deferred
                    val readFnName = helpers.emitParamReadFn(kind, param.nullable, deferred)
                    cb.aload(readerSlot)
                    cb.ldcString(param.sourceName)
                    adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.aload(readerSlot)
                    emitLambda(cb, dispatcherDesc, "invoke", adapterCtx.readFactoryType, MTD_FN0_SAM, readFnName, adapterCtx.readImplType)
                    cb.invokevirtual(CD_READER, "inContext", MethodTypeDesc.of(CD_OBJECT, CD_STRING, CD_FUNCTION0))
                    cb.astore(localSlot)
                }
            }
        }
        return argSlots to argDeferred
    }

    private class TargetCallSlots(
        val argSlots: IntArray,
        val argDeferred: BooleanArray,
        val adaptersSlot: Int,
        val outboundSlotLocal: Int,
    )

    private fun emitGuardedTargetCall(
        cb: CodeBuilder,
        dispatcherDesc: ClassDesc,
        contractDesc: ClassDesc,
        method: RuntimeMethodSchema,
        suspendTargetName: String?,
        catchEntries: List<IndexedValue<Class<out Throwable>>>,
        slots: TargetCallSlots,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val tryStart = if (catchEntries.isNotEmpty()) cb.newLabel() else null
        val tryEnd = if (catchEntries.isNotEmpty()) cb.newLabel() else null
        if (tryStart != null) cb.labelBinding(tryStart)
        if (suspendTargetName != null) {
            emitInvokeSuspendTarget(cb, dispatcherDesc, contractDesc, method, suspendTargetName, slots.argSlots, slots.argDeferred)
        } else {
            emitInvokeDirectTarget(cb, contractDesc, method, slots.argSlots, slots.argDeferred)
        }
        if (tryEnd != null) cb.labelBinding(tryEnd)
        emitDispatcherReturn(cb, slots.adaptersSlot, slots.outboundSlotLocal, method, helpers)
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
        argSlots: IntArray,
        argDeferred: BooleanArray,
    ) {
        cb.aload(cb.parameterSlot(0))
        cb.checkcast(contractDesc)
        method.parameters.forEachIndexed { index, _ ->
            cb.aload(argSlots[index])
            if (argDeferred[index]) {
                cb.checkcast(CD_FUNCTION0)
                cb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
            }
            emitUnboxOrCast(cb, method.method.parameterTypes[index])
        }
        cb.invokeinterface(contractDesc, method.method.name, methodTypeDescOf(method.method))
    }

    private fun emitSuspendTargetHelper(
        clb: ClassBuilder,
        contractDesc: ClassDesc,
        method: RuntimeMethodSchema,
        methodIndex: Int,
    ): String {
        val helperName = "invokeSuspendTarget_$methodIndex"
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
        argSlots: IntArray,
        argDeferred: BooleanArray,
    ) {
        val businessDescs = method.parameters.indices.map { classDescOf(method.method.parameterTypes[it]) }
        val helperType = MethodTypeDesc.of(CD_OBJECT, listOf(contractDesc) + businessDescs + CD_CONTINUATION)
        val factoryType = MethodTypeDesc.of(CD_FUNCTION1, listOf(contractDesc) + businessDescs)
        emitLoadArgsForSuspend(cb, contractDesc, method, argSlots, argDeferred)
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
        argSlots: IntArray,
        argDeferred: BooleanArray,
    ) {
        cb.aload(cb.parameterSlot(0))
        cb.checkcast(contractDesc)
        method.parameters.forEachIndexed { index, _ ->
            cb.aload(argSlots[index])
            if (argDeferred[index]) {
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
