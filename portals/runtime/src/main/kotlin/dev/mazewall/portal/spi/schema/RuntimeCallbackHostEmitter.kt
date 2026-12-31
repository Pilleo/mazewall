// @ref: docs/architecture/portals.md
@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [classfile-synthesis] Inspects reflected @PortalCallback interface methods for JDK Class-File bytecode emission.

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CALLBACK_DISPATCHER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CALLBACK_OUTCOME_DECLARED_ERROR
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CALLBACK_OUTCOME_OK
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CALLBACK_SPEC
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CALLBACK_WIRE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_REPLY_BUDGET_PROFILE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_THROWABLE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_CALLBACK_DISPATCHER_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_CALLBACK_SPEC_INIT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitRequireNonNull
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

/**
 * Emits host-side two-phase `@PortalCallback` dispatcher helpers into synthesized portal stubs.
 *
 * Phase 1 (`decodeCallback_*`) decodes untrusted arguments, checks `reader.requireExhausted()`,
 * and materializes any deferred DTOs while the per-hop `PortalReplyBudget.Meter` is active.
 * Phase 2 (`invokeCallback_*`) runs as the returned `Function0<PortalCallbackOutcome>` strictly
 * AFTER the broker retires the per-hop reservation.
 */
internal object RuntimeCallbackHostEmitter {
    private const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
    private const val ACC_STATIC = ClassFile.ACC_STATIC

    fun dispatcherMethodName(methodIndex: Int): String = "dispatchCallback_$methodIndex"

    fun emitCallbackHelpers(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        method: RuntimeMethodSchema,
        methodIndex: Int,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val slots = method.callbackSlots
        if (slots.isEmpty()) return
        slots.forEach { slot ->
            slot.methods.forEach { cbMethod ->
                emitCallbackMethodPair(clb, stubDesc, methodIndex, slot, cbMethod, adapterCtx, helpers)
            }
        }
        emitDispatchRouter(clb, stubDesc, method, methodIndex, adapterCtx)
    }

    fun emitRequireCallbackParamsNonNull(
        cb: CodeBuilder,
        method: RuntimeMethodSchema,
        loadParam: (Int) -> Unit,
    ) {
        method.callbackSlots.forEach { slot ->
            loadParam(slot.parameterIndex)
            emitRequireNonNull(cb)
        }
    }

    fun emitBuildCallbackSpec(
        cb: CodeBuilder,
        stubDesc: ClassDesc,
        method: RuntimeMethodSchema,
        methodIndex: Int,
        hasAdapters: Boolean,
        loadAdapters: () -> Unit,
        loadParam: (Int) -> Unit,
    ) {
        val adapterPrefix = if (hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
        val cbDescs = method.callbackSlots.map { classDescOf(it.callbackInterface) }
        val capturedDescs = adapterPrefix + cbDescs
        val implType = MethodTypeDesc.of(CD_FUNCTION0, capturedDescs + CD_READER + CD_INT)
        cb.new_(CD_CALLBACK_SPEC)
        cb.dup()
        if (hasAdapters) loadAdapters()
        method.callbackSlots.forEach { slot ->
            loadParam(slot.parameterIndex)
            val erasedParam = method.method.parameterTypes[slot.parameterIndex]
            if (erasedParam != slot.callbackInterface) {
                cb.checkcast(classDescOf(slot.callbackInterface))
            }
        }
        emitLambda(
            cb = cb,
            owner = stubDesc,
            interfaceMethodName = "decode",
            factoryType = MethodTypeDesc.of(CD_CALLBACK_DISPATCHER, capturedDescs),
            samMethodType = MTD_CALLBACK_DISPATCHER_SAM,
            implName = dispatcherMethodName(methodIndex),
            implType = implType,
            instantiatedType = MTD_CALLBACK_DISPATCHER_SAM,
        )
        cb.getstatic(CD_REPLY_BUDGET_PROFILE, method.callbackArgumentBudgetProfile.name, CD_REPLY_BUDGET_PROFILE)
        cb.invokespecial(CD_CALLBACK_SPEC, ConstantDescs.INIT_NAME, MTD_CALLBACK_SPEC_INIT)
    }

    private fun emitDispatchRouter(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        method: RuntimeMethodSchema,
        methodIndex: Int,
        adapterCtx: RuntimeAdapterCodecCtx,
    ) {
        val adapterPrefix = if (adapterCtx.hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
        val cbDescs = method.callbackSlots.map { classDescOf(it.callbackInterface) }
        val routerType = MethodTypeDesc.of(CD_FUNCTION0, adapterPrefix + cbDescs + CD_READER + CD_INT)
        clb.withMethodBody(dispatcherMethodName(methodIndex), routerType, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = adapterCtx.adaptersSlot(cb)
            val cbOffset = if (adapterCtx.hasAdapters) 1 else 0
            val readerSlot = cb.parameterSlot(cbOffset + cbDescs.size)
            val maxRespSlot = cb.parameterSlot(cbOffset + cbDescs.size + 1)

            val slotIdxLocal = cb.allocateLocal(TypeKind.INT)
            val methodIdxLocal = cb.allocateLocal(TypeKind.INT)
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "varint", MethodTypeDesc.of(CD_INT))
            cb.istore(slotIdxLocal)
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "varint", MethodTypeDesc.of(CD_INT))
            cb.istore(methodIdxLocal)

            val defaultSlotLabel = cb.newLabel()
            val slotLabels = method.callbackSlots.map { cb.newLabel() }
            val slotCases = method.callbackSlots.mapIndexed { idx, _ -> SwitchCase.of(idx, slotLabels[idx]) }
            cb.iload(slotIdxLocal)
            cb.tableswitch(0, method.callbackSlots.size - 1, defaultSlotLabel, slotCases)

            method.callbackSlots.forEachIndexed { sIdx, slot ->
                cb.labelBinding(slotLabels[sIdx])
                val cbParamSlot = cb.parameterSlot(cbOffset + sIdx)
                val cbDesc = cbDescs[sIdx]
                val defaultMethodLabel = cb.newLabel()
                val methodLabels = slot.methods.map { cb.newLabel() }
                val methodCases = slot.methods.mapIndexed { mIdx, _ -> SwitchCase.of(mIdx, methodLabels[mIdx]) }
                cb.iload(methodIdxLocal)
                cb.tableswitch(0, slot.methods.size - 1, defaultMethodLabel, methodCases)

                slot.methods.forEachIndexed { mIdx, _ ->
                    cb.labelBinding(methodLabels[mIdx])
                    adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.aload(cbParamSlot)
                    cb.aload(readerSlot)
                    cb.iload(maxRespSlot)
                    val decodeMtd = MethodTypeDesc.of(CD_FUNCTION0, adapterPrefix + cbDesc + CD_READER + CD_INT)
                    cb.invokestatic(stubDesc, decodeMethodName(methodIndex, sIdx, mIdx), decodeMtd)
                    cb.areturn()
                }
                cb.labelBinding(defaultMethodLabel)
                emitThrowMalformed(cb, "callback method index out of range for ${slot.callbackInterface.name}")
            }
            cb.labelBinding(defaultSlotLabel)
            emitThrowMalformed(cb, "callback slot index out of range for ${method.method.declaringClass.name}.${method.method.name}")
        }
    }

    private fun emitCallbackMethodPair(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        methodIndex: Int,
        slot: RuntimeCallbackSlotSchema,
        cbMethod: RuntimeCallbackMethodSchema,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val cbDesc = classDescOf(slot.callbackInterface)
        val adapterPrefix = if (adapterCtx.hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
        val paramTypes = cbMethod.method.parameterTypes
        val paramDescs = paramTypes.map(::classDescOf)
        val invokeName = invokeMethodName(methodIndex, slot.slotIndex, cbMethod.index)
        val invokeParamDescs = adapterPrefix + cbDesc + paramDescs + CD_INT
        val invokeMtd = MethodTypeDesc.of(CD_OBJECT, invokeParamDescs)
        val decodeName = decodeMethodName(methodIndex, slot.slotIndex, cbMethod.index)
        val decodeMtd = MethodTypeDesc.of(CD_FUNCTION0, adapterPrefix + cbDesc + CD_READER + CD_INT)

        emitInvokeCallbackHelper(clb, invokeName, invokeMtd, cbDesc, cbMethod, paramDescs, adapterCtx, helpers)
        emitDecodeCallbackHelper(
            clb = clb,
            stubDesc = stubDesc,
            decodeName = decodeName,
            decodeMtd = decodeMtd,
            invokeName = invokeName,
            invokeParamDescs = invokeParamDescs,
            invokeMtd = invokeMtd,
            cbMethod = cbMethod,
            adapterCtx = adapterCtx,
            helpers = helpers,
        )
    }

    private fun emitDecodeCallbackHelper(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        decodeName: String,
        decodeMtd: MethodTypeDesc,
        invokeName: String,
        invokeParamDescs: List<ClassDesc>,
        invokeMtd: MethodTypeDesc,
        cbMethod: RuntimeCallbackMethodSchema,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        clb.withMethodBody(decodeName, decodeMtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = adapterCtx.adaptersSlot(cb)
            val cbOffset = if (adapterCtx.hasAdapters) 1 else 0
            val cbParamSlot = cb.parameterSlot(cbOffset)
            val readerSlot = cb.parameterSlot(cbOffset + 1)
            val maxRespSlot = cb.parameterSlot(cbOffset + 2)
            val params = cbMethod.descriptor.parameters
            val argSlots = IntArray(params.size)
            val argDeferred = BooleanArray(params.size)

            params.forEachIndexed { idx, param ->
                val localSlot = cb.allocateLocal(TypeKind.REFERENCE)
                argSlots[idx] = localSlot
                val deferred = containsRecord(param.kind)
                argDeferred[idx] = deferred
                val readFnName = helpers.emitParamReadFn(param.kind, param.nullable, deferred)
                cb.aload(readerSlot)
                cb.ldcString(param.name)
                adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                cb.aload(readerSlot)
                emitLambda(cb, stubDesc, "invoke", adapterCtx.readFactoryType, MTD_FN0_SAM, readFnName, adapterCtx.readImplType)
                cb.invokevirtual(CD_READER, "inContext", MethodTypeDesc.of(CD_OBJECT, CD_STRING, CD_FUNCTION0))
                cb.astore(localSlot)
            }
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)

            adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
            cb.aload(cbParamSlot)
            params.indices.forEach { idx ->
                cb.aload(argSlots[idx])
                if (argDeferred[idx]) {
                    cb.checkcast(CD_FUNCTION0)
                    cb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
                }
                emitUnboxOrCast(cb, cbMethod.method.parameterTypes[idx])
            }
            cb.iload(maxRespSlot)
            emitLambda(
                cb = cb,
                owner = stubDesc,
                interfaceMethodName = "invoke",
                factoryType = MethodTypeDesc.of(CD_FUNCTION0, invokeParamDescs),
                samMethodType = MTD_FN0_SAM,
                implName = invokeName,
                implType = invokeMtd,
                instantiatedType = MTD_FN0_SAM,
            )
            cb.areturn()
        }
    }

    private fun emitInvokeCallbackHelper(
        clb: ClassBuilder,
        invokeName: String,
        invokeMtd: MethodTypeDesc,
        cbDesc: ClassDesc,
        cbMethod: RuntimeCallbackMethodSchema,
        paramDescs: List<ClassDesc>,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val catchEntries =
            orderMostSpecificFirst(
                cbMethod.declaredExceptions.withIndex().filter { Exception::class.java.isAssignableFrom(it.value) },
            )
        clb.withMethodBody(invokeName, invokeMtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            emitInvokeCallbackBody(cb, cbDesc, cbMethod, paramDescs, adapterCtx, helpers, catchEntries)
        }
    }

    private fun emitInvokeCallbackBody(
        cb: CodeBuilder,
        cbDesc: ClassDesc,
        cbMethod: RuntimeCallbackMethodSchema,
        paramDescs: List<ClassDesc>,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
        catchEntries: List<IndexedValue<Class<out Throwable>>>,
    ) {
        val adaptersSlot = adapterCtx.adaptersSlot(cb)
        val cbOffset = if (adapterCtx.hasAdapters) 1 else 0
        val maxRespSlot = cb.parameterSlot(cbOffset + 1 + paramDescs.size)
        val tryBounds = if (catchEntries.isEmpty()) null else cb.newLabel() to cb.newLabel()
        tryBounds?.first?.let(cb::labelBinding)

        cb.aload(cb.parameterSlot(cbOffset))
        paramDescs.forEachIndexed { idx, desc ->
            cb.loadLocal(TypeKind.from(desc), cb.parameterSlot(cbOffset + 1 + idx))
        }
        cb.invokeinterface(cbDesc, cbMethod.method.name, methodTypeDescOf(cbMethod.method))
        tryBounds?.second?.let(cb::labelBinding)

        emitEncodeCallbackReturn(cb, adaptersSlot, maxRespSlot, cbMethod, helpers)
        tryBounds?.let { (tryStart, tryEnd) -> emitDeclaredCatchHandlers(cb, tryStart, tryEnd, catchEntries) }
    }

    private fun emitDeclaredCatchHandlers(
        cb: CodeBuilder,
        tryStart: java.lang.classfile.Label,
        tryEnd: java.lang.classfile.Label,
        catchEntries: List<IndexedValue<Class<out Throwable>>>,
    ) {
        catchEntries.forEach { entry ->
            val handler = cb.newLabel()
            cb.labelBinding(handler)
            val exSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(exSlot)
            cb.aload(exSlot)
            cb.invokevirtual(CD_THROWABLE, "getMessage", MethodTypeDesc.of(CD_STRING))
            cb.invokestatic(CD_CALLBACK_WIRE, "sanitizeDeclaredErrorMessage", MethodTypeDesc.of(CD_STRING, CD_STRING))
            val msgSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(msgSlot)
            cb.new_(CD_CALLBACK_OUTCOME_DECLARED_ERROR)
            cb.dup()
            cb.loadConstant(entry.index)
            cb.aload(msgSlot)
            cb.invokespecial(CD_CALLBACK_OUTCOME_DECLARED_ERROR, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT, CD_STRING))
            cb.areturn()
            cb.exceptionCatch(tryStart, tryEnd, handler, classDescOf(entry.value))
        }
    }

    private fun emitEncodeCallbackReturn(
        cb: CodeBuilder,
        adaptersSlot: Int,
        maxRespSlot: Int,
        cbMethod: RuntimeCallbackMethodSchema,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        when (val replyKind = cbMethod.descriptor.replyKind) {
            Kind.UnitT -> {
                if (cbMethod.method.returnType != Void.TYPE) cb.pop()
                cb.new_(CD_CALLBACK_OUTCOME_OK)
                cb.dup()
                cb.iconst_0()
                cb.newarray(TypeKind.BYTE)
                cb.invokespecial(CD_CALLBACK_OUTCOME_OK, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_BYTE_ARRAY))
                cb.areturn()
            }
            Kind.Blob -> error("PortalBlob is not supported as a @PortalCallback return")
            is Kind.HandleT -> error("@PortalHandle is not supported as a @PortalCallback return")
            is Kind.Value -> {
                emitBox(cb, cbMethod.method.returnType)
                val returnSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(returnSlot)
                cb.new_(CD_WRITER)
                cb.dup()
                cb.iload(maxRespSlot)
                cb.invokespecial(CD_WRITER, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
                val writerSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(writerSlot)
                helpers.emitEncodeValue(cb, adaptersSlot, writerSlot, returnSlot, replyKind, cbMethod.descriptor.replyNullable)
                cb.new_(CD_CALLBACK_OUTCOME_OK)
                cb.dup()
                cb.aload(writerSlot)
                cb.invokevirtual(CD_WRITER, "toByteArray", MethodTypeDesc.of(CD_BYTE_ARRAY))
                cb.invokespecial(CD_CALLBACK_OUTCOME_OK, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_BYTE_ARRAY))
                cb.areturn()
            }
        }
    }

    private fun decodeMethodName(
        methodIndex: Int,
        slotIndex: Int,
        cbMethodIndex: Int,
    ): String = "decodeCallback_${methodIndex}_${slotIndex}_$cbMethodIndex"

    private fun invokeMethodName(
        methodIndex: Int,
        slotIndex: Int,
        cbMethodIndex: Int,
    ): String = "invokeCallback_${methodIndex}_${slotIndex}_$cbMethodIndex"
}
