// @ref: docs/architecture/portals.md
@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [classfile-synthesis] Inspects reflected @PortalCallback interface methods to synthesize zero-reflection worker proxy bytecode.

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.PortalTypeAdapter
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WORKER_CALLBACK_SINK
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_SINK_INVOKE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_SINK_NEW_WRITER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType

/**
 * Synthesizes worker-side `<Callback>$$MazewallPortalCallbackProxy` classes implementing a
 * `@PortalCallback` interface with zero reflection on hot RPC calls.
 */
internal object RuntimeCallbackWorkerEmitter {
    private const val ACC_PUBLIC = ClassFile.ACC_PUBLIC
    private const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
    private const val ACC_STATIC = ClassFile.ACC_STATIC
    private const val ACC_FINAL = ClassFile.ACC_FINAL
    private const val ACC_SUPER = ClassFile.ACC_SUPER
    private const val SINK_FIELD = "sink"
    private const val SLOT_INDEX_FIELD = "slotIndex"
    private const val ADAPTERS_FIELD = "adapters"
    private const val CTOR_SINK_SLOT = 1
    private const val CTOR_SLOT_INDEX_SLOT = 2
    private const val CTOR_ADAPTERS_SLOT = 3
    private const val DISPATCH_CALLBACK_ADAPTERS_PARAM = 5
    private val ADAPTER_ARRAY_CLASS: Class<Array<PortalTypeAdapter<*, *>>> = emptyArray<PortalTypeAdapter<*, *>>().javaClass

    fun synthesizeCallbackDispatcherHandle(schema: RuntimeServiceSchema): MethodHandle {
        val contract = schema.service
        val hasAdapters = schema.adapters.isNotEmpty()
        val sharedLoader = SyntheticPortalClassLoader(contract.classLoader)
        val adapterCtx = RuntimeAdapterCodecCtx(schema.adapterIndexById)
        val proxyDescs = linkedMapOf<Class<*>, ClassDesc>()
        schema.methods.forEach { method ->
            method.callbackSlots.forEach { slot ->
                val cbClass = slot.callbackInterface
                if (cbClass !in proxyDescs) {
                    val proxyName = proxyClassName(cbClass)
                    val proxyDesc = ClassDesc.of(proxyName)
                    val proxyBytes =
                        buildCallbackProxyBytes(
                            callbackInterface = cbClass,
                            methods = slot.methods,
                            proxyDesc = proxyDesc,
                            adapterCtx = adapterCtx,
                            loader = sharedLoader,
                        )
                    val _ = sharedLoader.define(proxyName, proxyBytes)
                    proxyDescs[cbClass] = proxyDesc
                }
            }
        }
        val className = contract.name + "\$\$MazewallPortalDispatcher"
        val dispatcherDesc = ClassDesc.of(className)
        val bytes =
            RuntimeDispatcherClassGenerator.buildDispatcherBytes(
                schema = schema,
                dispatcherDesc = dispatcherDesc,
                hasAdapters = hasAdapters,
                callbackProxyDescs = proxyDescs,
                loader = sharedLoader,
            )
        val defined = sharedLoader.define(className, bytes)
        val selfModule = RuntimeCallbackWorkerEmitter::class.java.module
        if (selfModule != defined.module) {
            selfModule.addReads(defined.module)
        }
        val lookup = MethodHandles.lookup()
        if (!hasAdapters) {
            return lookup.findStatic(
                defined,
                "dispatch",
                MethodType.methodType(
                    ByteArray::class.java,
                    Any::class.java,
                    Int::class.javaPrimitiveType,
                    ByteArray::class.java,
                    List::class.java,
                    PortalWorkerCallbackSink::class.java,
                ),
            )
        }
        val handle =
            lookup.findStatic(
                defined,
                "dispatch",
                MethodType.methodType(
                    ByteArray::class.java,
                    Any::class.java,
                    Int::class.javaPrimitiveType,
                    ByteArray::class.java,
                    List::class.java,
                    PortalWorkerCallbackSink::class.java,
                    ADAPTER_ARRAY_CLASS,
                ),
            )
        val adapterArray = Array<PortalTypeAdapter<*, *>>(schema.adapters.size) { schema.adapters[it].adapter }
        return MethodHandles.insertArguments(handle, DISPATCH_CALLBACK_ADAPTERS_PARAM, adapterArray)
    }

    fun proxyClassName(callbackInterface: Class<*>): String = callbackInterface.name + "\$\$MazewallPortalCallbackProxy"

    fun proxyConstructorMtd(hasAdapters: Boolean): MethodTypeDesc =
        if (hasAdapters) {
            MethodTypeDesc.of(CD_VOID, CD_WORKER_CALLBACK_SINK, CD_INT, CD_ADAPTER_ARRAY)
        } else {
            MethodTypeDesc.of(CD_VOID, CD_WORKER_CALLBACK_SINK, CD_INT)
        }

    fun buildCallbackProxyBytes(
        callbackInterface: Class<*>,
        methods: List<RuntimeCallbackMethodSchema>,
        proxyDesc: ClassDesc,
        adapterCtx: RuntimeAdapterCodecCtx,
        loader: ClassLoader,
    ): ByteArray {
        val cbDesc = classDescOf(callbackInterface)
        val helperEmitter = RuntimeCodecHelperEmitter(proxyDesc, loader, adapterCtx)
        val exceptionMethods = methods.filter { it.declaredExceptions.isNotEmpty() }
        return RuntimeCodecClassGenerator.classFileFor(loader).build(proxyDesc) { clb ->
            clb.withFlags(ACC_PUBLIC or ACC_FINAL or ACC_SUPER)
            clb.withSuperclass(ConstantDescs.CD_Object)
            clb.withInterfaceSymbols(cbDesc)
            clb.withField(SINK_FIELD, CD_WORKER_CALLBACK_SINK, ACC_PRIVATE or ACC_FINAL)
            clb.withField(SLOT_INDEX_FIELD, CD_INT, ACC_PRIVATE or ACC_FINAL)
            if (adapterCtx.hasAdapters) {
                clb.withField(ADAPTERS_FIELD, CD_ADAPTER_ARRAY, ACC_PRIVATE or ACC_FINAL)
            }
            exceptionMethods.forEach { m ->
                clb.withField(declaredExField(m.index), CD_CLASS_ARRAY, ACC_PRIVATE or ACC_STATIC or ACC_FINAL)
            }
            if (exceptionMethods.isNotEmpty()) emitProxyClinit(clb, proxyDesc, exceptionMethods)
            emitProxyConstructor(clb, proxyDesc, adapterCtx.hasAdapters)
            emitProxyToString(clb, callbackInterface.simpleName)
            methods.forEach { cbMethod ->
                emitProxyMethod(clb, proxyDesc, cbMethod, adapterCtx, helperEmitter)
            }
            helperEmitter.flush(clb)
        }
    }

    private fun declaredExField(methodIndex: Int): String = "DECLARED_EX_$methodIndex"

    private fun emitProxyClinit(
        clb: ClassBuilder,
        proxyDesc: ClassDesc,
        exceptionMethods: List<RuntimeCallbackMethodSchema>,
    ) {
        clb.withMethodBody(ConstantDescs.CLASS_INIT_NAME, MTD_VOID, ACC_STATIC) { cb ->
            exceptionMethods.forEach { cbMethod ->
                cb.loadConstant(cbMethod.declaredExceptions.size)
                cb.anewarray(CD_CLASS)
                cbMethod.declaredExceptions.forEachIndexed { exIdx, exClass ->
                    cb.dup()
                    cb.loadConstant(exIdx)
                    cb.ldc(classDescOf(exClass))
                    cb.aastore()
                }
                cb.putstatic(proxyDesc, declaredExField(cbMethod.index), CD_CLASS_ARRAY)
            }
            cb.return_()
        }
    }

    private fun emitProxyConstructor(
        clb: ClassBuilder,
        proxyDesc: ClassDesc,
        hasAdapters: Boolean,
    ) {
        clb.withMethodBody(ConstantDescs.INIT_NAME, proxyConstructorMtd(hasAdapters), ACC_PUBLIC) { cb ->
            cb.aload(0)
            cb.invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME, MTD_VOID)
            cb.aload(0)
            cb.aload(CTOR_SINK_SLOT)
            cb.putfield(proxyDesc, SINK_FIELD, CD_WORKER_CALLBACK_SINK)
            cb.aload(0)
            cb.iload(CTOR_SLOT_INDEX_SLOT)
            cb.putfield(proxyDesc, SLOT_INDEX_FIELD, CD_INT)
            if (hasAdapters) {
                cb.aload(0)
                cb.aload(CTOR_ADAPTERS_SLOT)
                cb.putfield(proxyDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
            }
            cb.return_()
        }
    }

    private fun emitProxyToString(
        clb: ClassBuilder,
        simpleName: String,
    ) {
        clb.withMethodBody("toString", MethodTypeDesc.of(CD_STRING), ACC_PUBLIC) { cb ->
            cb.ldcString("PortalCallbackProxy($simpleName)")
            cb.areturn()
        }
    }

    private fun emitProxyMethod(
        clb: ClassBuilder,
        proxyDesc: ClassDesc,
        cbMethod: RuntimeCallbackMethodSchema,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val mtd = methodTypeDescOf(cbMethod.method)
        clb.withMethodBody(cbMethod.method.name, mtd, ACC_PUBLIC) { cb ->
            val adaptersSlot =
                if (adapterCtx.hasAdapters) {
                    val slot = cb.allocateLocal(TypeKind.REFERENCE)
                    cb.aload(0)
                    cb.getfield(proxyDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
                    cb.astore(slot)
                    slot
                } else {
                    -1
                }
            cb.aload(0)
            cb.getfield(proxyDesc, SINK_FIELD, CD_WORKER_CALLBACK_SINK)
            cb.aload(0)
            cb.getfield(proxyDesc, SLOT_INDEX_FIELD, CD_INT)
            cb.loadConstant(cbMethod.index)
            cb.invokeinterface(CD_WORKER_CALLBACK_SINK, "newRequestWriter", MTD_SINK_NEW_WRITER)
            val writerSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(writerSlot)

            cbMethod.descriptor.parameters.forEachIndexed { idx, param ->
                val paramClass = cbMethod.method.parameterTypes[idx]
                cb.loadLocal(TypeKind.from(classDescOf(paramClass)), cb.parameterSlot(idx))
                emitBox(cb, paramClass)
                val valueSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(valueSlot)
                helpers.emitEncodeValue(cb, adaptersSlot, writerSlot, valueSlot, param.kind, param.nullable)
            }

            cb.aload(0)
            cb.getfield(proxyDesc, SINK_FIELD, CD_WORKER_CALLBACK_SINK)
            cb.aload(writerSlot)
            if (cbMethod.declaredExceptions.isNotEmpty()) {
                cb.getstatic(proxyDesc, declaredExField(cbMethod.index), CD_CLASS_ARRAY)
            } else {
                cb.aconst_null()
            }
            cb.invokeinterface(CD_WORKER_CALLBACK_SINK, "invoke", MTD_SINK_INVOKE)
            val readerSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(readerSlot)

            emitDecodeProxyReply(cb, proxyDesc, adaptersSlot, readerSlot, cbMethod, adapterCtx, helpers)
        }
    }

    private fun emitDecodeProxyReply(
        cb: CodeBuilder,
        proxyDesc: ClassDesc,
        adaptersSlot: Int,
        readerSlot: Int,
        cbMethod: RuntimeCallbackMethodSchema,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        when (val replyKind = cbMethod.descriptor.replyKind) {
            Kind.UnitT -> {
                cb.aload(readerSlot)
                cb.invokevirtual(RuntimeClassfileDescs.CD_READER, "requireExhausted", MTD_VOID)
                if (cbMethod.method.returnType == Void.TYPE) {
                    cb.return_()
                } else {
                    cb.aconst_null()
                    cb.areturn()
                }
            }
            Kind.Blob -> error("PortalBlob is not supported as a @PortalCallback return")
            is Kind.HandleT -> error("@PortalHandle is not supported as a @PortalCallback return")
            is Kind.Value -> {
                val reconstruct = containsRecord(replyKind)
                val resultSlot = cb.allocateLocal(TypeKind.REFERENCE)
                if (reconstruct) {
                    val deferredFnName = helpers.emitDecodeDeferredFn(replyKind, cbMethod.descriptor.replyNullable)
                    adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.aload(readerSlot)
                    cb.invokestatic(proxyDesc, deferredFnName, adapterCtx.readImplType)
                } else {
                    helpers.emitDecodeValue(cb, adaptersSlot, readerSlot, replyKind, cbMethod.descriptor.replyNullable)
                }
                cb.astore(resultSlot)
                cb.aload(readerSlot)
                cb.invokevirtual(RuntimeClassfileDescs.CD_READER, "requireExhausted", MTD_VOID)
                cb.aload(resultSlot)
                if (reconstruct) {
                    cb.checkcast(CD_FUNCTION0)
                    cb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
                }
                emitUnboxOrCast(cb, cbMethod.method.returnType)
                cb.return_(TypeKind.from(classDescOf(cbMethod.method.returnType)))
            }
        }
    }
}

internal class SyntheticPortalClassLoader(
    parent: ClassLoader?,
) : ClassLoader(parent) {
    fun define(
        name: String,
        bytes: ByteArray,
    ): Class<*> = defineClass(name, bytes, 0, bytes.size)
}
