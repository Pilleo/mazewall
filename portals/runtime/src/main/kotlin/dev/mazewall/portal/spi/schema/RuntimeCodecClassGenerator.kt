package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.PortalTypeAdapter
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_AUX_CODEC
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BROKER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_EXCEPTION_MAPPER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_GENERATED_METHOD
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_HANDLE_STUB_FACTORY_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READ_FD
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_REMOTE_CALL_EX
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_REPLY_BUDGET_PROFILE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SUSPEND_BRIDGE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UNIT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_ENCODED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_HANDLE_OPEN
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_OUTBOUND_BLOB
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_OUTBOUND_BLOB_WITH_CALLBACKS
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_RECONSTRUCTED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_VALIDATED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_WITH_CALLBACKS
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN1_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_RETHROW_ORDINAL
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_SUSPEND_SUBMIT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import dev.mazewall.portal.wire.PortalWireBroker
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassHierarchyResolver
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType

/**
 * Synthesizes host stubs and delegates worker dispatchers to [RuntimeDispatcherClassGenerator]
 * via JDK 25 `java.lang.classfile`. Zero reflection runs on hot RPC calls.
 */
internal object RuntimeCodecClassGenerator {
    private const val ACC_PUBLIC = ClassFile.ACC_PUBLIC
    private const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
    private const val ACC_STATIC = ClassFile.ACC_STATIC
    private const val ACC_FINAL = ClassFile.ACC_FINAL
    private const val ACC_SUPER = ClassFile.ACC_SUPER
    private const val BROKER_FIELD = "broker"
    private const val ADAPTERS_FIELD = "adapters"
    private const val HANDLE_FACTORIES_FIELD = "handleFactories"
    private const val DISPATCH_ADAPTERS_PARAM = 4
    internal val MTD_DECODE_BYTES = MethodTypeDesc.of(CD_OBJECT, CD_BYTE_ARRAY)
    internal val MTD_DECODE_ADAPTED = MethodTypeDesc.of(CD_OBJECT, CD_ADAPTER_ARRAY, CD_BYTE_ARRAY)
    internal val ADAPTER_ARRAY_CLASS: Class<Array<PortalTypeAdapter<*, *>>> = emptyArray<PortalTypeAdapter<*, *>>().javaClass

    fun synthesizeStubConstructor(schema: RuntimeServiceSchema): MethodHandle {
        val contract = schema.service
        val hasAdapters = schema.adapters.isNotEmpty()
        val hasHandles = schema.hasHandles
        val className = contract.name + "\$\$MazewallPortalStub"
        val stubDesc = ClassDesc.of(className)
        val bytes = buildStubBytes(schema, stubDesc, hasAdapters, hasHandles)
        val (lookup, defined) = definePortalClass(contract, className, bytes)
        val ctorParams = ArrayList<Class<*>>(3)
        ctorParams.add(PortalWireBroker::class.java)
        if (hasAdapters) ctorParams.add(ADAPTER_ARRAY_CLASS)
        if (hasHandles) ctorParams.add(RuntimeHandleClassGenerator.HANDLE_FACTORY_ARRAY_CLASS)
        var ctor = lookup.findConstructor(defined, MethodType.methodType(Void.TYPE, ctorParams))
        if (hasAdapters && hasHandles) {
            val adaptersArray = Array<PortalTypeAdapter<*, *>>(schema.adapters.size) { schema.adapters[it].adapter }
            val factoriesArray = RuntimeHandleClassGenerator.synthesizeHandleFactories(schema)
            ctor = MethodHandles.insertArguments(ctor, 1, adaptersArray, factoriesArray)
        } else if (hasAdapters) {
            val adaptersArray = Array<PortalTypeAdapter<*, *>>(schema.adapters.size) { schema.adapters[it].adapter }
            ctor = MethodHandles.insertArguments(ctor, 1, adaptersArray)
        } else if (hasHandles) {
            val factoriesArray = RuntimeHandleClassGenerator.synthesizeHandleFactories(schema)
            ctor = MethodHandles.insertArguments(ctor, 1, factoriesArray)
        }
        return ctor
    }

    fun <S : Any> instantiateStub(
        contract: Class<S>,
        constructor: MethodHandle,
        broker: PortalWireBroker,
    ): S = contract.cast(constructor.invoke(broker))

    fun synthesizeDispatcherHandle(schema: RuntimeServiceSchema): MethodHandle {
        if (schema.hasCallbacks) {
            return RuntimeCallbackWorkerEmitter.synthesizeCallbackDispatcherHandle(schema)
        }
        val contract = schema.service
        val hasAdapters = schema.adapters.isNotEmpty()
        val className = contract.name + "\$\$MazewallPortalDispatcher"
        val dispatcherDesc = ClassDesc.of(className)
        val bytes = RuntimeDispatcherClassGenerator.buildDispatcherBytes(schema, dispatcherDesc, hasAdapters)
        val (lookup, defined) = definePortalClass(contract, className, bytes)
        if (!hasAdapters) {
            return lookup.findStatic(
                defined,
                "dispatch",
                MethodType.methodType(ByteArray::class.java, Any::class.java, Int::class.javaPrimitiveType, ByteArray::class.java, List::class.java),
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
                    ADAPTER_ARRAY_CLASS,
                ),
            )
        val adapterArray = Array<PortalTypeAdapter<*, *>>(schema.adapters.size) { schema.adapters[it].adapter }
        return MethodHandles.insertArguments(handle, DISPATCH_ADAPTERS_PARAM, adapterArray)
    }

    internal fun classFileFor(loader: ClassLoader): ClassFile =
        ClassFile.of(
            ClassFile.ClassHierarchyResolverOption.of(
                ClassHierarchyResolver.ofClassLoading(loader),
            ),
        )

    internal fun definePortalClass(
        contract: Class<*>,
        className: String,
        bytes: ByteArray,
    ): Pair<MethodHandles.Lookup, Class<*>> {
        val selfModule = RuntimeCodecClassGenerator::class.java.module
        val targetModule = contract.module
        if (selfModule == targetModule) {
            val lookup = MethodHandles.privateLookupIn(contract, MethodHandles.lookup())
            return lookup to lookup.defineHiddenClass(bytes, true).lookupClass()
        }
        val defined = SyntheticPortalClassLoader(contract.classLoader).define(className, bytes)
        if (selfModule != defined.module) {
            selfModule.addReads(defined.module)
        }
        return MethodHandles.lookup() to defined
    }

    private fun buildStubBytes(
        schema: RuntimeServiceSchema,
        stubDesc: ClassDesc,
        hasAdapters: Boolean,
        hasHandles: Boolean,
    ): ByteArray {
        val contract = schema.service
        val contractDesc = classDescOf(contract)
        val adapterCtx = RuntimeAdapterCodecCtx(schema.adapterIndexById)
        val helperEmitter = RuntimeCodecHelperEmitter(stubDesc, contract.classLoader, adapterCtx)
        val exceptionMethods = schema.methods.withIndex().filter { it.value.declaredExceptions.isNotEmpty() }
        return classFileFor(contract.classLoader).build(stubDesc) { clb ->
            clb.withFlags(ACC_PUBLIC or ACC_FINAL or ACC_SUPER)
            clb.withSuperclass(ConstantDescs.CD_Object)
            clb.withInterfaceSymbols(contractDesc)
            clb.withField(BROKER_FIELD, CD_BROKER, ACC_PRIVATE or ACC_FINAL)
            if (hasAdapters) clb.withField(ADAPTERS_FIELD, CD_ADAPTER_ARRAY, ACC_PRIVATE or ACC_FINAL)
            if (hasHandles) clb.withField(HANDLE_FACTORIES_FIELD, CD_HANDLE_STUB_FACTORY_ARRAY, ACC_PRIVATE or ACC_FINAL)
            exceptionMethods.forEach { (idx, _) ->
                clb.withField(declaredExField(idx), CD_CLASS_ARRAY, ACC_PRIVATE or ACC_STATIC or ACC_FINAL)
            }
            if (exceptionMethods.isNotEmpty()) emitStubClinit(clb, stubDesc, exceptionMethods)
            emitStubConstructor(clb, stubDesc, hasAdapters, hasHandles)
            emitStubToString(clb, contract.name)
            schema.methods.forEachIndexed { index, method ->
                emitStubMethod(clb, stubDesc, schema, method, index, adapterCtx, helperEmitter)
            }
            helperEmitter.flush(clb)
        }
    }

    private fun declaredExField(methodIndex: Int): String = "DECLARED_EX_$methodIndex"

    internal fun emitStubClinit(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        exceptionMethods: List<IndexedValue<RuntimeMethodSchema>>,
    ) {
        clb.withMethodBody(ConstantDescs.CLASS_INIT_NAME, MTD_VOID, ACC_STATIC) { cb ->
            exceptionMethods.forEach { (idx, method) ->
                cb.loadConstant(method.declaredExceptions.size)
                cb.anewarray(CD_CLASS)
                method.declaredExceptions.forEachIndexed { exIdx, exClass ->
                    cb.dup()
                    cb.loadConstant(exIdx)
                    cb.ldc(classDescOf(exClass))
                    cb.aastore()
                }
                cb.putstatic(stubDesc, declaredExField(idx), CD_CLASS_ARRAY)
            }
            cb.return_()
        }
    }

    private fun emitStubConstructor(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        hasAdapters: Boolean,
        hasHandles: Boolean,
    ) {
        val params = ArrayList<ClassDesc>(3)
        params.add(CD_BROKER)
        if (hasAdapters) params.add(CD_ADAPTER_ARRAY)
        if (hasHandles) params.add(CD_HANDLE_STUB_FACTORY_ARRAY)
        val mtd = MethodTypeDesc.of(CD_VOID, params)
        clb.withMethodBody(ConstantDescs.INIT_NAME, mtd, ACC_PUBLIC) { cb ->
            cb.aload(0)
            cb.invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME, MTD_VOID)
            cb.aload(0)
            cb.aload(1)
            cb.putfield(stubDesc, BROKER_FIELD, CD_BROKER)
            var slot = 2
            if (hasAdapters) {
                cb.aload(0)
                cb.aload(slot++)
                cb.putfield(stubDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
            }
            if (hasHandles) {
                cb.aload(0)
                cb.aload(slot)
                cb.putfield(stubDesc, HANDLE_FACTORIES_FIELD, CD_HANDLE_STUB_FACTORY_ARRAY)
            }
            cb.return_()
        }
    }

    private fun emitStubToString(
        clb: ClassBuilder,
        contractName: String,
    ) {
        clb.withMethodBody("toString", MethodTypeDesc.of(CD_STRING), ACC_PUBLIC) { cb ->
            cb.ldcString("IsolatedPortalStub($contractName)")
            cb.areturn()
        }
    }

    private fun emitStubMethod(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        schema: RuntimeServiceSchema,
        method: RuntimeMethodSchema,
        methodIndex: Int,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val encodeName = "encodeMethod_$methodIndex"
        val decodeName = "decodeMethod_$methodIndex"
        val encodedParams = method.parameters.withIndex().filter { it.value.kind !is Kind.ReadFd && it.value.kind !is Kind.CallbackT }
        val grantedParams = method.parameters.withIndex().filter { it.value.kind is Kind.ReadFd }
        val isOutboundBlob = method.replyKind is Kind.Blob
        val isHandleOpen = method.replyKind is Kind.HandleT
        val handleSchema = if (isHandleOpen) schema.handles[schema.handleIndexByClass.getValue(method.replyType as Class<*>)] else null
        val reconstruct = !isOutboundBlob && !isHandleOpen && containsRecord(method.replyKind)
        val adapterPrefix = if (adapterCtx.hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
        val capturedDescs = adapterPrefix + encodedParams.map { classDescOf(method.method.parameterTypes[it.index]) }
        val encodeImplType = MethodTypeDesc.of(CD_OBJECT, capturedDescs + CD_WRITER)

        if (encodedParams.isNotEmpty()) {
            emitStubEncodeHelper(clb, encodeName, encodeImplType, method, encodedParams, adapterCtx, helpers)
        }
        if (!isOutboundBlob && !isHandleOpen) {
            emitStubDecodeHelper(clb, stubDesc, decodeName, method, reconstruct, adapterCtx, helpers)
        }
        if (method.callbackSlots.isNotEmpty()) {
            RuntimeCallbackHostEmitter.emitCallbackHelpers(clb, stubDesc, method, methodIndex, adapterCtx, helpers)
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
                isHandleOpen = isHandleOpen,
                handleIndex = handleSchema?.index ?: -1,
                handleTypeId = handleSchema?.handleTypeId ?: 0,
                handleContractName = handleSchema?.handleClass?.name.orEmpty(),
                hasAdapters = adapterCtx.hasAdapters,
            )
        if (method.isSuspend) {
            emitStubSuspendInvocation(clb, spec, methodIndex)
        } else {
            emitStubInvocation(clb, spec, methodIndex)
        }
    }

    internal fun emitStubEncodeHelper(
        clb: ClassBuilder,
        encodeName: String,
        encodeImplType: MethodTypeDesc,
        method: RuntimeMethodSchema,
        encodedParams: List<IndexedValue<RuntimeParameterSchema>>,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        clb.withMethodBody(encodeName, encodeImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = adapterCtx.adaptersSlot(cb)
            val paramOffset = if (adapterCtx.hasAdapters) 1 else 0
            val writerSlot = cb.parameterSlot(paramOffset + encodedParams.size)
            val blobCount = encodedParams.count { it.value.kind is Kind.Blob }
            if (blobCount > 0 && encodedParams.any { it.value.kind is Kind.InputSnapshot }) {
                cb.aload(writerSlot)
                cb.loadConstant(blobCount)
                cb.invokestatic(CD_AUX_CODEC, "reserveBlobSlots", MethodTypeDesc.of(CD_WRITER, CD_WRITER, CD_INT))
                cb.pop()
            }
            encodedParams.forEachIndexed { capturedIndex, indexedParam ->
                val paramType = method.method.parameterTypes[indexedParam.index]
                cb.loadLocal(TypeKind.from(classDescOf(paramType)), cb.parameterSlot(paramOffset + capturedIndex))
                emitBox(cb, paramType)
                val valueSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(valueSlot)
                helpers.emitEncodeValue(cb, adaptersSlot, writerSlot, valueSlot, indexedParam.value.kind, indexedParam.value.nullable)
            }
            cb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
            cb.areturn()
        }
    }

    internal fun emitStubDecodeHelper(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        decodeName: String,
        method: RuntimeMethodSchema,
        reconstruct: Boolean,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val decodeType = if (adapterCtx.hasAdapters) MTD_DECODE_ADAPTED else MTD_DECODE_BYTES
        clb.withMethodBody(decodeName, decodeType, ACC_PRIVATE or ACC_STATIC) { cb ->
            val adaptersSlot = adapterCtx.adaptersSlot(cb)
            val bytesSlot = adapterCtx.readerSlot(cb)
            val returnContext = "${method.method.declaringClass.name}.${method.method.name}.return"
            cb.new_(CD_READER)
            cb.dup()
            cb.aload(bytesSlot)
            cb.ldcString(returnContext)
            cb.invokespecial(CD_READER, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_BYTE_ARRAY, CD_STRING))
            val readerSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(readerSlot)

            when (val kind = method.replyKind) {
                Kind.UnitT -> {
                    cb.aload(readerSlot)
                    cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
                    cb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
                    cb.areturn()
                }
                Kind.Blob -> error("outbound PortalBlob uses invokeOutboundBlob")
                is Kind.HandleT -> error("@PortalHandle open uses invokeHandleOpen")
                is Kind.Value ->
                    emitStubDecodeValue(
                        cb = cb,
                        stubDesc = stubDesc,
                        adaptersSlot = adaptersSlot,
                        readerSlot = readerSlot,
                        kind = kind,
                        nullable = method.replyNullable,
                        reconstruct = reconstruct,
                        materializeDeferred = method.callbackSlots.isNotEmpty(),
                        adapterCtx = adapterCtx,
                        helpers = helpers,
                    )
            }
        }
    }

    private fun emitStubDecodeValue(
        cb: CodeBuilder,
        stubDesc: ClassDesc,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind.Value,
        nullable: Boolean,
        reconstruct: Boolean,
        materializeDeferred: Boolean,
        adapterCtx: RuntimeAdapterCodecCtx,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val resultSlot = cb.allocateLocal(TypeKind.REFERENCE)
        if (reconstruct) {
            val deferredFnName = helpers.emitDecodeDeferredFn(kind, nullable)
            adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
            cb.aload(readerSlot)
            cb.invokestatic(stubDesc, deferredFnName, adapterCtx.readImplType)
        } else {
            helpers.emitDecodeValue(cb, adaptersSlot, readerSlot, kind, nullable)
        }
        cb.astore(resultSlot)
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
        cb.aload(resultSlot)
        if (reconstruct && materializeDeferred) {
            cb.checkcast(CD_FUNCTION0)
            cb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
        }
        cb.areturn()
    }

    private fun emitStubSuspendInvocation(
        clb: ClassBuilder,
        spec: StubCallSpec,
        methodIndex: Int,
    ) {
        val method = spec.method
        val businessDescs = method.parameters.indices.map { classDescOf(method.method.parameterTypes[it]) }
        val adapterPrefix = if (spec.hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
        val handlePrefix = if (spec.isHandleOpen) listOf(CD_HANDLE_STUB_FACTORY_ARRAY) else emptyList()
        val callHelperName = "callSuspend_$methodIndex"
        val capturedPrefix = listOf(CD_BROKER) + adapterPrefix + handlePrefix
        val callHelperType = MethodTypeDesc.of(CD_OBJECT, capturedPrefix + businessDescs)
        val handleFactoriesParam = if (spec.hasAdapters) 2 else 1
        val paramOffset = capturedPrefix.size
        clb.withMethodBody(callHelperName, callHelperType, ACC_PRIVATE or ACC_STATIC) { cb ->
            emitBrokerCall(
                cb = cb,
                spec = spec,
                loadBroker = { cb.aload(cb.parameterSlot(0)) },
                loadAdapters = { cb.aload(cb.parameterSlot(1)) },
                loadHandleFactories = { cb.aload(cb.parameterSlot(handleFactoriesParam)) },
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
            if (spec.hasAdapters) {
                cb.aload(0)
                cb.getfield(spec.stubDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
            }
            if (spec.isHandleOpen) {
                cb.aload(0)
                cb.getfield(spec.stubDesc, HANDLE_FACTORIES_FIELD, CD_HANDLE_STUB_FACTORY_ARRAY)
            }
            businessDescs.forEachIndexed { idx, desc ->
                cb.loadLocal(TypeKind.from(desc), cb.parameterSlot(idx))
            }
            val factoryType = MethodTypeDesc.of(CD_FUNCTION0, capturedPrefix + businessDescs)
            emitLambda(cb, spec.stubDesc, "invoke", factoryType, MTD_FN0_SAM, callHelperName, callHelperType, MTD_FN0_SAM)
            cb.invokestatic(CD_SUSPEND_BRIDGE, "submit", MTD_SUSPEND_SUBMIT)
            cb.areturn()
        }
    }

    private fun emitStubInvocation(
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
            emitBrokerCall(
                cb = cb,
                spec = spec,
                loadBroker = {
                    cb.aload(0)
                    cb.getfield(spec.stubDesc, BROKER_FIELD, CD_BROKER)
                },
                loadAdapters = {
                    cb.aload(0)
                    cb.getfield(spec.stubDesc, ADAPTERS_FIELD, CD_ADAPTER_ARRAY)
                },
                loadHandleFactories = {
                    cb.aload(0)
                    cb.getfield(spec.stubDesc, HANDLE_FACTORIES_FIELD, CD_HANDLE_STUB_FACTORY_ARRAY)
                },
                loadParam = { idx ->
                    cb.loadLocal(TypeKind.from(classDescOf(method.method.parameterTypes[idx])), cb.parameterSlot(idx))
                },
            )
            if (tryEnd != null) cb.labelBinding(tryEnd)
            emitUnboxOrCast(cb, method.method.returnType)
            cb.return_(TypeKind.from(mtd.returnType()))
            if (tryStart != null && tryEnd != null) {
                emitDeclaredExceptionHandler(cb, spec.stubDesc, methodIndex, tryStart, tryEnd)
            }
        }
    }

    internal fun emitDeclaredExceptionHandler(
        cb: CodeBuilder,
        stubDesc: ClassDesc,
        methodIndex: Int,
        tryStart: java.lang.classfile.Label,
        tryEnd: java.lang.classfile.Label,
    ) {
        val handler = cb.newLabel()
        cb.labelBinding(handler)
        val exSlot = cb.allocateLocal(TypeKind.REFERENCE)
        cb.astore(exSlot)
        cb.aload(exSlot)
        cb.aload(exSlot)
        cb.invokevirtual(CD_REMOTE_CALL_EX, "getDeclaredIndex", MethodTypeDesc.of(CD_INT))
        cb.getstatic(stubDesc, declaredExField(methodIndex), CD_CLASS_ARRAY)
        cb.invokestatic(CD_EXCEPTION_MAPPER, "rethrow", MTD_RETHROW_ORDINAL)
        cb.pop()
        cb.aload(exSlot)
        cb.athrow()
        cb.exceptionCatch(tryStart, tryEnd, handler, CD_REMOTE_CALL_EX)
    }

    private fun emitBrokerCall(
        cb: CodeBuilder,
        spec: StubCallSpec,
        loadBroker: () -> Unit,
        loadAdapters: () -> Unit,
        loadHandleFactories: () -> Unit,
        loadParam: (Int) -> Unit,
    ) {
        val hasEncoded = spec.encodedIndices.isNotEmpty()
        val hasCallbacks = spec.method.callbackSlots.isNotEmpty()
        if (hasCallbacks) {
            RuntimeCallbackHostEmitter.emitRequireCallbackParamsNonNull(cb, spec.method, loadParam)
        }
        loadBroker()
        cb.new_(CD_GENERATED_METHOD)
        cb.dup()
        cb.loadConstant(spec.method.id)
        cb.invokespecial(CD_GENERATED_METHOD, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
        if (spec.isHandleOpen) {
            cb.loadConstant(spec.handleTypeId)
            cb.ldcString(spec.handleContractName)
            emitGrantedArray(cb, spec.grantedIndices, loadParam)
            emitOptionalEncodeArg(cb, spec, hasEncoded, loadAdapters, loadParam)
            loadHandleFactories()
            cb.loadConstant(spec.handleIndex)
            cb.aaload()
            cb.invokeinterface(CD_BROKER, "invokeHandleOpen", MTD_BROKER_HANDLE_OPEN)
            return
        }
        if (spec.isOutboundBlob) {
            emitGrantedArray(cb, spec.grantedIndices, loadParam)
            emitOptionalEncodeArg(cb, spec, hasEncoded, loadAdapters, loadParam)
            cb.loadConstant(PortalWireBroker.DEFAULT_MAX_BULK_OUTPUT_BYTES)
            if (hasCallbacks) {
                RuntimeCallbackHostEmitter.emitBuildCallbackSpec(cb, spec.stubDesc, spec.method, spec.methodIndex, spec.hasAdapters, loadAdapters, loadParam)
                cb.invokeinterface(CD_BROKER, "invokeOutboundBlobWithCallbacks", MTD_BROKER_OUTBOUND_BLOB_WITH_CALLBACKS)
            } else {
                cb.invokeinterface(CD_BROKER, "invokeOutboundBlob", MTD_BROKER_OUTBOUND_BLOB)
            }
            return
        }
        if (hasCallbacks) {
            emitGrantedArray(cb, spec.grantedIndices, loadParam)
            val profile = BoundaryTypes.replyBudgetProfileFor(spec.method.replyKind)
            cb.getstatic(CD_REPLY_BUDGET_PROFILE, profile.name, CD_REPLY_BUDGET_PROFILE)
            emitOptionalEncodeArg(cb, spec, hasEncoded, loadAdapters, loadParam)
            RuntimeCallbackHostEmitter.emitBuildCallbackSpec(cb, spec.stubDesc, spec.method, spec.methodIndex, spec.hasAdapters, loadAdapters, loadParam)
            emitDecodeLambda(cb, spec, loadAdapters, MTD_DECODE_BYTES, MTD_DECODE_ADAPTED)
            cb.invokeinterface(CD_BROKER, "invokeWithCallbacks", MTD_BROKER_WITH_CALLBACKS)
            return
        }
        if (!spec.reconstruct && !hasEncoded) {
            cb.iconst_0()
            cb.newarray(TypeKind.BYTE)
        }
        emitGrantedArray(cb, spec.grantedIndices, loadParam)
        if (!spec.reconstruct) {
            val profile = BoundaryTypes.replyBudgetProfileFor(spec.method.replyKind)
            cb.getstatic(CD_REPLY_BUDGET_PROFILE, profile.name, CD_REPLY_BUDGET_PROFILE)
        }
        if (spec.reconstruct || hasEncoded) {
            emitOptionalEncodeArg(cb, spec, hasEncoded, loadAdapters, loadParam)
        }
        emitDecodeLambda(cb, spec, loadAdapters, MTD_DECODE_BYTES, MTD_DECODE_ADAPTED)
        val (targetName, targetType) =
            when {
                spec.reconstruct -> "invokeReconstructed" to MTD_BROKER_RECONSTRUCTED
                hasEncoded -> "invokeEncoded" to MTD_BROKER_ENCODED
                else -> "invokeValidated" to MTD_BROKER_VALIDATED
            }
        cb.invokeinterface(CD_BROKER, targetName, targetType)
    }
}

internal data class StubCallSpec(
    val stubDesc: ClassDesc,
    val method: RuntimeMethodSchema,
    val methodIndex: Int,
    val encodeName: String,
    val decodeName: String,
    val encodeImplType: MethodTypeDesc,
    val encodedIndices: List<Int>,
    val grantedIndices: List<Int>,
    val reconstruct: Boolean,
    val isOutboundBlob: Boolean,
    val isHandleOpen: Boolean = false,
    val handleIndex: Int = -1,
    val handleTypeId: Int = 0,
    val handleContractName: String = "",
    val hasAdapters: Boolean,
)

internal fun emitOptionalEncodeArg(
    cb: CodeBuilder,
    spec: StubCallSpec,
    hasEncoded: Boolean,
    loadAdapters: () -> Unit,
    loadParam: (Int) -> Unit,
) {
    if (!hasEncoded) {
        cb.aconst_null()
        return
    }
    val adapterPrefix = if (spec.hasAdapters) listOf(CD_ADAPTER_ARRAY) else emptyList()
    val parameterTypes = spec.method.method.parameterTypes
    val capturedDescs = adapterPrefix + spec.encodedIndices.map { classDescOf(parameterTypes[it]) }
    if (spec.hasAdapters) loadAdapters()
    spec.encodedIndices.forEach(loadParam)
    emitLambda(
        cb = cb,
        owner = spec.stubDesc,
        interfaceMethodName = "invoke",
        factoryType = MethodTypeDesc.of(CD_FUNCTION1, capturedDescs),
        samMethodType = MTD_FN1_SAM,
        implName = spec.encodeName,
        implType = spec.encodeImplType,
        instantiatedType = MethodTypeDesc.of(CD_OBJECT, CD_WRITER),
    )
}

internal fun emitDecodeLambda(
    cb: CodeBuilder,
    spec: StubCallSpec,
    loadAdapters: () -> Unit,
    mtdDecodeBytes: MethodTypeDesc,
    mtdDecodeAdapted: MethodTypeDesc,
) {
    val decodeFactoryType = if (spec.hasAdapters) MethodTypeDesc.of(CD_FUNCTION1, CD_ADAPTER_ARRAY) else MethodTypeDesc.of(CD_FUNCTION1)
    val decodeImplType = if (spec.hasAdapters) mtdDecodeAdapted else mtdDecodeBytes
    if (spec.hasAdapters) loadAdapters()
    emitLambda(cb, spec.stubDesc, "invoke", decodeFactoryType, MTD_FN1_SAM, spec.decodeName, decodeImplType, mtdDecodeBytes)
}

internal fun emitGrantedArray(
    cb: CodeBuilder,
    grantedIndices: List<Int>,
    loadParam: (Int) -> Unit,
) {
    cb.loadConstant(grantedIndices.size)
    cb.anewarray(CD_READ_FD)
    grantedIndices.forEachIndexed { arrayIndex, paramIndex ->
        cb.dup()
        cb.loadConstant(arrayIndex)
        loadParam(paramIndex)
        cb.aastore()
    }
}

internal fun CodeBuilder.ldcString(value: String) {
    val _ = ldc(constantPool().stringEntry(value))
}
