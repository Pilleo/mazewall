package io.mazewall.portal.spi.schema

import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BROKER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CODEC
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_GENERATED_METHOD
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MALFORMED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READ_FD
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UNIT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_ENCODED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_RECONSTRUCTED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_BROKER_VALIDATED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_DISPATCH
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN1_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_VOID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import io.mazewall.portal.wire.PortalWireBroker
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassHierarchyResolver
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.classfile.instruction.SwitchCase
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType

/**
 * Synthesizes host stubs and worker dispatchers via JDK 25 `java.lang.classfile`.
 * Same-module contracts use `MethodHandles.Lookup.defineHiddenClass`; cross-module contracts
 * use an isolated child `ClassLoader` parented on `contract.classLoader` (no `--add-opens`).
 * Zero reflection runs on hot RPC calls.
 */
internal object RuntimeCodecClassGenerator {
    private const val ACC_PUBLIC = ClassFile.ACC_PUBLIC
    private const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
    private const val ACC_STATIC = ClassFile.ACC_STATIC
    private const val ACC_FINAL = ClassFile.ACC_FINAL
    private const val ACC_SUPER = ClassFile.ACC_SUPER
    private const val BROKER_FIELD = "broker"
    private const val DISPATCH_METHOD_ID_PARAM = 1
    private const val DISPATCH_PAYLOAD_PARAM = 2
    private const val DISPATCH_GRANTED_PARAM = 3
    private const val DISPATCH_METHOD_GRANTED_PARAM = 2
    private val MTD_DECODE_BYTES = MethodTypeDesc.of(CD_OBJECT, CD_BYTE_ARRAY)

    fun synthesizeStubConstructor(schema: RuntimeServiceSchema): MethodHandle {
        val contract = schema.service
        val className = contract.name + "\$\$MazewallPortalStub"
        val stubDesc = ClassDesc.of(className)
        val bytes = buildStubBytes(schema, stubDesc)
        val (lookup, defined) = definePortalClass(contract, className, bytes)
        return lookup.findConstructor(defined, MethodType.methodType(Void.TYPE, PortalWireBroker::class.java))
    }

    fun <S : Any> instantiateStub(
        contract: Class<S>,
        constructor: MethodHandle,
        broker: PortalWireBroker,
    ): S = contract.cast(constructor.invoke(broker))

    fun synthesizeDispatcherHandle(schema: RuntimeServiceSchema): MethodHandle {
        val contract = schema.service
        val className = contract.name + "\$\$MazewallPortalDispatcher"
        val dispatcherDesc = ClassDesc.of(className)
        val bytes = buildDispatcherBytes(schema, dispatcherDesc)
        val (lookup, defined) = definePortalClass(contract, className, bytes)
        return lookup.findStatic(
            defined,
            "dispatch",
            MethodType.methodType(
                ByteArray::class.java,
                Any::class.java,
                Int::class.javaPrimitiveType,
                ByteArray::class.java,
                List::class.java,
            ),
        )
    }

    private fun definePortalClass(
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

    private class SyntheticPortalClassLoader(
        parent: ClassLoader?,
    ) : ClassLoader(parent) {
        fun define(
            name: String,
            bytes: ByteArray,
        ): Class<*> = defineClass(name, bytes, 0, bytes.size)
    }

    private fun classFileFor(loader: ClassLoader): ClassFile =
        ClassFile.of(
            ClassFile.ClassHierarchyResolverOption.of(
                ClassHierarchyResolver.ofClassLoading(loader),
            ),
        )

    private fun buildStubBytes(
        schema: RuntimeServiceSchema,
        stubDesc: ClassDesc,
    ): ByteArray {
        val contract = schema.service
        val contractDesc = classDescOf(contract)
        val helperEmitter = RuntimeCodecHelperEmitter(stubDesc, contract.classLoader)
        return classFileFor(contract.classLoader).build(stubDesc) { clb ->
            clb.withFlags(ACC_PUBLIC or ACC_FINAL or ACC_SUPER)
            clb.withSuperclass(ConstantDescs.CD_Object)
            clb.withInterfaceSymbols(contractDesc)
            clb.withField(BROKER_FIELD, CD_BROKER, ACC_PRIVATE or ACC_FINAL)
            emitStubConstructor(clb, stubDesc)
            emitStubToString(clb, contract.name)
            schema.methods.forEachIndexed { index, method ->
                emitStubMethod(clb, stubDesc, method, index, helperEmitter)
            }
            helperEmitter.flush(clb)
        }
    }

    private fun emitStubConstructor(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
    ) {
        clb.withMethodBody(ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_BROKER), ACC_PUBLIC) { cb ->
            cb.aload(0)
            cb.invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME, MTD_VOID)
            cb.aload(0)
            cb.aload(1)
            cb.putfield(stubDesc, BROKER_FIELD, CD_BROKER)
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
        method: RuntimeMethodSchema,
        methodIndex: Int,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val encodeName = "encodeMethod_$methodIndex"
        val decodeName = "decodeMethod_$methodIndex"
        val encodedParams = method.parameters.withIndex().filter { it.value.kind !is Kind.ReadFd }
        val grantedParams = method.parameters.withIndex().filter { it.value.kind is Kind.ReadFd }
        val reconstruct = containsRecord(method.replyKind)
        val capturedDescs = encodedParams.map { classDescOf(method.method.parameterTypes[it.index]) }
        val encodeImplType = MethodTypeDesc.of(CD_OBJECT, capturedDescs + CD_WRITER)

        if (encodedParams.isNotEmpty()) {
            emitStubEncodeHelper(clb, encodeName, encodeImplType, method, encodedParams, helpers)
        }
        emitStubDecodeHelper(clb, stubDesc, decodeName, method, reconstruct, helpers)
        emitStubInvocation(clb, stubDesc, method, encodeName, decodeName, encodeImplType, encodedParams, grantedParams, reconstruct)
    }

    private fun emitStubEncodeHelper(
        clb: ClassBuilder,
        encodeName: String,
        encodeImplType: MethodTypeDesc,
        method: RuntimeMethodSchema,
        encodedParams: List<IndexedValue<RuntimeParameterSchema>>,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        clb.withMethodBody(encodeName, encodeImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
            val writerSlot = cb.parameterSlot(encodedParams.size)
            encodedParams.forEachIndexed { capturedIndex, indexedParam ->
                val paramType = method.method.parameterTypes[indexedParam.index]
                cb.loadLocal(TypeKind.from(classDescOf(paramType)), cb.parameterSlot(capturedIndex))
                emitBox(cb, paramType)
                val valueSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(valueSlot)
                helpers.emitEncodeValue(cb, writerSlot, valueSlot, indexedParam.value.kind, indexedParam.value.nullable)
            }
            cb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
            cb.areturn()
        }
    }

    private fun emitStubDecodeHelper(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        decodeName: String,
        method: RuntimeMethodSchema,
        reconstruct: Boolean,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        clb.withMethodBody(decodeName, MTD_DECODE_BYTES, ACC_PRIVATE or ACC_STATIC) { cb ->
            val returnContext = "${method.method.declaringClass.name}.${method.method.name}.return"
            cb.new_(CD_READER)
            cb.dup()
            cb.aload(cb.parameterSlot(0))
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
                is Kind.Value -> emitStubDecodeValue(cb, stubDesc, readerSlot, kind, method.replyNullable, reconstruct, helpers)
            }
        }
    }

    private fun emitStubDecodeValue(
        cb: CodeBuilder,
        stubDesc: ClassDesc,
        readerSlot: Int,
        kind: Kind.Value,
        nullable: Boolean,
        reconstruct: Boolean,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val resultSlot = cb.allocateLocal(TypeKind.REFERENCE)
        if (reconstruct) {
            val deferredFnName = helpers.emitDecodeDeferredFn(kind, nullable)
            cb.aload(readerSlot)
            cb.invokestatic(stubDesc, deferredFnName, MethodTypeDesc.of(CD_OBJECT, CD_READER))
        } else {
            helpers.emitDecodeValue(cb, readerSlot, kind, nullable)
        }
        cb.astore(resultSlot)
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)
        cb.aload(resultSlot)
        cb.areturn()
    }

    private fun emitStubInvocation(
        clb: ClassBuilder,
        stubDesc: ClassDesc,
        method: RuntimeMethodSchema,
        encodeName: String,
        decodeName: String,
        encodeImplType: MethodTypeDesc,
        encodedParams: List<IndexedValue<RuntimeParameterSchema>>,
        grantedParams: List<IndexedValue<RuntimeParameterSchema>>,
        reconstruct: Boolean,
    ) {
        val hasEncoded = encodedParams.isNotEmpty()
        val mtd = methodTypeDescOf(method.method)
        clb.withMethodBody(method.method.name, mtd, ACC_PUBLIC) { cb ->
            cb.aload(0)
            cb.getfield(stubDesc, BROKER_FIELD, CD_BROKER)
            cb.new_(CD_GENERATED_METHOD)
            cb.dup()
            cb.loadConstant(method.id)
            cb.invokespecial(CD_GENERATED_METHOD, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
            if (!reconstruct && !hasEncoded) {
                cb.iconst_0()
                cb.newarray(TypeKind.BYTE)
            }
            emitGrantedArray(cb, grantedParams.map { it.index }, method.method.parameterTypes)
            emitBrokerCall(cb, stubDesc, method, encodeName, decodeName, encodeImplType, encodedParams.map { it.index }, hasEncoded, reconstruct)
            emitUnboxOrCast(cb, method.method.returnType)
            cb.return_(TypeKind.from(mtd.returnType()))
        }
    }

    private fun emitBrokerCall(
        cb: CodeBuilder,
        stubDesc: ClassDesc,
        method: RuntimeMethodSchema,
        encodeName: String,
        decodeName: String,
        encodeImplType: MethodTypeDesc,
        encodedIndices: List<Int>,
        hasEncoded: Boolean,
        reconstruct: Boolean,
    ) {
        if (reconstruct) {
            if (hasEncoded) {
                emitEncodeLambda(cb, stubDesc, encodeName, encodeImplType, encodedIndices, method.method.parameterTypes)
            } else {
                cb.aconst_null()
            }
            emitLambda(cb, stubDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION1), MTD_FN1_SAM, decodeName, MTD_DECODE_BYTES, MTD_DECODE_BYTES)
            cb.invokeinterface(CD_BROKER, "invokeReconstructed", MTD_BROKER_RECONSTRUCTED)
        } else if (hasEncoded) {
            emitEncodeLambda(cb, stubDesc, encodeName, encodeImplType, encodedIndices, method.method.parameterTypes)
            emitLambda(cb, stubDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION1), MTD_FN1_SAM, decodeName, MTD_DECODE_BYTES, MTD_DECODE_BYTES)
            cb.invokeinterface(CD_BROKER, "invokeEncoded", MTD_BROKER_ENCODED)
        } else {
            emitLambda(cb, stubDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION1), MTD_FN1_SAM, decodeName, MTD_DECODE_BYTES, MTD_DECODE_BYTES)
            cb.invokeinterface(CD_BROKER, "invokeValidated", MTD_BROKER_VALIDATED)
        }
    }

    private fun emitGrantedArray(
        cb: CodeBuilder,
        grantedIndices: List<Int>,
        parameterTypes: Array<Class<*>>,
    ) {
        cb.loadConstant(grantedIndices.size)
        cb.anewarray(CD_READ_FD)
        grantedIndices.forEachIndexed { arrayIndex, paramIndex ->
            cb.dup()
            cb.loadConstant(arrayIndex)
            cb.loadLocal(TypeKind.from(classDescOf(parameterTypes[paramIndex])), cb.parameterSlot(paramIndex))
            cb.aastore()
        }
    }

    private fun emitEncodeLambda(
        cb: CodeBuilder,
        owner: ClassDesc,
        encodeName: String,
        encodeImplType: MethodTypeDesc,
        encodedIndices: List<Int>,
        parameterTypes: Array<Class<*>>,
    ) {
        val capturedDescs = encodedIndices.map { classDescOf(parameterTypes[it]) }
        encodedIndices.forEach { paramIndex ->
            cb.loadLocal(TypeKind.from(classDescOf(parameterTypes[paramIndex])), cb.parameterSlot(paramIndex))
        }
        emitLambda(
            cb = cb,
            owner = owner,
            interfaceMethodName = "invoke",
            factoryType = MethodTypeDesc.of(CD_FUNCTION1, capturedDescs),
            samMethodType = MTD_FN1_SAM,
            implName = encodeName,
            implType = encodeImplType,
            instantiatedType = MethodTypeDesc.of(CD_OBJECT, CD_WRITER),
        )
    }

    private fun buildDispatcherBytes(
        schema: RuntimeServiceSchema,
        dispatcherDesc: ClassDesc,
    ): ByteArray {
        val contract = schema.service
        val helperEmitter = RuntimeCodecHelperEmitter(dispatcherDesc, contract.classLoader)
        return classFileFor(contract.classLoader).build(dispatcherDesc) { clb ->
            clb.withFlags(ACC_PUBLIC or ACC_FINAL or ACC_SUPER)
            clb.withSuperclass(ConstantDescs.CD_Object)
            schema.methods.forEachIndexed { index, method ->
                emitDispatcherMethod(clb, dispatcherDesc, contract, method, index, helperEmitter)
            }
            emitDispatchSwitch(clb, dispatcherDesc, schema.methods)
            helperEmitter.flush(clb)
        }
    }

    private fun emitDispatchSwitch(
        clb: ClassBuilder,
        dispatcherDesc: ClassDesc,
        methods: List<RuntimeMethodSchema>,
    ) {
        clb.withMethodBody("dispatch", MTD_DISPATCH, ACC_PUBLIC or ACC_STATIC) { cb ->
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
                cb.invokestatic(
                    dispatcherDesc,
                    "dispatchMethod_${entry.index}",
                    MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_BYTE_ARRAY, CD_LIST),
                )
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
        helpers: RuntimeCodecHelperEmitter,
    ) {
        val mtd = MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_BYTE_ARRAY, CD_LIST)
        val contractDesc = classDescOf(contract)
        clb.withMethodBody("dispatchMethod_$methodIndex", mtd, ACC_PRIVATE or ACC_STATIC) { cb ->
            val methodContext = "${contract.name}.${method.method.name}"
            cb.getstatic(CD_CODEC, "INSTANCE", CD_CODEC)
            cb.aload(cb.parameterSlot(DISPATCH_METHOD_GRANTED_PARAM))
            cb.invokeinterface(CD_LIST, "size", MethodTypeDesc.of(CD_INT))
            cb.loadConstant(method.capabilityCount)
            cb.ldcString(methodContext)
            cb.invokevirtual(CD_CODEC, "requireCapabilityCount", MethodTypeDesc.of(CD_VOID, CD_INT, CD_INT, CD_STRING))

            cb.new_(CD_READER)
            cb.dup()
            cb.aload(cb.parameterSlot(1))
            cb.ldcString(methodContext)
            cb.invokespecial(CD_READER, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_BYTE_ARRAY, CD_STRING))
            val readerSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(readerSlot)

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
                    is Kind.InputSnapshot, is Kind.Value -> {
                        val deferred = containsRecord(kind)
                        argDeferred[index] = deferred
                        val readFnName = helpers.emitParamReadFn(kind, param.nullable, deferred)
                        cb.aload(readerSlot)
                        cb.ldcString(param.sourceName)
                        cb.aload(readerSlot)
                        emitLambda(
                            cb = cb,
                            owner = dispatcherDesc,
                            interfaceMethodName = "invoke",
                            factoryType = MethodTypeDesc.of(CD_FUNCTION0, CD_READER),
                            samMethodType = MTD_FN0_SAM,
                            implName = readFnName,
                            implType = MethodTypeDesc.of(CD_OBJECT, CD_READER),
                        )
                        cb.invokevirtual(CD_READER, "inContext", MethodTypeDesc.of(CD_OBJECT, CD_STRING, CD_FUNCTION0))
                        cb.astore(localSlot)
                    }
                }
            }

            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "requireExhausted", MTD_VOID)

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
            emitDispatcherReturn(cb, method, helpers)
        }
    }

    private fun emitDispatcherReturn(
        cb: CodeBuilder,
        method: RuntimeMethodSchema,
        helpers: RuntimeCodecHelperEmitter,
    ) {
        when (val replyKind = method.replyKind) {
            Kind.UnitT -> {
                cb.iconst_0()
                cb.newarray(TypeKind.BYTE)
                cb.areturn()
            }
            is Kind.Value -> {
                emitBox(cb, method.method.returnType)
                val returnSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(returnSlot)
                cb.invokestatic(CD_WRITER, "forReply", MethodTypeDesc.of(CD_WRITER))
                val writerSlot = cb.allocateLocal(TypeKind.REFERENCE)
                cb.astore(writerSlot)
                helpers.emitEncodeValue(cb, writerSlot, returnSlot, replyKind, method.replyNullable)
                cb.aload(writerSlot)
                cb.invokevirtual(CD_WRITER, "toByteArray", MethodTypeDesc.of(CD_BYTE_ARRAY))
                cb.areturn()
            }
        }
    }
}

internal fun CodeBuilder.ldcString(value: String) {
    val _ = ldc(constantPool().stringEntry(value))
}
