@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [classfile-synthesis] Resolves reflected Class/Method/Field descriptors for JDK Class-File bytecode emission.

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import java.lang.classfile.CodeBuilder
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.lang.reflect.Modifier

internal object RuntimeClassfileDescs {
    val CD_BYTE_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[B")
    val CD_INT_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[I")
    val CD_LONG_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[J")
    val CD_FLOAT_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[F")
    val CD_DOUBLE_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[D")
    val CD_STRING: ClassDesc = ConstantDescs.CD_String
    val CD_OBJECT: ClassDesc = ConstantDescs.CD_Object
    val CD_VOID: ClassDesc = ConstantDescs.CD_void
    val CD_INT: ClassDesc = ConstantDescs.CD_int
    val CD_LONG: ClassDesc = ConstantDescs.CD_long
    val CD_DOUBLE: ClassDesc = ConstantDescs.CD_double
    val CD_FLOAT: ClassDesc = ConstantDescs.CD_float
    val CD_SHORT: ClassDesc = ConstantDescs.CD_short
    val CD_BYTE: ClassDesc = ConstantDescs.CD_byte
    val CD_CHAR: ClassDesc = ConstantDescs.CD_char
    val CD_BOOLEAN: ClassDesc = ConstantDescs.CD_boolean
    val CD_CLASS: ClassDesc = ConstantDescs.CD_Class
    val CD_ENUM: ClassDesc = ClassDesc.of("java.lang.Enum")
    val CD_LIST: ClassDesc = ClassDesc.of("java.util.List")
    val CD_ARRAY_LIST: ClassDesc = ClassDesc.of("java.util.ArrayList")
    val CD_MAP: ClassDesc = ClassDesc.of("java.util.Map")
    val CD_MAP_ENTRY: ClassDesc = ClassDesc.of("java.util.Map\$Entry")
    val CD_LINKED_HASH_MAP: ClassDesc = ClassDesc.of("java.util.LinkedHashMap")
    val CD_COLLECTIONS: ClassDesc = ClassDesc.of("java.util.Collections")
    val CD_ITERATOR: ClassDesc = ClassDesc.of("java.util.Iterator")
    val CD_SET: ClassDesc = ClassDesc.of("java.util.Set")
    val CD_OBJECTS: ClassDesc = ClassDesc.of("java.util.Objects")
    val CD_INPUT_STREAM: ClassDesc = ClassDesc.of("java.io.InputStream")
    val CD_PORTAL_BLOB: ClassDesc = ClassDesc.of("dev.mazewall.portal.PortalBlob")
    val CD_UUID: ClassDesc = ClassDesc.of("java.util.UUID")
    val CD_INSTANT: ClassDesc = ClassDesc.of("java.time.Instant")
    val CD_LOCAL_DATE: ClassDesc = ClassDesc.of("java.time.LocalDate")
    val CD_LOCAL_TIME: ClassDesc = ClassDesc.of("java.time.LocalTime")
    val CD_LOCAL_DATE_TIME: ClassDesc = ClassDesc.of("java.time.LocalDateTime")
    val CD_OFFSET_DATE_TIME: ClassDesc = ClassDesc.of("java.time.OffsetDateTime")
    val CD_ZONED_DATE_TIME: ClassDesc = ClassDesc.of("java.time.ZonedDateTime")
    val CD_DURATION: ClassDesc = ClassDesc.of("java.time.Duration")
    val CD_PERIOD: ClassDesc = ClassDesc.of("java.time.Period")
    val CD_URI: ClassDesc = ClassDesc.of("java.net.URI")
    val CD_BIG_DECIMAL: ClassDesc = ClassDesc.of("java.math.BigDecimal")
    val CD_BIG_INTEGER: ClassDesc = ClassDesc.of("java.math.BigInteger")
    val CD_OPTIONAL: ClassDesc = ClassDesc.of("java.util.Optional")
    val CD_UNIT: ClassDesc = ClassDesc.of("kotlin.Unit")
    val CD_FUNCTION0: ClassDesc = ClassDesc.of("kotlin.jvm.functions.Function0")
    val CD_FUNCTION1: ClassDesc = ClassDesc.of("kotlin.jvm.functions.Function1")
    val CD_CONTINUATION: ClassDesc = ClassDesc.of("kotlin.coroutines.Continuation")
    val CD_CLASS_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[Ljava/lang/Class;")
    val CD_THROWABLE: ClassDesc = ConstantDescs.CD_Throwable
    val CD_BROKER: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalWireBroker")
    val CD_REPLY_BUDGET_PROFILE: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.ReplyBudgetProfile")
    val CD_METHOD: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalMethod")
    val CD_GENERATED_METHOD: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalMethod\$Generated")
    val CD_CODEC: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCodec")
    val CD_RICH_CODEC: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalRichCodec")
    val CD_AUX_CODEC: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalAuxiliaryCodec")
    val CD_READER: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCodec\$Reader")
    val CD_WRITER: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalRequestWriter")
    val CD_READ_FD: ClassDesc = ClassDesc.of("dev.mazewall.portal.Capability\$ReadFd")
    val CD_READ_FD_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[Ldev/mazewall/portal/Capability\$ReadFd;")
    val CD_MALFORMED: ClassDesc = ClassDesc.of("dev.mazewall.portal.PortalMalformedPayloadException")
    val CD_REMOTE_CALL_EX: ClassDesc = ClassDesc.of("dev.mazewall.portal.PortalRemoteCallException")
    val CD_EXCEPTION_MAPPER: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalDeclaredExceptionMapper")
    val CD_SUSPEND_BRIDGE: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalSuspendBridge")
    val CD_ADAPTER: ClassDesc = ClassDesc.of("dev.mazewall.portal.PortalTypeAdapter")
    val CD_ADAPTER_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[Ldev/mazewall/portal/PortalTypeAdapter;")
    val CD_ADAPTER_BRIDGE: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalTypeAdapterBridge")
    val CD_CALLBACK_DISPATCHER: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCallbackDispatcher")
    val CD_CALLBACK_SPEC: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCallbackSpec")
    val CD_CALLBACK_OUTCOME: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCallbackOutcome")
    val CD_CALLBACK_OUTCOME_OK: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCallbackOutcome\$Ok")
    val CD_CALLBACK_OUTCOME_DECLARED_ERROR: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCallbackOutcome\$DeclaredError")
    val CD_CALLBACK_WIRE: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalCallbackWire")
    val CD_WORKER_CALLBACK_SINK: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalWorkerCallbackSink")
    val CD_HANDLE_PIN: ClassDesc = ClassDesc.of("dev.mazewall.portal.PortalHandlePin")
    val CD_HANDLE_PROXY: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalHandleProxy")
    val CD_HANDLE_STUB_FACTORY: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalHandleStubFactory")
    val CD_HANDLE_STUB_FACTORY_ARRAY: ClassDesc = ClassDesc.ofDescriptor("[Ldev/mazewall/portal/wire/PortalHandleStubFactory;")
    val CD_HANDLE_TABLE_SCOPE: ClassDesc = ClassDesc.of("dev.mazewall.portal.wire.PortalHandleTableScope")
    val CD_AUTO_CLOSEABLE: ClassDesc = ClassDesc.of("java.lang.AutoCloseable")

    val MTD_VOID: MethodTypeDesc = MethodTypeDesc.of(CD_VOID)
    val MTD_FN0_SAM: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT)
    val MTD_FN1_SAM: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_OBJECT)
    val MTD_DISPATCH: MethodTypeDesc = MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_INT, CD_BYTE_ARRAY, CD_LIST)
    val MTD_DISPATCH_ADAPTED: MethodTypeDesc = MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_INT, CD_BYTE_ARRAY, CD_LIST, CD_ADAPTER_ARRAY)
    val MTD_DISPATCH_CALLBACK: MethodTypeDesc = MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_INT, CD_BYTE_ARRAY, CD_LIST, CD_WORKER_CALLBACK_SINK)
    val MTD_DISPATCH_CALLBACK_ADAPTED: MethodTypeDesc =
        MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_INT, CD_BYTE_ARRAY, CD_LIST, CD_WORKER_CALLBACK_SINK, CD_ADAPTER_ARRAY)
    val MTD_ADAPTER_CONVERT: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_ADAPTER, CD_OBJECT)
    val MTD_SUSPEND_SUBMIT: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_CONTINUATION, CD_CLASS_ARRAY, CD_FUNCTION0)
    val MTD_SUSPEND_WORKER: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_FUNCTION1)
    val CD_VOID_WRAPPER: ClassDesc = ClassDesc.of("java.lang.Void")
    val MTD_RETHROW_ORDINAL: MethodTypeDesc = MethodTypeDesc.of(CD_VOID_WRAPPER, CD_REMOTE_CALL_EX, CD_INT, CD_CLASS_ARRAY)
    val MTD_WRAP_DECLARED: MethodTypeDesc = MethodTypeDesc.of(CD_VOID_WRAPPER, CD_THROWABLE, CD_INT)
    val MTD_BROKER_VALIDATED: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_METHOD, CD_BYTE_ARRAY, CD_READ_FD_ARRAY, CD_REPLY_BUDGET_PROFILE, CD_FUNCTION1)
    val MTD_BROKER_ENCODED: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_METHOD, CD_READ_FD_ARRAY, CD_REPLY_BUDGET_PROFILE, CD_FUNCTION1, CD_FUNCTION1)
    val MTD_BROKER_RECONSTRUCTED: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_METHOD, CD_READ_FD_ARRAY, CD_FUNCTION1, CD_FUNCTION1)
    val MTD_BROKER_OUTBOUND_BLOB: MethodTypeDesc = MethodTypeDesc.of(CD_PORTAL_BLOB, CD_METHOD, CD_READ_FD_ARRAY, CD_FUNCTION1, CD_LONG)
    val MTD_BROKER_WITH_CALLBACKS: MethodTypeDesc =
        MethodTypeDesc.of(CD_OBJECT, CD_METHOD, CD_READ_FD_ARRAY, CD_REPLY_BUDGET_PROFILE, CD_FUNCTION1, CD_CALLBACK_SPEC, CD_FUNCTION1)
    val MTD_BROKER_OUTBOUND_BLOB_WITH_CALLBACKS: MethodTypeDesc =
        MethodTypeDesc.of(CD_PORTAL_BLOB, CD_METHOD, CD_READ_FD_ARRAY, CD_FUNCTION1, CD_LONG, CD_CALLBACK_SPEC)
    val MTD_CALLBACK_DISPATCHER_SAM: MethodTypeDesc = MethodTypeDesc.of(CD_FUNCTION0, CD_READER, CD_INT)
    val MTD_CALLBACK_SPEC_INIT: MethodTypeDesc = MethodTypeDesc.of(CD_VOID, CD_CALLBACK_DISPATCHER, CD_REPLY_BUDGET_PROFILE)
    val MTD_SINK_NEW_WRITER: MethodTypeDesc = MethodTypeDesc.of(CD_WRITER, CD_INT, CD_INT)
    val MTD_SINK_INVOKE: MethodTypeDesc = MethodTypeDesc.of(CD_READER, CD_WRITER, CD_CLASS_ARRAY)
    val MTD_CONSUME_OUTBOUND_BLOB_SLOT: MethodTypeDesc = MethodTypeDesc.of(CD_READ_FD, CD_READER)
    val MTD_ENCODE_OUTBOUND_BLOB: MethodTypeDesc = MethodTypeDesc.of(CD_BYTE_ARRAY, CD_READ_FD, CD_PORTAL_BLOB)
    val MTD_BROKER_HANDLE_OPEN: MethodTypeDesc =
        MethodTypeDesc.of(CD_AUTO_CLOSEABLE, CD_METHOD, CD_INT, CD_STRING, CD_READ_FD_ARRAY, CD_FUNCTION1, CD_HANDLE_STUB_FACTORY)
    val MTD_BROKER_PINNED_VALIDATED: MethodTypeDesc =
        MethodTypeDesc.of(CD_OBJECT, CD_HANDLE_PIN, CD_METHOD, CD_READ_FD_ARRAY, CD_REPLY_BUDGET_PROFILE, CD_FUNCTION1)
    val MTD_BROKER_PINNED_ENCODED: MethodTypeDesc =
        MethodTypeDesc.of(CD_OBJECT, CD_HANDLE_PIN, CD_METHOD, CD_READ_FD_ARRAY, CD_REPLY_BUDGET_PROFILE, CD_FUNCTION1, CD_FUNCTION1)
    val MTD_BROKER_PINNED_RECONSTRUCTED: MethodTypeDesc =
        MethodTypeDesc.of(CD_OBJECT, CD_HANDLE_PIN, CD_METHOD, CD_READ_FD_ARRAY, CD_FUNCTION1, CD_FUNCTION1)
    val MTD_BROKER_PINNED_OUTBOUND_BLOB: MethodTypeDesc =
        MethodTypeDesc.of(CD_PORTAL_BLOB, CD_HANDLE_PIN, CD_METHOD, CD_READ_FD_ARRAY, CD_FUNCTION1, CD_LONG)
    val MTD_HANDLE_REGISTER_ENCODE: MethodTypeDesc = MethodTypeDesc.of(CD_BYTE_ARRAY, CD_OBJECT, CD_INT)
    val MTD_HANDLE_LOOKUP: MethodTypeDesc = MethodTypeDesc.of(CD_OBJECT, CD_INT, CD_INT, CD_CLASS)
    val MTD_HANDLE_FORMAT_TO_STRING: MethodTypeDesc = MethodTypeDesc.of(CD_STRING, CD_STRING, CD_HANDLE_PIN)

    val BSM_LAMBDA: DirectMethodHandleDesc =
        MethodHandleDesc.ofMethod(
            DirectMethodHandleDesc.Kind.STATIC,
            ClassDesc.of("java.lang.invoke.LambdaMetafactory"),
            "metafactory",
            MethodTypeDesc.of(
                ClassDesc.of("java.lang.invoke.CallSite"),
                ClassDesc.of("java.lang.invoke.MethodHandles\$Lookup"),
                CD_STRING,
                ClassDesc.of("java.lang.invoke.MethodType"),
                ClassDesc.of("java.lang.invoke.MethodType"),
                ClassDesc.of("java.lang.invoke.MethodHandle"),
                ClassDesc.of("java.lang.invoke.MethodType"),
            ),
        )

    fun classDescOf(type: Class<*>): ClassDesc = ClassDesc.ofDescriptor(type.descriptorString())

    fun methodTypeDescOf(method: Method): MethodTypeDesc =
        MethodTypeDesc.of(
            classDescOf(method.returnType),
            method.parameterTypes.map(::classDescOf),
        )

    fun emitLambda(
        cb: CodeBuilder,
        owner: ClassDesc,
        interfaceMethodName: String,
        factoryType: MethodTypeDesc,
        samMethodType: MethodTypeDesc,
        implName: String,
        implType: MethodTypeDesc,
        instantiatedType: MethodTypeDesc = samMethodType,
    ) {
        val target = MethodHandleDesc.ofMethod(DirectMethodHandleDesc.Kind.STATIC, owner, implName, implType)
        cb.invokedynamic(
            DynamicCallSiteDesc.of(
                BSM_LAMBDA,
                interfaceMethodName,
                factoryType,
                samMethodType,
                target,
                instantiatedType,
            ),
        )
    }

    fun emitBox(
        cb: CodeBuilder,
        type: Class<*>,
    ) {
        if (!type.isPrimitive) return
        when (type) {
            Boolean::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Boolean, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Boolean, CD_BOOLEAN))
            Byte::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Byte, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Byte, CD_BYTE))
            Short::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Short, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Short, CD_SHORT))
            Int::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Integer, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Integer, CD_INT))
            Long::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Long, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Long, CD_LONG))
            Float::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Float, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Float, CD_FLOAT))
            Double::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Double, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Double, CD_DOUBLE))
            Char::class.javaPrimitiveType ->
                cb.invokestatic(ConstantDescs.CD_Character, "valueOf", MethodTypeDesc.of(ConstantDescs.CD_Character, CD_CHAR))
            Void.TYPE -> cb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
            else -> error("unsupported primitive type: $type")
        }
    }

    fun emitUnboxOrCast(
        cb: CodeBuilder,
        type: Class<*>,
    ) {
        if (!type.isPrimitive) {
            if (type != Any::class.java) {
                cb.checkcast(classDescOf(type))
            }
            return
        }
        when (type) {
            Boolean::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Boolean)
                cb.invokevirtual(ConstantDescs.CD_Boolean, "booleanValue", MethodTypeDesc.of(CD_BOOLEAN))
            }
            Byte::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Byte)
                cb.invokevirtual(ConstantDescs.CD_Byte, "byteValue", MethodTypeDesc.of(CD_BYTE))
            }
            Short::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Short)
                cb.invokevirtual(ConstantDescs.CD_Short, "shortValue", MethodTypeDesc.of(CD_SHORT))
            }
            Int::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Integer)
                cb.invokevirtual(ConstantDescs.CD_Integer, "intValue", MethodTypeDesc.of(CD_INT))
            }
            Long::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Long)
                cb.invokevirtual(ConstantDescs.CD_Long, "longValue", MethodTypeDesc.of(CD_LONG))
            }
            Float::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Float)
                cb.invokevirtual(ConstantDescs.CD_Float, "floatValue", MethodTypeDesc.of(CD_FLOAT))
            }
            Double::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Double)
                cb.invokevirtual(ConstantDescs.CD_Double, "doubleValue", MethodTypeDesc.of(CD_DOUBLE))
            }
            Char::class.javaPrimitiveType -> {
                cb.checkcast(ConstantDescs.CD_Character)
                cb.invokevirtual(ConstantDescs.CD_Character, "charValue", MethodTypeDesc.of(CD_CHAR))
            }
            Void.TYPE -> cb.pop()
            else -> error("unsupported primitive type: $type")
        }
    }

    fun emitRequireNonNull(cb: CodeBuilder) {
        cb.invokestatic(CD_OBJECTS, "requireNonNull", MethodTypeDesc.of(CD_OBJECT, CD_OBJECT))
        cb.pop()
    }

    fun resolveRecordReaderMember(
        owner: Class<*>,
        component: BoundaryTypes.Kind.Component,
    ): ReaderMember =
        when (val reader = component.reader) {
            is BoundaryTypes.Kind.Reader.Field -> ReaderMember.FieldMember(owner.getField(reader.name))
            is BoundaryTypes.Kind.Reader.Method -> ReaderMember.MethodMember(owner.getMethod(reader.name))
            is BoundaryTypes.Kind.Reader.KotlinProperty -> {
                val expectedName = if (owner.isRecord) reader.name else BoundaryTypes.kotlinGetterName(reader.name)
                val method =
                    owner.methods.firstOrNull {
                        Modifier.isPublic(it.modifiers) &&
                            !Modifier.isStatic(it.modifiers) &&
                            it.parameterCount == 0 &&
                            it.name == expectedName
                    } ?: error("Missing getter for Kotlin property ${owner.name}.${reader.name}")
                ReaderMember.MethodMember(method)
            }
        }

    fun containsRecord(kind: Kind): Boolean = BoundaryTypes.containsRecord(kind)

    fun subtypeTypeName(kind: Kind.Value): BoundaryTypeName = BoundaryTypes.sealedSubtypeTypeName(kind)

    fun resolveRecordConstructor(type: Class<*>): java.lang.reflect.Constructor<*> =
        if (type.isRecord) {
            requireNotNull(BoundaryTypes.findRecordCanonicalConstructor(type)) {
                "record ${type.name} missing canonical constructor"
            }
        } else {
            type.constructors.single { Modifier.isPublic(it.modifiers) && it.parameterCount > 0 }
        }

    sealed interface ReaderMember {
        data class MethodMember(
            val method: Method,
        ) : ReaderMember

        data class FieldMember(
            val field: Field,
        ) : ReaderMember
    }

    fun emitWriteToString(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.invokevirtual(CD_OBJECT, "toString", MethodTypeDesc.of(CD_STRING))
        cb.invokevirtual(CD_WRITER, "string", MethodTypeDesc.of(CD_VOID, CD_STRING))
    }

    fun emitWriteEnum(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(CD_ENUM)
        cb.invokevirtual(CD_WRITER, "enumValue", MethodTypeDesc.of(CD_VOID, CD_ENUM))
    }

    fun emitWriteBlob(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(CD_PORTAL_BLOB)
        cb.invokestatic(CD_AUX_CODEC, "blob", MethodTypeDesc.of(CD_VOID, CD_WRITER, CD_PORTAL_BLOB))
    }

    fun emitWriteSnapshot(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.InputSnapshot,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(CD_INPUT_STREAM)
        cb.loadConstant(kind.maximumBytes)
        cb.invokevirtual(CD_WRITER, "inputSnapshot", MethodTypeDesc.of(CD_VOID, CD_INPUT_STREAM, CD_INT))
    }

    fun emitReadBlob(
        cb: CodeBuilder,
        readerSlot: Int,
    ) {
        cb.aload(readerSlot)
        cb.invokestatic(CD_AUX_CODEC, "portalBlob", MethodTypeDesc.of(CD_PORTAL_BLOB, CD_READER))
    }

    fun emitReadSnapshot(
        cb: CodeBuilder,
        readerSlot: Int,
        kind: Kind.InputSnapshot,
    ) {
        cb.aload(readerSlot)
        cb.loadConstant(kind.maximumBytes)
        cb.invokestatic(CD_AUX_CODEC, "inputSnapshot", MethodTypeDesc.of(CD_INPUT_STREAM, CD_READER, CD_INT))
    }

    fun emitWritePrimitive(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        spec: RuntimeCodecHelperEmitter.PrimitiveSpec,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        emitUnboxOrCast(cb, spec.primitive)
        cb.invokevirtual(CD_WRITER, spec.methodName, MethodTypeDesc.of(CD_VOID, spec.desc))
    }

    fun emitWriteRef(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        spec: RuntimeCodecHelperEmitter.RefSpec,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(spec.desc)
        cb.invokevirtual(CD_WRITER, spec.methodName, MethodTypeDesc.of(CD_VOID, spec.desc))
    }

    fun emitThrowMalformed(
        cb: CodeBuilder,
        message: String,
    ) {
        cb.new_(CD_MALFORMED)
        cb.dup()
        cb.ldcString(message)
        cb.aconst_null()
        cb.aconst_null()
        cb.invokespecial(CD_MALFORMED, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_STRING, CD_STRING, ConstantDescs.CD_Throwable))
        cb.athrow()
    }

    fun orderMostSpecificFirst(types: List<IndexedValue<Class<out Throwable>>>): List<IndexedValue<Class<out Throwable>>> {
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
