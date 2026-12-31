package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_BRIDGE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BIG_DECIMAL
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BIG_INTEGER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BOOLEAN
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CHAR
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_DOUBLE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_DOUBLE_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_DURATION
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FLOAT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FLOAT_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INSTANT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LOCAL_DATE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LOCAL_DATE_TIME
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LOCAL_TIME
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LONG
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LONG_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MAP
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OFFSET_DATE_TIME
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OPTIONAL
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_PERIOD
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SET
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SHORT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UNIT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_URI
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UUID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ZONED_DATE_TIME
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_ADAPTER_CONVERT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN1_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitReadBlob
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitReadSnapshot
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitRequireNonNull
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitWriteBlob
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitWriteEnum
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitWritePrimitive
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitWriteRef
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitWriteSnapshot
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitWriteToString
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.resolveRecordReaderMember
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.subtypeTypeName
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.util.concurrent.atomic.AtomicInteger

internal class RuntimeCodecHelperEmitter(
    private val ownerDesc: ClassDesc,
    private val loader: ClassLoader,
    private val adapterCtx: RuntimeAdapterCodecCtx = RuntimeAdapterCodecCtx(emptyMap()),
) {
    private val counter = AtomicInteger(0)
    private val pending = ArrayList<(ClassBuilder) -> Unit>()
    private val decoder =
        RuntimeCodecDecodeEmitter(
            ownerDesc = ownerDesc,
            adapterCtx = adapterCtx,
            nextName = ::nextName,
            pending = pending,
            emitDecodeAuxiliary = ::emitDecodeAuxiliary,
        )
    private val deferred =
        RuntimeDeferredCodecEmitter(
            ownerDesc = ownerDesc,
            loader = loader,
            adapterCtx = adapterCtx,
            nextName = ::nextName,
            pending = pending,
            emitDecodeValue = decoder::emitDecodeValue,
            emitThrowBadSealedTag = decoder::emitThrowBadSealedTag,
        )

    internal data class PrimitiveSpec(
        val primitive: Class<*>,
        val methodName: String,
        val desc: ClassDesc,
    )

    internal data class RefSpec(
        val methodName: String,
        val desc: ClassDesc,
    )

    internal companion object {
        const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
        const val ACC_STATIC = ClassFile.ACC_STATIC
        val PRIMITIVE_SPECS: Map<Kind, PrimitiveSpec> =
            mapOf(
                Kind.BooleanT to PrimitiveSpec(java.lang.Boolean.TYPE, "boolean", CD_BOOLEAN),
                Kind.ByteT to PrimitiveSpec(java.lang.Byte.TYPE, "byte", CD_BYTE),
                Kind.ShortT to PrimitiveSpec(java.lang.Short.TYPE, "short", CD_SHORT),
                Kind.IntT to PrimitiveSpec(java.lang.Integer.TYPE, "int", CD_INT),
                Kind.LongT to PrimitiveSpec(java.lang.Long.TYPE, "long", CD_LONG),
                Kind.FloatT to PrimitiveSpec(java.lang.Float.TYPE, "float", CD_FLOAT),
                Kind.DoubleT to PrimitiveSpec(java.lang.Double.TYPE, "double", CD_DOUBLE),
                Kind.CharT to PrimitiveSpec(java.lang.Character.TYPE, "char", CD_CHAR),
            )
        val REF_WRITE_SPECS: Map<Kind, RefSpec> =
            mapOf(
                Kind.StringT to RefSpec("string", CD_STRING),
                Kind.BytesT to RefSpec("bytes", CD_BYTE_ARRAY),
                Kind.UuidT to RefSpec("uuid", CD_UUID),
                Kind.InstantT to RefSpec("instant", CD_INSTANT),
                Kind.BigIntegerT to RefSpec("bigInteger", CD_BIG_INTEGER),
                Kind.IntArrayT to RefSpec("intArray", CD_INT_ARRAY),
                Kind.LongArrayT to RefSpec("longArray", CD_LONG_ARRAY),
                Kind.FloatArrayT to RefSpec("floatArray", CD_FLOAT_ARRAY),
                Kind.DoubleArrayT to RefSpec("doubleArray", CD_DOUBLE_ARRAY),
            )
        val TO_STRING_KINDS: Set<Kind> =
            setOf(
                Kind.BigDecimalT,
                Kind.LocalDateT,
                Kind.LocalTimeT,
                Kind.LocalDateTimeT,
                Kind.OffsetDateTimeT,
                Kind.ZonedDateTimeT,
                Kind.DurationT,
                Kind.PeriodT,
                Kind.UriT,
            )
        val READER_REF_SPECS: Map<Kind, RefSpec> =
            mapOf(
                Kind.StringT to RefSpec("string", CD_STRING),
                Kind.BytesT to RefSpec("bytes", CD_BYTE_ARRAY),
                Kind.UuidT to RefSpec("uuid", CD_UUID),
                Kind.InstantT to RefSpec("instant", CD_INSTANT),
                Kind.BigDecimalT to RefSpec("bigDecimal", CD_BIG_DECIMAL),
            )
        val RICH_READER_SPECS: Map<Kind, RefSpec> =
            mapOf(
                Kind.LocalDateT to RefSpec("localDate", CD_LOCAL_DATE),
                Kind.LocalTimeT to RefSpec("localTime", CD_LOCAL_TIME),
                Kind.LocalDateTimeT to RefSpec("localDateTime", CD_LOCAL_DATE_TIME),
                Kind.OffsetDateTimeT to RefSpec("offsetDateTime", CD_OFFSET_DATE_TIME),
                Kind.ZonedDateTimeT to RefSpec("zonedDateTime", CD_ZONED_DATE_TIME),
                Kind.DurationT to RefSpec("duration", CD_DURATION),
                Kind.PeriodT to RefSpec("period", CD_PERIOD),
                Kind.UriT to RefSpec("uri", CD_URI),
                Kind.BigIntegerT to RefSpec("bigInteger", CD_BIG_INTEGER),
                Kind.IntArrayT to RefSpec("intArray", CD_INT_ARRAY),
                Kind.LongArrayT to RefSpec("longArray", CD_LONG_ARRAY),
                Kind.FloatArrayT to RefSpec("floatArray", CD_FLOAT_ARRAY),
                Kind.DoubleArrayT to RefSpec("doubleArray", CD_DOUBLE_ARRAY),
            )
    }

    fun flush(clb: ClassBuilder) {
        var index = 0
        while (index < pending.size) {
            pending[index++](clb)
        }
    }

    private fun nextName(prefix: String): String = "${prefix}_${counter.getAndIncrement()}"

    fun emitEncodeValue(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind,
        nullable: Boolean,
    ) {
        if (!nullable && kind is Kind.NullableT) {
            emitEncodeValue(cb, adaptersSlot, writerSlot, valueSlot, kind.element, nullable = true)
            return
        }
        if (nullable) {
            val nonNullLabel = cb.newLabel()
            val endLabel = cb.newLabel()
            cb.aload(valueSlot)
            cb.ifnonnull(nonNullLabel)
            cb.aload(writerSlot)
            cb.iconst_0()
            cb.invokevirtual(CD_WRITER, "boolean", MethodTypeDesc.of(CD_VOID, CD_BOOLEAN))
            cb.goto_(endLabel)
            cb.labelBinding(nonNullLabel)
            cb.aload(writerSlot)
            cb.iconst_1()
            cb.invokevirtual(CD_WRITER, "boolean", MethodTypeDesc.of(CD_VOID, CD_BOOLEAN))
            emitEncodeNonNull(cb, adaptersSlot, writerSlot, valueSlot, kind)
            cb.labelBinding(endLabel)
        } else {
            cb.aload(valueSlot)
            emitRequireNonNull(cb)
            emitEncodeNonNull(cb, adaptersSlot, writerSlot, valueSlot, kind)
        }
    }

    private fun emitEncodeNonNull(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind,
    ) {
        when {
            kind in PRIMITIVE_SPECS -> emitWritePrimitive(cb, writerSlot, valueSlot, PRIMITIVE_SPECS.getValue(kind))
            kind in REF_WRITE_SPECS -> emitWriteRef(cb, writerSlot, valueSlot, REF_WRITE_SPECS.getValue(kind))
            kind in TO_STRING_KINDS -> emitWriteToString(cb, writerSlot, valueSlot)
            else -> emitEncodeStructured(cb, adaptersSlot, writerSlot, valueSlot, kind)
        }
    }

    private fun emitEncodeStructured(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind,
    ) {
        when (kind) {
            is Kind.EnumT -> emitWriteEnum(cb, writerSlot, valueSlot)
            is Kind.EmptyObjectT, Kind.UnitT -> Unit
            is Kind.AdaptedT -> emitEncodeAdapted(cb, adaptersSlot, writerSlot, valueSlot, kind)
            Kind.Blob, is Kind.InputSnapshot -> emitEncodeAuxiliary(cb, writerSlot, valueSlot, kind as Kind.Parameter)
            is Kind.RecordT -> emitEncodeRecord(cb, adaptersSlot, writerSlot, valueSlot, kind)
            is Kind.SealedT -> emitEncodeSealed(cb, adaptersSlot, writerSlot, valueSlot, kind)
            is Kind.NullableT -> emitEncodeValue(cb, adaptersSlot, writerSlot, valueSlot, kind.element, nullable = true)
            is Kind.OptionalT -> emitEncodeOptional(cb, adaptersSlot, writerSlot, valueSlot, kind)
            is Kind.ListT -> emitEncodeCollection(cb, adaptersSlot, writerSlot, valueSlot, "encodeElem", CD_LIST, "list", kind.element)
            is Kind.SetT -> emitEncodeCollection(cb, adaptersSlot, writerSlot, valueSlot, "encodeSetElem", CD_SET, "set", kind.element)
            is Kind.MapT -> emitEncodeMap(cb, adaptersSlot, writerSlot, valueSlot, kind)
            Kind.ReadFd, is Kind.CallbackT, is Kind.HandleT -> error("non-payload parameter kind is not encoded: $kind")
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT,
            Kind.LongT, Kind.FloatT, Kind.DoubleT, Kind.CharT,
            Kind.StringT, Kind.BytesT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT,
            -> error("scalar kind missing from encode tables: $kind")
        }
    }

    private fun emitEncodeAuxiliary(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.Parameter,
    ) {
        when (kind) {
            Kind.Blob -> emitWriteBlob(cb, writerSlot, valueSlot)
            is Kind.InputSnapshot -> emitWriteSnapshot(cb, writerSlot, valueSlot, kind)
            Kind.ReadFd -> error("ReadFd is not encoded in the payload")
            is Kind.CallbackT -> error("@PortalCallback is not encoded in the payload")
            is Kind.Value -> error("value kind passed to emitEncodeAuxiliary: $kind")
        }
    }

    private fun emitDecodeAuxiliary(
        cb: CodeBuilder,
        readerSlot: Int,
        kind: Kind.Parameter,
    ) {
        when (kind) {
            Kind.Blob -> emitReadBlob(cb, readerSlot)
            is Kind.InputSnapshot -> emitReadSnapshot(cb, readerSlot, kind)
            Kind.ReadFd -> error("ReadFd is taken from granted FDs")
            is Kind.CallbackT -> error("@PortalCallback is synthesized from worker callback sink")
            is Kind.Value -> error("value kind passed to emitDecodeAuxiliary: $kind")
        }
    }

    private fun emitEncodeAdapted(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.AdaptedT,
    ) {
        cb.aload(adaptersSlot)
        cb.loadConstant(adapterCtx.indexOf(kind.adapterId))
        cb.aaload()
        cb.aload(valueSlot)
        cb.invokestatic(CD_ADAPTER_BRIDGE, "toWire", MTD_ADAPTER_CONVERT)
        val wireSlot = cb.allocateLocal(TypeKind.REFERENCE)
        cb.astore(wireSlot)
        emitEncodeValue(cb, adaptersSlot, writerSlot, wireSlot, kind.wireKind, nullable = false)
    }

    private fun emitEncodeRecord(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.RecordT,
    ) {
        val ownerClass = Class.forName(kind.typeName.binaryName, false, loader)
        val ownerTypeDesc = classDescOf(ownerClass)
        kind.components.forEach { component ->
            cb.aload(valueSlot)
            cb.checkcast(ownerTypeDesc)
            val compType =
                when (val member = resolveRecordReaderMember(ownerClass, component)) {
                    is RuntimeClassfileDescs.ReaderMember.MethodMember -> {
                        val m = member.method
                        if (m.declaringClass.isInterface) {
                            cb.invokeinterface(classDescOf(m.declaringClass), m.name, methodTypeDescOf(m))
                        } else {
                            cb.invokevirtual(ownerTypeDesc, m.name, methodTypeDescOf(m))
                        }
                        m.returnType
                    }
                    is RuntimeClassfileDescs.ReaderMember.FieldMember -> {
                        val f = member.field
                        cb.getfield(ownerTypeDesc, f.name, classDescOf(f.type))
                        f.type
                    }
                }
            emitBox(cb, compType)
            val compSlot = cb.allocateLocal(TypeKind.REFERENCE)
            cb.astore(compSlot)
            emitEncodeValue(cb, adaptersSlot, writerSlot, compSlot, component.kind, nullable = false)
        }
    }

    private fun emitEncodeSealed(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.SealedT,
    ) {
        val endLabel = cb.newLabel()
        kind.subtypes.forEach { subtype ->
            val nextLabel = cb.newLabel()
            val subDesc = ClassDesc.ofDescriptor(subtypeTypeName(subtype.kind).descriptor)
            cb.aload(valueSlot)
            cb.instanceOf(subDesc)
            cb.ifeq(nextLabel)
            cb.aload(writerSlot)
            cb.loadConstant(subtype.tag)
            cb.invokevirtual(CD_WRITER, "varint", MethodTypeDesc.of(CD_VOID, CD_INT))
            emitEncodeValue(cb, adaptersSlot, writerSlot, valueSlot, subtype.kind, nullable = false)
            cb.goto_(endLabel)
            cb.labelBinding(nextLabel)
        }
        val cdIae = ClassDesc.of("java.lang.IllegalArgumentException")
        cb.new_(cdIae)
        cb.dup()
        cb.ldcString("unexpected sealed subtype for ${kind.typeName.canonicalName}")
        cb.invokespecial(cdIae, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_STRING))
        cb.athrow()
        cb.labelBinding(endLabel)
    }

    private fun emitEncodeOptional(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.OptionalT,
    ) {
        val presentLabel = cb.newLabel()
        val endLabel = cb.newLabel()
        val optSlot = cb.allocateLocal(TypeKind.REFERENCE)
        val elemSlot = cb.allocateLocal(TypeKind.REFERENCE)
        cb.aload(valueSlot)
        cb.checkcast(CD_OPTIONAL)
        cb.astore(optSlot)
        cb.aload(optSlot)
        cb.invokevirtual(CD_OPTIONAL, "isPresent", MethodTypeDesc.of(CD_BOOLEAN))
        cb.ifne(presentLabel)
        cb.aload(writerSlot)
        cb.iconst_0()
        cb.invokevirtual(CD_WRITER, "boolean", MethodTypeDesc.of(CD_VOID, CD_BOOLEAN))
        cb.goto_(endLabel)
        cb.labelBinding(presentLabel)
        cb.aload(writerSlot)
        cb.iconst_1()
        cb.invokevirtual(CD_WRITER, "boolean", MethodTypeDesc.of(CD_VOID, CD_BOOLEAN))
        cb.aload(optSlot)
        cb.invokevirtual(CD_OPTIONAL, "get", MethodTypeDesc.of(CD_OBJECT))
        cb.astore(elemSlot)
        emitEncodeValue(cb, adaptersSlot, writerSlot, elemSlot, kind.element, nullable = false)
        cb.labelBinding(endLabel)
    }

    private fun emitEncodeCollection(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        prefix: String,
        collectionDesc: ClassDesc,
        writerMethod: String,
        elementKind: Kind,
    ) {
        val elemFn = registerEncodeItemFn(prefix, elementKind)
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(collectionDesc)
        adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
        cb.aload(writerSlot)
        emitLambda(cb, ownerDesc, "invoke", adapterCtx.writeFactoryType, MTD_FN1_SAM, elemFn, adapterCtx.writeImplType)
        cb.invokevirtual(CD_WRITER, writerMethod, MethodTypeDesc.of(CD_VOID, collectionDesc, CD_FUNCTION1))
    }

    private fun registerEncodeItemFn(
        prefix: String,
        kind: Kind,
    ): String {
        val name = nextName(prefix)
        pending.add { clb ->
            clb.withMethodBody(name, adapterCtx.writeImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                emitEncodeValue(cb, adapterCtx.adaptersSlot(cb), adapterCtx.writerSlot(cb), adapterCtx.valueSlot(cb), kind, nullable = false)
                cb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
                cb.areturn()
            }
        }
        return name
    }

    private fun emitEncodeMap(
        cb: CodeBuilder,
        adaptersSlot: Int,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.MapT,
    ) {
        val keyFn = registerEncodeItemFn("encodeKey", kind.key)
        val valFn = registerEncodeItemFn("encodeVal", kind.value)
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(CD_MAP)
        adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
        cb.aload(writerSlot)
        emitLambda(cb, ownerDesc, "invoke", adapterCtx.writeFactoryType, MTD_FN1_SAM, keyFn, adapterCtx.writeImplType)
        adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
        cb.aload(writerSlot)
        emitLambda(cb, ownerDesc, "invoke", adapterCtx.writeFactoryType, MTD_FN1_SAM, valFn, adapterCtx.writeImplType)
        cb.invokevirtual(CD_WRITER, "map", MethodTypeDesc.of(CD_VOID, CD_MAP, CD_FUNCTION1, CD_FUNCTION1))
    }

    fun emitParamReadFn(
        kind: Kind,
        nullable: Boolean,
        deferredRead: Boolean,
    ): String {
        val name = nextName("readParam")
        val subFn = if (deferredRead) emitDecodeDeferredFn(kind, nullable) else null
        pending.add { clb ->
            clb.withMethodBody(name, adapterCtx.readImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
                if (subFn != null) {
                    adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.aload(readerSlot)
                    cb.invokestatic(ownerDesc, subFn, adapterCtx.readImplType)
                } else {
                    emitDecodeValue(cb, adaptersSlot, readerSlot, kind, nullable)
                }
                cb.areturn()
            }
        }
        return name
    }

    fun emitDecodeDeferredFn(
        kind: Kind,
        nullable: Boolean,
    ): String = deferred.emitDecodeDeferredFn(kind, nullable)

    fun emitDecodeValue(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind,
        nullable: Boolean,
    ) {
        decoder.emitDecodeValue(cb, adaptersSlot, readerSlot, kind, nullable)
    }
}
