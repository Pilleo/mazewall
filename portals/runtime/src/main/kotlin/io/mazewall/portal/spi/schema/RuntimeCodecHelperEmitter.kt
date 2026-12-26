package io.mazewall.portal.spi.schema

import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_BRIDGE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ARRAY_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BIG_DECIMAL
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BIG_INTEGER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BOOLEAN
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY_INPUT_STREAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CHAR
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_COLLECTIONS
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_DOUBLE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_DOUBLE_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_DURATION
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ENUM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FLOAT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FLOAT_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INPUT_STREAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INSTANT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LOCAL_DATE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LOCAL_DATE_TIME
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LOCAL_TIME
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LONG
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LONG_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MALFORMED
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MAP
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OFFSET_DATE_TIME
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OPTIONAL
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_PERIOD
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_RICH_CODEC
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SET
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SHORT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UNIT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_URI
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UUID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ZONED_DATE_TIME
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_ADAPTER_CONVERT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN1_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitRequireNonNull
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.resolveRecordReaderMember
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.subtypeTypeName
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.classfile.instruction.SwitchCase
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
    private val deferred =
        RuntimeDeferredCodecEmitter(
            ownerDesc = ownerDesc,
            loader = loader,
            adapterCtx = adapterCtx,
            nextName = ::nextName,
            pending = pending,
            emitDecodeValue = ::emitDecodeValue,
            emitThrowBadSealedTag = ::emitThrowBadSealedTag,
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

    private companion object {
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
                Kind.BigIntegerT to RefSpec("bigInteger", CD_BIG_INTEGER),
                Kind.IntArrayT to RefSpec("intArray", CD_INT_ARRAY),
                Kind.LongArrayT to RefSpec("longArray", CD_LONG_ARRAY),
                Kind.FloatArrayT to RefSpec("floatArray", CD_FLOAT_ARRAY),
                Kind.DoubleArrayT to RefSpec("doubleArray", CD_DOUBLE_ARRAY),
            )
        val TO_STRING_KINDS: Set<Kind> =
            setOf(
                Kind.UuidT,
                Kind.InstantT,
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
            is Kind.EmptyObjectT -> Unit
            is Kind.AdaptedT -> emitEncodeAdapted(cb, adaptersSlot, writerSlot, valueSlot, kind)
            is Kind.InputSnapshot -> emitWriteSnapshot(cb, writerSlot, valueSlot, kind)
            is Kind.RecordT -> emitEncodeRecord(cb, adaptersSlot, writerSlot, valueSlot, kind)
            is Kind.SealedT -> emitEncodeSealed(cb, adaptersSlot, writerSlot, valueSlot, kind)
            is Kind.NullableT -> emitEncodeValue(cb, adaptersSlot, writerSlot, valueSlot, kind.element, nullable = true)
            is Kind.OptionalT -> emitEncodeOptional(cb, adaptersSlot, writerSlot, valueSlot, kind)
            is Kind.ListT -> emitEncodeCollection(cb, adaptersSlot, writerSlot, valueSlot, "encodeElem", CD_LIST, "list", kind.element)
            is Kind.SetT -> emitEncodeCollection(cb, adaptersSlot, writerSlot, valueSlot, "encodeSetElem", CD_SET, "set", kind.element)
            is Kind.MapT -> emitEncodeMap(cb, adaptersSlot, writerSlot, valueSlot, kind)
            Kind.ReadFd -> error("ReadFd is not encoded in the payload")
            Kind.UnitT -> Unit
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
        if (!nullable && kind is Kind.NullableT) {
            emitDecodeValue(cb, adaptersSlot, readerSlot, kind.element, nullable = true)
            return
        }
        if (nullable) {
            val presentLabel = cb.newLabel()
            val endLabel = cb.newLabel()
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "boolean", MethodTypeDesc.of(CD_BOOLEAN))
            cb.ifne(presentLabel)
            cb.aconst_null()
            cb.goto_(endLabel)
            cb.labelBinding(presentLabel)
            emitDecodeNonNull(cb, adaptersSlot, readerSlot, kind)
            cb.labelBinding(endLabel)
        } else {
            emitDecodeNonNull(cb, adaptersSlot, readerSlot, kind)
        }
    }

    private fun emitDecodeNonNull(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind,
    ) {
        when {
            kind in PRIMITIVE_SPECS -> {
                val spec = PRIMITIVE_SPECS.getValue(kind)
                cb.aload(readerSlot)
                cb.invokevirtual(CD_READER, spec.methodName, MethodTypeDesc.of(spec.desc))
                emitBox(cb, spec.primitive)
            }
            kind in READER_REF_SPECS -> {
                val spec = READER_REF_SPECS.getValue(kind)
                cb.aload(readerSlot)
                cb.invokevirtual(CD_READER, spec.methodName, MethodTypeDesc.of(spec.desc))
            }
            kind in RICH_READER_SPECS -> {
                val spec = RICH_READER_SPECS.getValue(kind)
                cb.aload(readerSlot)
                cb.invokestatic(CD_RICH_CODEC, spec.methodName, MethodTypeDesc.of(spec.desc, CD_READER))
            }
            else -> emitDecodeStructured(cb, adaptersSlot, readerSlot, kind)
        }
    }

    private fun emitDecodeStructured(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind,
    ) {
        when (kind) {
            is Kind.EnumT -> emitReadEnum(cb, readerSlot, kind)
            is Kind.EmptyObjectT -> {
                val objDesc = ClassDesc.ofDescriptor(kind.typeName.descriptor)
                cb.getstatic(objDesc, "INSTANCE", objDesc)
            }
            is Kind.AdaptedT -> emitDecodeAdapted(cb, adaptersSlot, readerSlot, kind)
            is Kind.InputSnapshot -> emitReadSnapshot(cb, readerSlot)
            is Kind.NullableT -> emitDecodeValue(cb, adaptersSlot, readerSlot, kind.element, nullable = true)
            is Kind.OptionalT -> emitDecodeOptional(cb, adaptersSlot, readerSlot, kind)
            is Kind.SealedT -> emitDecodeSealed(cb, adaptersSlot, readerSlot, kind)
            is Kind.ListT -> emitDecodeList(cb, adaptersSlot, readerSlot, kind)
            is Kind.SetT -> emitDecodeSet(cb, adaptersSlot, readerSlot, kind)
            is Kind.MapT -> emitDecodeMap(cb, adaptersSlot, readerSlot, kind)
            is Kind.RecordT -> error("record decoding must use deferred construction")
            Kind.ReadFd -> error("ReadFd is taken from granted FDs")
            Kind.UnitT -> cb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT,
            Kind.LongT, Kind.FloatT, Kind.DoubleT, Kind.CharT,
            Kind.StringT, Kind.BytesT, Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            -> error("scalar kind missing from decode tables: $kind")
        }
    }

    private fun emitDecodeAdapted(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind.AdaptedT,
    ) {
        emitDecodeNonNull(cb, adaptersSlot, readerSlot, kind.wireKind)
        val wireSlot = cb.allocateLocal(TypeKind.REFERENCE)
        cb.astore(wireSlot)
        cb.aload(adaptersSlot)
        cb.loadConstant(adapterCtx.indexOf(kind.adapterId))
        cb.aaload()
        cb.checkcast(CD_ADAPTER)
        cb.aload(wireSlot)
        cb.invokestatic(CD_ADAPTER_BRIDGE, "fromWire", MTD_ADAPTER_CONVERT)
    }

    private fun emitReadEnum(
        cb: CodeBuilder,
        readerSlot: Int,
        kind: Kind.EnumT,
    ) {
        val enumDesc = ClassDesc.ofDescriptor(kind.typeName.descriptor)
        cb.aload(readerSlot)
        cb.ldc(enumDesc)
        cb.invokevirtual(CD_READER, "enumValue", MethodTypeDesc.of(CD_ENUM, CD_CLASS))
        cb.checkcast(enumDesc)
    }

    private fun emitReadSnapshot(
        cb: CodeBuilder,
        readerSlot: Int,
    ) {
        cb.new_(CD_BYTE_ARRAY_INPUT_STREAM)
        cb.dup()
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "bytes", MethodTypeDesc.of(CD_BYTE_ARRAY))
        cb.invokespecial(CD_BYTE_ARRAY_INPUT_STREAM, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_BYTE_ARRAY))
    }

    private fun emitDecodeOptional(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind.OptionalT,
    ) {
        val presentLabel = cb.newLabel()
        val endLabel = cb.newLabel()
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "boolean", MethodTypeDesc.of(CD_BOOLEAN))
        cb.ifne(presentLabel)
        cb.invokestatic(CD_OPTIONAL, "empty", MethodTypeDesc.of(CD_OPTIONAL))
        cb.goto_(endLabel)
        cb.labelBinding(presentLabel)
        emitDecodeValue(cb, adaptersSlot, readerSlot, kind.element, nullable = false)
        cb.invokestatic(CD_OPTIONAL, "of", MethodTypeDesc.of(CD_OPTIONAL, CD_OBJECT))
        cb.labelBinding(endLabel)
    }

    private fun emitDecodeSealed(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind.SealedT,
    ) {
        val defaultLabel = cb.newLabel()
        val endLabel = cb.newLabel()
        val labels = kind.subtypes.map { cb.newLabel() }
        val cases = kind.subtypes.map { SwitchCase.of(it.tag, labels[it.tag]) }
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "varint", MethodTypeDesc.of(CD_INT))
        cb.tableswitch(0, kind.subtypes.size - 1, defaultLabel, cases)
        kind.subtypes.forEach { subtype ->
            cb.labelBinding(labels[subtype.tag])
            emitDecodeValue(cb, adaptersSlot, readerSlot, subtype.kind, nullable = false)
            cb.goto_(endLabel)
        }
        cb.labelBinding(defaultLabel)
        emitThrowBadSealedTag(cb, kind.typeName.canonicalName)
        cb.labelBinding(endLabel)
    }

    private fun emitThrowBadSealedTag(
        cb: CodeBuilder,
        sealedName: String,
    ) {
        cb.new_(CD_MALFORMED)
        cb.dup()
        cb.ldcString("sealed subtype tag out of range for $sealedName")
        cb.aconst_null()
        cb.aconst_null()
        cb.invokespecial(CD_MALFORMED, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_STRING, CD_STRING, ConstantDescs.CD_Throwable))
        cb.athrow()
    }

    private fun registerDecodeItemFn(
        prefix: String,
        kind: Kind,
    ): String {
        val name = nextName(prefix)
        pending.add { clb ->
            clb.withMethodBody(name, adapterCtx.readImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                emitDecodeValue(cb, adapterCtx.adaptersSlot(cb), adapterCtx.readerSlot(cb), kind, nullable = false)
                cb.areturn()
            }
        }
        return name
    }

    private fun emitDecodeSet(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind.SetT,
    ) {
        val elemFn = registerDecodeItemFn("decodeSetElem", kind.element)
        cb.aload(readerSlot)
        adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
        cb.aload(readerSlot)
        emitLambda(cb, ownerDesc, "invoke", adapterCtx.readFactoryType, MTD_FN0_SAM, elemFn, adapterCtx.readImplType)
        cb.invokevirtual(CD_READER, "set", MethodTypeDesc.of(CD_SET, CD_FUNCTION0))
    }

    private fun emitDecodeList(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind.ListT,
    ) {
        val countSlot = cb.allocateLocal(TypeKind.INT)
        val listSlot = cb.allocateLocal(TypeKind.REFERENCE)
        val indexSlot = cb.allocateLocal(TypeKind.INT)
        val loopStart = cb.newLabel()
        val loopEnd = cb.newLabel()
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "collectionCount", MethodTypeDesc.of(CD_INT))
        cb.istore(countSlot)
        cb.new_(CD_ARRAY_LIST)
        cb.dup()
        cb.iload(countSlot)
        cb.invokespecial(CD_ARRAY_LIST, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
        cb.astore(listSlot)
        cb.iconst_0()
        cb.istore(indexSlot)
        cb.labelBinding(loopStart)
        cb.iload(indexSlot)
        cb.iload(countSlot)
        cb.if_icmpge(loopEnd)
        cb.aload(listSlot)
        emitDecodeValue(cb, adaptersSlot, readerSlot, kind.element, nullable = false)
        cb.invokevirtual(CD_ARRAY_LIST, "add", MethodTypeDesc.of(CD_BOOLEAN, CD_OBJECT))
        cb.pop()
        cb.iinc(indexSlot, 1)
        cb.goto_(loopStart)
        cb.labelBinding(loopEnd)
        cb.aload(listSlot)
        cb.invokestatic(CD_COLLECTIONS, "unmodifiableList", MethodTypeDesc.of(CD_LIST, CD_LIST))
    }

    private fun emitDecodeMap(
        cb: CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        kind: Kind.MapT,
    ) {
        val keyFn = registerDecodeItemFn("decodeKey", kind.key)
        val valFn = registerDecodeItemFn("decodeVal", kind.value)
        cb.aload(readerSlot)
        adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
        cb.aload(readerSlot)
        emitLambda(cb, ownerDesc, "invoke", adapterCtx.readFactoryType, MTD_FN0_SAM, keyFn, adapterCtx.readImplType)
        adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
        cb.aload(readerSlot)
        emitLambda(cb, ownerDesc, "invoke", adapterCtx.readFactoryType, MTD_FN0_SAM, valFn, adapterCtx.readImplType)
        cb.invokevirtual(CD_READER, "map", MethodTypeDesc.of(CD_MAP, CD_FUNCTION0, CD_FUNCTION0))
    }
}

private fun emitWriteToString(
    cb: CodeBuilder,
    writerSlot: Int,
    valueSlot: Int,
) {
    cb.aload(writerSlot)
    cb.aload(valueSlot)
    cb.invokevirtual(CD_OBJECT, "toString", MethodTypeDesc.of(CD_STRING))
    cb.invokevirtual(CD_WRITER, "string", MethodTypeDesc.of(CD_VOID, CD_STRING))
}

private fun emitWriteEnum(
    cb: CodeBuilder,
    writerSlot: Int,
    valueSlot: Int,
) {
    cb.aload(writerSlot)
    cb.aload(valueSlot)
    cb.checkcast(CD_ENUM)
    cb.invokevirtual(CD_ENUM, "name", MethodTypeDesc.of(CD_STRING))
    cb.invokevirtual(CD_WRITER, "string", MethodTypeDesc.of(CD_VOID, CD_STRING))
}

private fun emitWriteSnapshot(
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

private fun emitWritePrimitive(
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

private fun emitWriteRef(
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
