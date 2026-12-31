package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_BRIDGE
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ARRAY_LIST
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BOOLEAN
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_COLLECTIONS
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ENUM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MALFORMED
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MAP
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OPTIONAL
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_RICH_CODEC
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SET
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UNIT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_ADAPTER_CONVERT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.TypeKind
import java.lang.classfile.instruction.SwitchCase
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc

internal class RuntimeCodecDecodeEmitter(
    private val ownerDesc: ClassDesc,
    private val adapterCtx: RuntimeAdapterCodecCtx,
    private val nextName: (String) -> String,
    private val pending: MutableList<(ClassBuilder) -> Unit>,
    private val emitDecodeAuxiliary: (CodeBuilder, Int, Kind.Parameter) -> Unit,
) {
    private companion object {
        const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
        const val ACC_STATIC = ClassFile.ACC_STATIC
    }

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
            kind in RuntimeCodecHelperEmitter.PRIMITIVE_SPECS -> {
                val spec = RuntimeCodecHelperEmitter.PRIMITIVE_SPECS.getValue(kind)
                cb.aload(readerSlot)
                cb.invokevirtual(CD_READER, spec.methodName, MethodTypeDesc.of(spec.desc))
                emitBox(cb, spec.primitive)
            }
            kind in RuntimeCodecHelperEmitter.READER_REF_SPECS -> {
                val spec = RuntimeCodecHelperEmitter.READER_REF_SPECS.getValue(kind)
                cb.aload(readerSlot)
                cb.invokevirtual(CD_READER, spec.methodName, MethodTypeDesc.of(spec.desc))
            }
            kind in RuntimeCodecHelperEmitter.RICH_READER_SPECS -> {
                val spec = RuntimeCodecHelperEmitter.RICH_READER_SPECS.getValue(kind)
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
            Kind.Blob, is Kind.InputSnapshot -> emitDecodeAuxiliary(cb, readerSlot, kind as Kind.Parameter)
            is Kind.NullableT -> emitDecodeValue(cb, adaptersSlot, readerSlot, kind.element, nullable = true)
            is Kind.OptionalT -> emitDecodeOptional(cb, adaptersSlot, readerSlot, kind)
            is Kind.SealedT -> emitDecodeSealed(cb, adaptersSlot, readerSlot, kind)
            is Kind.ListT -> emitDecodeList(cb, adaptersSlot, readerSlot, kind)
            is Kind.SetT -> emitDecodeSet(cb, adaptersSlot, readerSlot, kind)
            is Kind.MapT -> emitDecodeMap(cb, adaptersSlot, readerSlot, kind)
            is Kind.RecordT, Kind.ReadFd, is Kind.CallbackT, is Kind.HandleT ->
                error("non-inline kind passed to emitDecodeStructured: $kind")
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

    fun emitThrowBadSealedTag(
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
