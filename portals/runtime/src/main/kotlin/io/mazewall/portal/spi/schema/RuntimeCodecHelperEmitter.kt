package io.mazewall.portal.spi.schema

import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ARRAY_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BOOLEAN
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BYTE_ARRAY_INPUT_STREAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CHAR
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CLASS
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_COLLECTIONS
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_DOUBLE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ENUM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FLOAT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INPUT_STREAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ITERATOR
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LINKED_HASH_MAP
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LONG
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MAP
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MAP_ENTRY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SET
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SHORT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_UNIT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN1_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitBox
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitRequireNonNull
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.methodTypeDescOf
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.resolveRecordConstructor
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.resolveRecordReaderMember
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
) {
    private val counter = AtomicInteger(0)
    private val pending = ArrayList<(ClassBuilder) -> Unit>()

    private data class PrimitiveSpec(
        val primitive: Class<*>,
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
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind,
        nullable: Boolean,
    ) {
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
            emitEncodeNonNull(cb, writerSlot, valueSlot, kind)
            cb.labelBinding(endLabel)
        } else {
            cb.aload(valueSlot)
            emitRequireNonNull(cb)
            emitEncodeNonNull(cb, writerSlot, valueSlot, kind)
        }
    }

    private fun emitEncodeNonNull(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind,
    ) {
        PRIMITIVE_SPECS[kind]?.let { spec ->
            emitWritePrimitive(cb, writerSlot, valueSlot, spec.primitive, spec.methodName, spec.desc)
            return
        }
        when (kind) {
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT,
            Kind.LongT, Kind.FloatT, Kind.DoubleT, Kind.CharT,
            -> error("primitive kind missing from PRIMITIVE_SPECS: $kind")
            Kind.StringT -> emitWriteRef(cb, writerSlot, valueSlot, CD_STRING, "string")
            Kind.BytesT -> emitWriteRef(cb, writerSlot, valueSlot, CD_BYTE_ARRAY, "bytes")
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT -> emitWriteToString(cb, writerSlot, valueSlot)
            is Kind.EnumT -> emitWriteEnum(cb, writerSlot, valueSlot)
            is Kind.InputSnapshot -> emitWriteSnapshot(cb, writerSlot, valueSlot, kind)
            is Kind.RecordT -> emitEncodeRecord(cb, writerSlot, valueSlot, kind)
            is Kind.ListT -> emitEncodeList(cb, writerSlot, valueSlot, kind)
            is Kind.MapT -> emitEncodeMap(cb, writerSlot, valueSlot, kind)
            Kind.ReadFd -> error("ReadFd is not encoded in the payload")
            Kind.UnitT -> Unit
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
        primitive: Class<*>,
        methodName: String,
        desc: ClassDesc,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        emitUnboxOrCast(cb, primitive)
        cb.invokevirtual(CD_WRITER, methodName, MethodTypeDesc.of(CD_VOID, desc))
    }

    private fun emitWriteRef(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        desc: ClassDesc,
        methodName: String,
    ) {
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(desc)
        cb.invokevirtual(CD_WRITER, methodName, MethodTypeDesc.of(CD_VOID, desc))
    }

    private fun emitEncodeRecord(
        cb: CodeBuilder,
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
            emitEncodeValue(cb, writerSlot, compSlot, component.kind, nullable = false)
        }
    }

    private fun emitEncodeList(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.ListT,
    ) {
        val elemFn = nextName("encodeElem")
        val elemImplType = MethodTypeDesc.of(CD_OBJECT, CD_WRITER, CD_OBJECT)
        pending.add { clb ->
            clb.withMethodBody(elemFn, elemImplType, ACC_PRIVATE or ACC_STATIC) { ecb ->
                emitEncodeValue(ecb, ecb.parameterSlot(0), ecb.parameterSlot(1), kind.element, nullable = false)
                ecb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
                ecb.areturn()
            }
        }
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(CD_LIST)
        cb.aload(writerSlot)
        emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION1, CD_WRITER), MTD_FN1_SAM, elemFn, elemImplType)
        cb.invokevirtual(CD_WRITER, "list", MethodTypeDesc.of(CD_VOID, CD_LIST, CD_FUNCTION1))
    }

    private fun emitEncodeMap(
        cb: CodeBuilder,
        writerSlot: Int,
        valueSlot: Int,
        kind: Kind.MapT,
    ) {
        val keyFn = nextName("encodeKey")
        val valFn = nextName("encodeVal")
        val implType = MethodTypeDesc.of(CD_OBJECT, CD_WRITER, CD_OBJECT)
        pending.add { clb ->
            clb.withMethodBody(keyFn, implType, ACC_PRIVATE or ACC_STATIC) { kcb ->
                emitEncodeValue(kcb, kcb.parameterSlot(0), kcb.parameterSlot(1), kind.key, nullable = false)
                kcb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
                kcb.areturn()
            }
        }
        pending.add { clb ->
            clb.withMethodBody(valFn, implType, ACC_PRIVATE or ACC_STATIC) { vcb ->
                emitEncodeValue(vcb, vcb.parameterSlot(0), vcb.parameterSlot(1), kind.value, nullable = false)
                vcb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
                vcb.areturn()
            }
        }
        cb.aload(writerSlot)
        cb.aload(valueSlot)
        cb.checkcast(CD_MAP)
        cb.aload(writerSlot)
        emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION1, CD_WRITER), MTD_FN1_SAM, keyFn, implType)
        cb.aload(writerSlot)
        emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION1, CD_WRITER), MTD_FN1_SAM, valFn, implType)
        cb.invokevirtual(CD_WRITER, "map", MethodTypeDesc.of(CD_VOID, CD_MAP, CD_FUNCTION1, CD_FUNCTION1))
    }

    fun emitParamReadFn(
        kind: Kind,
        nullable: Boolean,
        deferred: Boolean,
    ): String {
        val name = nextName("readParam")
        pending.add { clb ->
            clb.withMethodBody(name, MethodTypeDesc.of(CD_OBJECT, CD_READER), ACC_PRIVATE or ACC_STATIC) { cb ->
                if (deferred) {
                    val fnName = emitDecodeDeferredFn(kind, nullable)
                    cb.aload(cb.parameterSlot(0))
                    cb.invokestatic(ownerDesc, fnName, MethodTypeDesc.of(CD_OBJECT, CD_READER))
                } else {
                    emitDecodeValue(cb, cb.parameterSlot(0), kind, nullable)
                }
                cb.areturn()
            }
        }
        return name
    }

    fun emitDecodeValue(
        cb: CodeBuilder,
        readerSlot: Int,
        kind: Kind,
        nullable: Boolean,
    ) {
        if (nullable) {
            val presentLabel = cb.newLabel()
            val endLabel = cb.newLabel()
            cb.aload(readerSlot)
            cb.invokevirtual(CD_READER, "boolean", MethodTypeDesc.of(CD_BOOLEAN))
            cb.ifne(presentLabel)
            cb.aconst_null()
            cb.goto_(endLabel)
            cb.labelBinding(presentLabel)
            emitDecodeNonNull(cb, readerSlot, kind)
            cb.labelBinding(endLabel)
        } else {
            emitDecodeNonNull(cb, readerSlot, kind)
        }
    }

    private fun emitDecodeNonNull(
        cb: CodeBuilder,
        readerSlot: Int,
        kind: Kind,
    ) {
        PRIMITIVE_SPECS[kind]?.let { spec ->
            emitReadPrimitive(cb, readerSlot, spec.methodName, spec.desc, spec.primitive)
            return
        }
        when (kind) {
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT,
            Kind.LongT, Kind.FloatT, Kind.DoubleT, Kind.CharT,
            -> error("primitive kind missing from PRIMITIVE_SPECS: $kind")
            Kind.StringT -> emitReadRef(cb, readerSlot, "string", CD_STRING)
            Kind.BytesT -> emitReadRef(cb, readerSlot, "bytes", CD_BYTE_ARRAY)
            Kind.UuidT -> emitReadRef(cb, readerSlot, "uuid", RuntimeClassfileDescs.CD_UUID)
            Kind.InstantT -> emitReadRef(cb, readerSlot, "instant", RuntimeClassfileDescs.CD_INSTANT)
            Kind.BigDecimalT -> emitReadRef(cb, readerSlot, "bigDecimal", RuntimeClassfileDescs.CD_BIG_DECIMAL)
            is Kind.EnumT -> emitReadEnum(cb, readerSlot, kind)
            is Kind.InputSnapshot -> emitReadSnapshot(cb, readerSlot)
            is Kind.ListT -> emitDecodeList(cb, readerSlot, kind)
            is Kind.MapT -> emitDecodeMap(cb, readerSlot, kind)
            is Kind.RecordT -> error("record decoding must use deferred construction")
            Kind.ReadFd -> error("ReadFd is taken from granted FDs")
            Kind.UnitT -> cb.getstatic(CD_UNIT, "INSTANCE", CD_UNIT)
        }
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

    private fun emitReadPrimitive(
        cb: CodeBuilder,
        readerSlot: Int,
        name: String,
        desc: ClassDesc,
        primitive: Class<*>,
    ) {
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, name, MethodTypeDesc.of(desc))
        emitBox(cb, primitive)
    }

    private fun emitReadRef(
        cb: CodeBuilder,
        readerSlot: Int,
        name: String,
        desc: ClassDesc,
    ) {
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, name, MethodTypeDesc.of(desc))
    }

    private fun emitDecodeList(
        cb: CodeBuilder,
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
        emitDecodeValue(cb, readerSlot, kind.element, nullable = false)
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
        readerSlot: Int,
        kind: Kind.MapT,
    ) {
        val keyFn = nextName("decodeKey")
        val valFn = nextName("decodeVal")
        val fnImplType = MethodTypeDesc.of(CD_OBJECT, CD_READER)
        pending.add { clb ->
            clb.withMethodBody(keyFn, fnImplType, ACC_PRIVATE or ACC_STATIC) { kcb ->
                emitDecodeValue(kcb, kcb.parameterSlot(0), kind.key, nullable = false)
                kcb.areturn()
            }
        }
        pending.add { clb ->
            clb.withMethodBody(valFn, fnImplType, ACC_PRIVATE or ACC_STATIC) { vcb ->
                emitDecodeValue(vcb, vcb.parameterSlot(0), kind.value, nullable = false)
                vcb.areturn()
            }
        }
        cb.aload(readerSlot)
        cb.aload(readerSlot)
        emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_READER), MTD_FN0_SAM, keyFn, fnImplType)
        cb.aload(readerSlot)
        emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_READER), MTD_FN0_SAM, valFn, fnImplType)
        cb.invokevirtual(CD_READER, "map", MethodTypeDesc.of(CD_MAP, CD_FUNCTION0, CD_FUNCTION0))
    }

    fun emitDecodeDeferredFn(
        kind: Kind,
        nullable: Boolean,
    ): String {
        val fnName = nextName("decodeDeferred")
        pending.add { clb ->
            clb.withMethodBody(fnName, MethodTypeDesc.of(CD_OBJECT, CD_READER), ACC_PRIVATE or ACC_STATIC) { cb ->
                val readerSlot = cb.parameterSlot(0)
                if (nullable) {
                    val nullFn = emitNullSupplier()
                    val presentLabel = cb.newLabel()
                    cb.aload(readerSlot)
                    cb.invokevirtual(CD_READER, "boolean", MethodTypeDesc.of(CD_BOOLEAN))
                    cb.ifne(presentLabel)
                    emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0), MTD_FN0_SAM, nullFn, MTD_FN0_SAM)
                    cb.areturn()
                    cb.labelBinding(presentLabel)
                }
                val nonNullFn = emitDecodeDeferredNonNull(kind)
                cb.aload(readerSlot)
                cb.invokestatic(ownerDesc, nonNullFn, MethodTypeDesc.of(CD_OBJECT, CD_READER))
                cb.areturn()
            }
        }
        return fnName
    }

    private fun emitNullSupplier(): String {
        val name = nextName("nullSupplier")
        pending.add { clb ->
            clb.withMethodBody(name, MTD_FN0_SAM, ACC_PRIVATE or ACC_STATIC) { cb ->
                cb.aconst_null()
                cb.areturn()
            }
        }
        return name
    }

    private fun emitDecodeDeferredNonNull(kind: Kind): String =
        when (kind) {
            is Kind.RecordT -> emitDecodeDeferredRecord(kind)
            is Kind.ListT -> emitDecodeDeferredList(kind)
            is Kind.MapT -> emitDecodeDeferredMap(kind)
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT, is Kind.EnumT,
            Kind.ReadFd, is Kind.InputSnapshot, Kind.UnitT,
            -> error("deferred decode requested for non-record kind: $kind")
        }

    private fun emitDecodeDeferredRecord(kind: Kind.RecordT): String {
        val recordClass = Class.forName(kind.typeName.binaryName, false, loader)
        val recordDesc = classDescOf(recordClass)
        val ctor = resolveRecordConstructor(recordClass)
        val ctorDesc = MethodTypeDesc.of(CD_VOID, ctor.parameterTypes.map(::classDescOf))
        val compReadFns =
            kind.components.map { component ->
                val readName = nextName("readComp")
                val compDeferred = containsRecord(component.kind)
                pending.add { clb ->
                    clb.withMethodBody(readName, MethodTypeDesc.of(CD_OBJECT, CD_READER), ACC_PRIVATE or ACC_STATIC) { rcb ->
                        if (compDeferred) {
                            val subFn = emitDecodeDeferredFn(component.kind, nullable = false)
                            rcb.aload(rcb.parameterSlot(0))
                            rcb.invokestatic(ownerDesc, subFn, MethodTypeDesc.of(CD_OBJECT, CD_READER))
                        } else {
                            emitDecodeValue(rcb, rcb.parameterSlot(0), component.kind, nullable = false)
                        }
                        rcb.areturn()
                    }
                }
                readName
            }
        val buildName = nextName("buildRecord")
        val buildType = MethodTypeDesc.of(CD_OBJECT, List(kind.components.size) { CD_OBJECT })
        pending.add { clb ->
            clb.withMethodBody(buildName, buildType, ACC_PRIVATE or ACC_STATIC) { bcb ->
                bcb.new_(recordDesc)
                bcb.dup()
                kind.components.forEachIndexed { index, component ->
                    bcb.aload(bcb.parameterSlot(index))
                    if (containsRecord(component.kind)) {
                        bcb.checkcast(CD_FUNCTION0)
                        bcb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
                    }
                    emitUnboxOrCast(bcb, ctor.parameterTypes[index])
                }
                bcb.invokespecial(recordDesc, ConstantDescs.INIT_NAME, ctorDesc)
                bcb.areturn()
            }
        }
        val decodeName = nextName("decodeDeferredRecord")
        pending.add { clb ->
            clb.withMethodBody(decodeName, MethodTypeDesc.of(CD_OBJECT, CD_READER), ACC_PRIVATE or ACC_STATIC) { cb ->
                val readerSlot = cb.parameterSlot(0)
                val compSlots = IntArray(kind.components.size)
                kind.components.forEachIndexed { index, component ->
                    val slot = cb.allocateLocal(TypeKind.REFERENCE)
                    compSlots[index] = slot
                    cb.aload(readerSlot)
                    cb.ldcString(component.name)
                    cb.aload(readerSlot)
                    emitLambda(
                        cb = cb,
                        owner = ownerDesc,
                        interfaceMethodName = "invoke",
                        factoryType = MethodTypeDesc.of(CD_FUNCTION0, CD_READER),
                        samMethodType = MTD_FN0_SAM,
                        implName = compReadFns[index],
                        implType = MethodTypeDesc.of(CD_OBJECT, CD_READER),
                    )
                    cb.invokevirtual(CD_READER, "inContext", MethodTypeDesc.of(CD_OBJECT, CD_STRING, CD_FUNCTION0))
                    cb.astore(slot)
                }
                compSlots.forEach { cb.aload(it) }
                emitLambda(
                    cb = cb,
                    owner = ownerDesc,
                    interfaceMethodName = "invoke",
                    factoryType = MethodTypeDesc.of(CD_FUNCTION0, List(compSlots.size) { CD_OBJECT }),
                    samMethodType = MTD_FN0_SAM,
                    implName = buildName,
                    implType = buildType,
                )
                cb.areturn()
            }
        }
        return decodeName
    }

    private fun emitDecodeDeferredList(kind: Kind.ListT): String {
        val elemFn = emitDecodeDeferredFn(kind.element, nullable = false)
        val buildName = nextName("buildDeferredList")
        val buildType = MethodTypeDesc.of(CD_OBJECT, CD_ARRAY_LIST)
        pending.add { clb ->
            clb.withMethodBody(buildName, buildType, ACC_PRIVATE or ACC_STATIC) { bcb ->
                val itemsSlot = bcb.parameterSlot(0)
                val sizeSlot = bcb.allocateLocal(TypeKind.INT)
                val outSlot = bcb.allocateLocal(TypeKind.REFERENCE)
                val idxSlot = bcb.allocateLocal(TypeKind.INT)
                val loopStart = bcb.newLabel()
                val loopEnd = bcb.newLabel()
                bcb.aload(itemsSlot)
                bcb.invokevirtual(CD_ARRAY_LIST, "size", MethodTypeDesc.of(CD_INT))
                bcb.istore(sizeSlot)
                bcb.new_(CD_ARRAY_LIST)
                bcb.dup()
                bcb.iload(sizeSlot)
                bcb.invokespecial(CD_ARRAY_LIST, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
                bcb.astore(outSlot)
                bcb.iconst_0()
                bcb.istore(idxSlot)
                bcb.labelBinding(loopStart)
                bcb.iload(idxSlot)
                bcb.iload(sizeSlot)
                bcb.if_icmpge(loopEnd)
                bcb.aload(outSlot)
                bcb.aload(itemsSlot)
                bcb.iload(idxSlot)
                bcb.invokevirtual(CD_ARRAY_LIST, "get", MethodTypeDesc.of(CD_OBJECT, CD_INT))
                bcb.checkcast(CD_FUNCTION0)
                bcb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
                bcb.invokevirtual(CD_ARRAY_LIST, "add", MethodTypeDesc.of(CD_BOOLEAN, CD_OBJECT))
                bcb.pop()
                bcb.iinc(idxSlot, 1)
                bcb.goto_(loopStart)
                bcb.labelBinding(loopEnd)
                bcb.aload(outSlot)
                bcb.invokestatic(CD_COLLECTIONS, "unmodifiableList", MethodTypeDesc.of(CD_LIST, CD_LIST))
                bcb.areturn()
            }
        }
        val decodeName = nextName("decodeDeferredList")
        pending.add { clb ->
            clb.withMethodBody(decodeName, MethodTypeDesc.of(CD_OBJECT, CD_READER), ACC_PRIVATE or ACC_STATIC) { cb ->
                val readerSlot = cb.parameterSlot(0)
                val countSlot = cb.allocateLocal(TypeKind.INT)
                val itemsSlot = cb.allocateLocal(TypeKind.REFERENCE)
                val idxSlot = cb.allocateLocal(TypeKind.INT)
                val loopStart = cb.newLabel()
                val loopEnd = cb.newLabel()
                cb.aload(readerSlot)
                cb.invokevirtual(CD_READER, "collectionCount", MethodTypeDesc.of(CD_INT))
                cb.istore(countSlot)
                cb.new_(CD_ARRAY_LIST)
                cb.dup()
                cb.iload(countSlot)
                cb.invokespecial(CD_ARRAY_LIST, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
                cb.astore(itemsSlot)
                cb.iconst_0()
                cb.istore(idxSlot)
                cb.labelBinding(loopStart)
                cb.iload(idxSlot)
                cb.iload(countSlot)
                cb.if_icmpge(loopEnd)
                cb.aload(itemsSlot)
                cb.aload(readerSlot)
                cb.invokestatic(ownerDesc, elemFn, MethodTypeDesc.of(CD_OBJECT, CD_READER))
                cb.invokevirtual(CD_ARRAY_LIST, "add", MethodTypeDesc.of(CD_BOOLEAN, CD_OBJECT))
                cb.pop()
                cb.iinc(idxSlot, 1)
                cb.goto_(loopStart)
                cb.labelBinding(loopEnd)
                cb.aload(itemsSlot)
                emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_ARRAY_LIST), MTD_FN0_SAM, buildName, buildType)
                cb.areturn()
            }
        }
        return decodeName
    }

    private fun emitDecodeDeferredMap(kind: Kind.MapT): String {
        val keyFn = nextName("decodeDefMapKey")
        val valFn = nextName("decodeDefMapVal")
        val fnImplType = MethodTypeDesc.of(CD_OBJECT, CD_READER)
        val deferValue = containsRecord(kind.value)
        pending.add { clb ->
            clb.withMethodBody(keyFn, fnImplType, ACC_PRIVATE or ACC_STATIC) { kcb ->
                emitDecodeValue(kcb, kcb.parameterSlot(0), kind.key, nullable = false)
                kcb.areturn()
            }
        }
        pending.add { clb ->
            clb.withMethodBody(valFn, fnImplType, ACC_PRIVATE or ACC_STATIC) { vcb ->
                if (deferValue) {
                    val subFn = emitDecodeDeferredFn(kind.value, nullable = false)
                    vcb.aload(vcb.parameterSlot(0))
                    vcb.invokestatic(ownerDesc, subFn, fnImplType)
                } else {
                    emitDecodeValue(vcb, vcb.parameterSlot(0), kind.value, nullable = false)
                }
                vcb.areturn()
            }
        }
        val buildName = nextName("buildDeferredMap")
        val buildType = MethodTypeDesc.of(CD_OBJECT, CD_MAP)
        pending.add { clb ->
            clb.withMethodBody(buildName, buildType, ACC_PRIVATE or ACC_STATIC) { bcb ->
                val entriesSlot = bcb.parameterSlot(0)
                if (!deferValue) {
                    bcb.aload(entriesSlot)
                    bcb.areturn()
                } else {
                    val outSlot = bcb.allocateLocal(TypeKind.REFERENCE)
                    val iterSlot = bcb.allocateLocal(TypeKind.REFERENCE)
                    val entrySlot = bcb.allocateLocal(TypeKind.REFERENCE)
                    val loopStart = bcb.newLabel()
                    val loopEnd = bcb.newLabel()
                    bcb.new_(CD_LINKED_HASH_MAP)
                    bcb.dup()
                    bcb.aload(entriesSlot)
                    bcb.invokeinterface(CD_MAP, "size", MethodTypeDesc.of(CD_INT))
                    bcb.invokespecial(CD_LINKED_HASH_MAP, ConstantDescs.INIT_NAME, MethodTypeDesc.of(CD_VOID, CD_INT))
                    bcb.astore(outSlot)
                    bcb.aload(entriesSlot)
                    bcb.invokeinterface(CD_MAP, "entrySet", MethodTypeDesc.of(CD_SET))
                    bcb.invokeinterface(CD_SET, "iterator", MethodTypeDesc.of(CD_ITERATOR))
                    bcb.astore(iterSlot)
                    bcb.labelBinding(loopStart)
                    bcb.aload(iterSlot)
                    bcb.invokeinterface(CD_ITERATOR, "hasNext", MethodTypeDesc.of(CD_BOOLEAN))
                    bcb.ifeq(loopEnd)
                    bcb.aload(iterSlot)
                    bcb.invokeinterface(CD_ITERATOR, "next", MethodTypeDesc.of(CD_OBJECT))
                    bcb.checkcast(CD_MAP_ENTRY)
                    bcb.astore(entrySlot)
                    bcb.aload(outSlot)
                    bcb.aload(entrySlot)
                    bcb.invokeinterface(CD_MAP_ENTRY, "getKey", MethodTypeDesc.of(CD_OBJECT))
                    bcb.aload(entrySlot)
                    bcb.invokeinterface(CD_MAP_ENTRY, "getValue", MethodTypeDesc.of(CD_OBJECT))
                    bcb.checkcast(CD_FUNCTION0)
                    bcb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
                    bcb.invokeinterface(CD_MAP, "put", MethodTypeDesc.of(CD_OBJECT, CD_OBJECT, CD_OBJECT))
                    bcb.pop()
                    bcb.goto_(loopStart)
                    bcb.labelBinding(loopEnd)
                    bcb.aload(outSlot)
                    bcb.invokestatic(CD_COLLECTIONS, "unmodifiableMap", MethodTypeDesc.of(CD_MAP, CD_MAP))
                    bcb.areturn()
                }
            }
        }
        val decodeName = nextName("decodeDeferredMap")
        pending.add { clb ->
            clb.withMethodBody(decodeName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val readerSlot = cb.parameterSlot(0)
                cb.aload(readerSlot)
                cb.aload(readerSlot)
                emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_READER), MTD_FN0_SAM, keyFn, fnImplType)
                cb.aload(readerSlot)
                emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_READER), MTD_FN0_SAM, valFn, fnImplType)
                cb.invokevirtual(CD_READER, "map", MethodTypeDesc.of(CD_MAP, CD_FUNCTION0, CD_FUNCTION0))
                emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_MAP), MTD_FN0_SAM, buildName, buildType)
                cb.areturn()
            }
        }
        return decodeName
    }
}
