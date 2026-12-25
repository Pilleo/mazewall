package io.mazewall.portal.spi.schema

import io.mazewall.portal.spi.schema.BoundaryTypes.Kind
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_BRIDGE
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ARRAY_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_BOOLEAN
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_CODEC
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_COLLECTIONS
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_INT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ITERATOR
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LINKED_HASH_MAP
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_LIST
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MAP
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_MAP_ENTRY
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OPTIONAL
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_SET
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_STRING
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_VOID
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_ADAPTER_CONVERT
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.MTD_FN0_SAM
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.classDescOf
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.containsRecord
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitLambda
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.emitUnboxOrCast
import io.mazewall.portal.spi.schema.RuntimeClassfileDescs.resolveRecordConstructor
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.TypeKind
import java.lang.classfile.instruction.SwitchCase
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc

internal class RuntimeDeferredCodecEmitter(
    private val ownerDesc: ClassDesc,
    private val loader: ClassLoader,
    private val adapterCtx: RuntimeAdapterCodecCtx = RuntimeAdapterCodecCtx(emptyMap()),
    private val nextName: (String) -> String,
    private val pending: MutableList<(ClassBuilder) -> Unit>,
    private val emitDecodeValue: (java.lang.classfile.CodeBuilder, Int, Int, Kind, Boolean) -> Unit,
    private val emitThrowBadSealedTag: (java.lang.classfile.CodeBuilder, String) -> Unit,
) {
    private val fnImplType: MethodTypeDesc = adapterCtx.readImplType
    private val fnFactoryType: MethodTypeDesc = adapterCtx.readFactoryType

    private companion object {
        const val ACC_PRIVATE = ClassFile.ACC_PRIVATE
        const val ACC_STATIC = ClassFile.ACC_STATIC
    }

    fun emitDecodeDeferredFn(
        kind: Kind,
        nullable: Boolean,
    ): String {
        val unwrapped = if (kind is Kind.NullableT) kind.element else kind
        val effectiveNullable = nullable || kind is Kind.NullableT
        val fnName = nextName("decodeDeferred")
        pending.add { clb ->
            clb.withMethodBody(fnName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
                if (effectiveNullable) {
                    emitNullableGuard(cb, readerSlot)
                }
                emitDeferredBody(cb, adaptersSlot, readerSlot, unwrapped)
                cb.areturn()
            }
        }
        return fnName
    }

    private fun emitNullableGuard(
        cb: java.lang.classfile.CodeBuilder,
        readerSlot: Int,
    ) {
        val nullFn = emitStaticSupplier("nullSupplier") { it.aconst_null() }
        val presentLabel = cb.newLabel()
        cb.aload(readerSlot)
        cb.invokevirtual(CD_READER, "boolean", MethodTypeDesc.of(CD_BOOLEAN))
        cb.ifne(presentLabel)
        emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0), MTD_FN0_SAM, nullFn, MTD_FN0_SAM)
        cb.areturn()
        cb.labelBinding(presentLabel)
    }

    private fun emitDeferredBody(
        cb: java.lang.classfile.CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        unwrapped: Kind,
    ) {
        if (containsRecord(unwrapped) || unwrapped is Kind.AdaptedT) {
            val nonNullFn = emitDecodeDeferredNonNull(unwrapped)
            adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
            cb.aload(readerSlot)
            cb.invokestatic(ownerDesc, nonNullFn, fnImplType)
        } else {
            val supplierFn = emitValueSupplier()
            emitDecodeValue(cb, adaptersSlot, readerSlot, unwrapped, false)
            emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_OBJECT), MTD_FN0_SAM, supplierFn, MethodTypeDesc.of(CD_OBJECT, CD_OBJECT))
        }
    }

    private fun emitStaticSupplier(
        prefix: String,
        body: (java.lang.classfile.CodeBuilder) -> Unit,
    ): String {
        val name = nextName(prefix)
        pending.add { clb ->
            clb.withMethodBody(name, MTD_FN0_SAM, ACC_PRIVATE or ACC_STATIC) { cb ->
                body(cb)
                cb.areturn()
            }
        }
        return name
    }

    private fun emitValueSupplier(): String {
        val name = nextName("valueSupplier")
        pending.add { clb ->
            clb.withMethodBody(name, MethodTypeDesc.of(CD_OBJECT, CD_OBJECT), ACC_PRIVATE or ACC_STATIC) { cb ->
                cb.aload(cb.parameterSlot(0))
                cb.areturn()
            }
        }
        return name
    }

    private fun emitWrapOptionalFn(): String {
        val name = nextName("wrapOpt")
        pending.add { clb ->
            clb.withMethodBody(name, MethodTypeDesc.of(CD_OBJECT, CD_FUNCTION0), ACC_PRIVATE or ACC_STATIC) { cb ->
                cb.aload(cb.parameterSlot(0))
                cb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
                cb.invokestatic(CD_OPTIONAL, "of", MethodTypeDesc.of(CD_OPTIONAL, CD_OBJECT))
                cb.areturn()
            }
        }
        return name
    }

    private fun emitDecodeDeferredNonNull(kind: Kind): String =
        when (kind) {
            is Kind.RecordT -> emitDecodeDeferredRecord(kind)
            is Kind.AdaptedT -> emitDecodeDeferredAdapted(kind)
            is Kind.SealedT -> emitDecodeDeferredSealed(kind)
            is Kind.NullableT -> emitDecodeDeferredFn(kind.element, nullable = true)
            is Kind.OptionalT -> emitDecodeDeferredOptional(kind)
            is Kind.ListT -> emitDecodeDeferredList(kind)
            is Kind.SetT -> emitDecodeDeferredSet(kind)
            is Kind.MapT -> emitDecodeDeferredMap(kind)
            Kind.BooleanT, Kind.ByteT, Kind.ShortT, Kind.IntT, Kind.LongT,
            Kind.FloatT, Kind.DoubleT, Kind.CharT, Kind.StringT, Kind.BytesT,
            Kind.UuidT, Kind.InstantT, Kind.BigDecimalT,
            Kind.LocalDateT, Kind.LocalTimeT, Kind.LocalDateTimeT,
            Kind.OffsetDateTimeT, Kind.ZonedDateTimeT, Kind.DurationT, Kind.PeriodT,
            Kind.UriT, Kind.BigIntegerT,
            Kind.IntArrayT, Kind.LongArrayT, Kind.FloatArrayT, Kind.DoubleArrayT,
            is Kind.EmptyObjectT, is Kind.EnumT,
            Kind.ReadFd, Kind.Blob, is Kind.InputSnapshot, Kind.UnitT,
            -> error("deferred decode requested for non-record kind: $kind")
        }

    private fun emitDecodeDeferredAdapted(kind: Kind.AdaptedT): String {
        val adapterIndex = adapterCtx.indexOf(kind.adapterId)
        val deferWire = containsRecord(kind.wireKind)
        val buildName = nextName("buildAdapted")
        val buildType =
            if (deferWire) {
                MethodTypeDesc.of(CD_OBJECT, CD_ADAPTER, CD_FUNCTION0)
            } else {
                MethodTypeDesc.of(CD_OBJECT, CD_ADAPTER, CD_OBJECT)
            }
        pending.add { clb ->
            clb.withMethodBody(buildName, buildType, ACC_PRIVATE or ACC_STATIC) { bcb ->
                bcb.aload(bcb.parameterSlot(0))
                bcb.aload(bcb.parameterSlot(1))
                if (deferWire) {
                    bcb.invokeinterface(CD_FUNCTION0, "invoke", MTD_FN0_SAM)
                }
                bcb.invokestatic(CD_ADAPTER_BRIDGE, "fromWire", MTD_ADAPTER_CONVERT)
                bcb.areturn()
            }
        }
        val wireFn = if (deferWire) emitDecodeDeferredFn(kind.wireKind, nullable = false) else null
        val decodeName = nextName("decodeDeferredAdapted")
        pending.add { clb ->
            clb.withMethodBody(decodeName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = cb.parameterSlot(0)
                val readerSlot = cb.parameterSlot(1)
                cb.aload(adaptersSlot)
                cb.loadConstant(adapterIndex)
                cb.aaload()
                cb.checkcast(CD_ADAPTER)
                if (wireFn != null) {
                    cb.aload(adaptersSlot)
                    cb.aload(readerSlot)
                    cb.invokestatic(ownerDesc, wireFn, fnImplType)
                    cb.checkcast(CD_FUNCTION0)
                    emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_ADAPTER, CD_FUNCTION0), MTD_FN0_SAM, buildName, buildType)
                } else {
                    emitDecodeValue(cb, adaptersSlot, readerSlot, kind.wireKind, false)
                    emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_ADAPTER, CD_OBJECT), MTD_FN0_SAM, buildName, buildType)
                }
                cb.areturn()
            }
        }
        return decodeName
    }

    private fun emitDecodeDeferredSealed(kind: Kind.SealedT): String {
        val decodeName = nextName("decodeDeferredSealed")
        val valueSupplier = emitValueSupplier()
        val subtypeFns = kind.subtypes.map { if (containsRecord(it.kind)) emitDecodeDeferredFn(it.kind, nullable = false) else null }
        pending.add { clb ->
            clb.withMethodBody(decodeName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
                val defaultLabel = cb.newLabel()
                val labels = kind.subtypes.map { cb.newLabel() }
                val cases = kind.subtypes.map { SwitchCase.of(it.tag, labels[it.tag]) }
                cb.aload(readerSlot)
                cb.invokevirtual(CD_READER, "varint", MethodTypeDesc.of(CD_INT))
                cb.tableswitch(0, kind.subtypes.size - 1, defaultLabel, cases)
                kind.subtypes.forEach { subtype ->
                    cb.labelBinding(labels[subtype.tag])
                    emitDeferredSubtypeBranch(cb, adaptersSlot, readerSlot, subtype.kind, subtypeFns[subtype.tag], valueSupplier)
                    cb.areturn()
                }
                cb.labelBinding(defaultLabel)
                emitThrowBadSealedTag(cb, kind.typeName.canonicalName)
            }
        }
        return decodeName
    }

    private fun emitDeferredSubtypeBranch(
        cb: java.lang.classfile.CodeBuilder,
        adaptersSlot: Int,
        readerSlot: Int,
        subtypeKind: Kind,
        subFn: String?,
        valueSupplier: String,
    ) {
        if (subFn != null) {
            adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
            cb.aload(readerSlot)
            cb.invokestatic(ownerDesc, subFn, fnImplType)
        } else {
            emitDecodeValue(cb, adaptersSlot, readerSlot, subtypeKind, false)
            emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_OBJECT), MTD_FN0_SAM, valueSupplier, MethodTypeDesc.of(CD_OBJECT, CD_OBJECT))
        }
    }

    private fun emitDecodeDeferredOptional(kind: Kind.OptionalT): String {
        val emptyFn = emitStaticSupplier("emptyOptSupplier") { it.invokestatic(CD_OPTIONAL, "empty", MethodTypeDesc.of(CD_OPTIONAL)) }
        val wrapFn = emitWrapOptionalFn()
        val elemFn = emitDecodeDeferredFn(kind.element, nullable = false)
        val decodeName = nextName("decodeDeferredOpt")
        pending.add { clb ->
            clb.withMethodBody(decodeName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
                val presentLabel = cb.newLabel()
                cb.aload(readerSlot)
                cb.invokevirtual(CD_READER, "boolean", MethodTypeDesc.of(CD_BOOLEAN))
                cb.ifne(presentLabel)
                emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0), MTD_FN0_SAM, emptyFn, MTD_FN0_SAM)
                cb.areturn()
                cb.labelBinding(presentLabel)
                adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                cb.aload(readerSlot)
                cb.invokestatic(ownerDesc, elemFn, fnImplType)
                cb.checkcast(CD_FUNCTION0)
                emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_FUNCTION0), MTD_FN0_SAM, wrapFn, MethodTypeDesc.of(CD_OBJECT, CD_FUNCTION0))
                cb.areturn()
            }
        }
        return decodeName
    }

    private fun emitDecodeDeferredCollection(
        prefix: String,
        elementKind: Kind,
        buildBody: (java.lang.classfile.CodeBuilder) -> Unit,
    ): String {
        val elemFn = emitDecodeDeferredFn(elementKind, nullable = false)
        val buildName = nextName("build$prefix")
        val buildType = MethodTypeDesc.of(CD_OBJECT, CD_ARRAY_LIST)
        pending.add { clb ->
            clb.withMethodBody(buildName, buildType, ACC_PRIVATE or ACC_STATIC) { bcb ->
                buildBody(bcb)
                bcb.areturn()
            }
        }
        val decodeName = nextName("decodeDeferred$prefix")
        pending.add { clb ->
            clb.withMethodBody(decodeName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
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
                adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                cb.aload(readerSlot)
                cb.invokestatic(ownerDesc, elemFn, fnImplType)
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

    private fun emitDecodeDeferredSet(kind: Kind.SetT): String =
        emitDecodeDeferredCollection("Set", kind.element) { bcb ->
            bcb.getstatic(CD_CODEC, "INSTANCE", CD_CODEC)
            bcb.aload(bcb.parameterSlot(0))
            bcb.aconst_null()
            bcb.invokevirtual(CD_CODEC, "buildUniqueSet", MethodTypeDesc.of(CD_SET, CD_LIST, CD_STRING))
        }

    private fun emitDecodeDeferredList(kind: Kind.ListT): String =
        emitDecodeDeferredCollection("List", kind.element) { bcb ->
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
        }

    private fun emitDecodeDeferredRecord(kind: Kind.RecordT): String {
        val recordClass = Class.forName(kind.typeName.binaryName, false, loader)
        val recordDesc = classDescOf(recordClass)
        val ctor = resolveRecordConstructor(recordClass)
        val compReadFns = kind.components.map { registerComponentReadFn(it) }
        val buildName = registerRecordBuilderFn(recordDesc, ctor, kind)
        val buildType = MethodTypeDesc.of(CD_OBJECT, List(kind.components.size) { CD_OBJECT })
        val decodeName = nextName("decodeDeferredRecord")
        pending.add { clb ->
            clb.withMethodBody(decodeName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
                val compSlots = IntArray(kind.components.size)
                kind.components.forEachIndexed { index, component ->
                    val slot = cb.allocateLocal(TypeKind.REFERENCE)
                    compSlots[index] = slot
                    cb.aload(readerSlot)
                    cb.ldcString(component.name)
                    adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.aload(readerSlot)
                    emitLambda(cb, ownerDesc, "invoke", fnFactoryType, MTD_FN0_SAM, compReadFns[index], fnImplType)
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

    private fun registerComponentReadFn(component: Kind.Component): String {
        val readName = nextName("readComp")
        val subFn = if (containsRecord(component.kind)) emitDecodeDeferredFn(component.kind, nullable = false) else null
        pending.add { clb ->
            clb.withMethodBody(readName, fnImplType, ACC_PRIVATE or ACC_STATIC) { rcb ->
                val rAdapters = adapterCtx.adaptersSlot(rcb)
                val rReader = adapterCtx.readerSlot(rcb)
                if (subFn != null) {
                    adapterCtx.loadAdaptersIfPresent(rcb, rAdapters)
                    rcb.aload(rReader)
                    rcb.invokestatic(ownerDesc, subFn, fnImplType)
                } else {
                    emitDecodeValue(rcb, rAdapters, rReader, component.kind, false)
                }
                rcb.areturn()
            }
        }
        return readName
    }

    private fun registerRecordBuilderFn(
        recordDesc: ClassDesc,
        ctor: java.lang.reflect.Constructor<*>,
        kind: Kind.RecordT,
    ): String {
        val ctorDesc = MethodTypeDesc.of(CD_VOID, ctor.parameterTypes.map(::classDescOf))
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
        return buildName
    }

    private fun emitDecodeDeferredMap(kind: Kind.MapT): String {
        val deferValue = containsRecord(kind.value)
        val keyFn = registerMapEntryReadFn("decodeDefMapKey", kind.key, defer = false)
        val valFn = registerMapEntryReadFn("decodeDefMapVal", kind.value, defer = deferValue)
        val buildName = registerDeferredMapBuilderFn(deferValue)
        val buildType = MethodTypeDesc.of(CD_OBJECT, CD_MAP)
        val decodeName = nextName("decodeDeferredMap")
        pending.add { clb ->
            clb.withMethodBody(decodeName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
                cb.aload(readerSlot)
                adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                cb.aload(readerSlot)
                emitLambda(cb, ownerDesc, "invoke", fnFactoryType, MTD_FN0_SAM, keyFn, fnImplType)
                adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                cb.aload(readerSlot)
                emitLambda(cb, ownerDesc, "invoke", fnFactoryType, MTD_FN0_SAM, valFn, fnImplType)
                cb.invokevirtual(CD_READER, "map", MethodTypeDesc.of(CD_MAP, CD_FUNCTION0, CD_FUNCTION0))
                emitLambda(cb, ownerDesc, "invoke", MethodTypeDesc.of(CD_FUNCTION0, CD_MAP), MTD_FN0_SAM, buildName, buildType)
                cb.areturn()
            }
        }
        return decodeName
    }

    private fun registerMapEntryReadFn(
        prefix: String,
        kind: Kind,
        defer: Boolean,
    ): String {
        val fnName = nextName(prefix)
        val subFn = if (defer) emitDecodeDeferredFn(kind, nullable = false) else null
        pending.add { clb ->
            clb.withMethodBody(fnName, fnImplType, ACC_PRIVATE or ACC_STATIC) { cb ->
                val adaptersSlot = adapterCtx.adaptersSlot(cb)
                val readerSlot = adapterCtx.readerSlot(cb)
                if (subFn != null) {
                    adapterCtx.loadAdaptersIfPresent(cb, adaptersSlot)
                    cb.aload(readerSlot)
                    cb.invokestatic(ownerDesc, subFn, fnImplType)
                } else {
                    emitDecodeValue(cb, adaptersSlot, readerSlot, kind, false)
                }
                cb.areturn()
            }
        }
        return fnName
    }

    private fun registerDeferredMapBuilderFn(deferValue: Boolean): String {
        val buildName = nextName("buildDeferredMap")
        val buildType = MethodTypeDesc.of(CD_OBJECT, CD_MAP)
        pending.add { clb ->
            clb.withMethodBody(buildName, buildType, ACC_PRIVATE or ACC_STATIC) { bcb ->
                val entriesSlot = bcb.parameterSlot(0)
                if (!deferValue) {
                    bcb.aload(entriesSlot)
                    bcb.areturn()
                } else {
                    emitRebuildDeferredMap(bcb, entriesSlot)
                }
            }
        }
        return buildName
    }

    private fun emitRebuildDeferredMap(
        bcb: java.lang.classfile.CodeBuilder,
        entriesSlot: Int,
    ) {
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
