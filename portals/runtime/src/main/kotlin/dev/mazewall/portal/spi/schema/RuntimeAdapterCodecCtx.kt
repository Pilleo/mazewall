package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_ADAPTER_ARRAY
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION0
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_FUNCTION1
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_OBJECT
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_READER
import dev.mazewall.portal.spi.schema.RuntimeClassfileDescs.CD_WRITER
import java.lang.classfile.CodeBuilder
import java.lang.constant.MethodTypeDesc

/**
 * Shared bytecode signature helper eliminating repeated `if (hasAdapters)` branching
 * across runtime stub, dispatcher, and deferred-codec emitters.
 */
internal class RuntimeAdapterCodecCtx(
    val adapterIndexById: Map<String, Int>,
) {
    val hasAdapters: Boolean = adapterIndexById.isNotEmpty()
    val readImplType: MethodTypeDesc =
        if (hasAdapters) MethodTypeDesc.of(CD_OBJECT, CD_ADAPTER_ARRAY, CD_READER) else MethodTypeDesc.of(CD_OBJECT, CD_READER)
    val readFactoryType: MethodTypeDesc =
        if (hasAdapters) MethodTypeDesc.of(CD_FUNCTION0, CD_ADAPTER_ARRAY, CD_READER) else MethodTypeDesc.of(CD_FUNCTION0, CD_READER)
    val writeImplType: MethodTypeDesc =
        if (hasAdapters) MethodTypeDesc.of(CD_OBJECT, CD_ADAPTER_ARRAY, CD_WRITER, CD_OBJECT) else MethodTypeDesc.of(CD_OBJECT, CD_WRITER, CD_OBJECT)
    val writeFactoryType: MethodTypeDesc =
        if (hasAdapters) MethodTypeDesc.of(CD_FUNCTION1, CD_ADAPTER_ARRAY, CD_WRITER) else MethodTypeDesc.of(CD_FUNCTION1, CD_WRITER)

    fun adaptersSlot(cb: CodeBuilder): Int = if (hasAdapters) cb.parameterSlot(0) else -1

    fun readerSlot(cb: CodeBuilder): Int = if (hasAdapters) cb.parameterSlot(1) else cb.parameterSlot(0)

    fun writerSlot(cb: CodeBuilder): Int = if (hasAdapters) cb.parameterSlot(1) else cb.parameterSlot(0)

    fun valueSlot(cb: CodeBuilder): Int = if (hasAdapters) cb.parameterSlot(2) else cb.parameterSlot(1)

    fun loadAdaptersIfPresent(
        cb: CodeBuilder,
        slot: Int,
    ) {
        if (hasAdapters) cb.aload(slot)
    }

    fun indexOf(adapterId: String): Int = adapterIndexById.getValue(adapterId)
}
