package io.mazewall.profiler.internal.engine

import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException

// @ref: docs/architecture/profiler-usernotif.md

/**
 * Fail-closed decoder for Linux `openat2(2)` `struct open_how` flags (minimum 24 bytes).
 */
internal object OpenHowFlagDecoder {
    internal const val OPEN_HOW_MIN_SIZE = Layouts.OPEN_HOW_SIZE
    internal const val PAGE_SIZE = 4096L
    private const val FLAG_HIGH_SHIFT = 32
    private const val HOW_PTR_ARG_INDEX = 2
    private const val HOW_SIZE_ARG_INDEX = 3

    context(arena: NativeArena)
    fun readOpenHowFlags(
        memoryReader: ProfilerMemoryReader,
        tid: Tid,
        args: LongArray,
    ): Long? {
        val howPtr = args.getOrNull(HOW_PTR_ARG_INDEX) ?: 0L
        val howSize = args.getOrNull(HOW_SIZE_ARG_INDEX) ?: 0L
        val bytes =
            if (howPtr != 0L && howSize in OPEN_HOW_MIN_SIZE..PAGE_SIZE) {
                try {
                    memoryReader.readBytes(tid, howPtr, howSize.toInt())
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: ContainmentViolationException) {
                    null
                } catch (_: IllegalStateException) {
                    null
                }
            } else {
                null
            }
        return decodeOpenHowFlags(bytes, howSize)
    }

    fun decodeOpenHowFlags(
        bytes: ByteArray?,
        size: Long,
    ): Long? {
        val minInt = OPEN_HOW_MIN_SIZE.toInt()
        return when {
            bytes == null || size !in OPEN_HOW_MIN_SIZE..PAGE_SIZE || bytes.size < size.toInt() || bytes.size < minInt -> null
            bytes.drop(minInt).any { it != 0.toByte() } -> null
            else -> {
                val flags = ByteBuffer.wrap(bytes).order(ByteOrder.nativeOrder()).getLong(Layouts.OPEN_HOW_FLAGS_OFFSET.toInt())
                if ((flags ushr FLAG_HIGH_SHIFT) != 0L) null else flags
            }
        }
    }
}
