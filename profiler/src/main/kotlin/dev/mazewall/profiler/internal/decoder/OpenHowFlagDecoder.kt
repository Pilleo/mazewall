package dev.mazewall.profiler.internal.decoder

import dev.mazewall.ffi.Layouts
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.nio.ByteBuffer
import java.nio.ByteOrder

// @ref: docs/architecture/profiler-usernotif.md

/**
 * Fail-closed decoder for Linux `openat2(2)` `struct open_how` flags (minimum 24 bytes).
 */
@MazewallInternal
public object OpenHowFlagDecoder {
    public const val OPEN_HOW_MIN_SIZE: Long = Layouts.OPEN_HOW_SIZE
    public const val PAGE_SIZE: Long = 4096L
    private const val FLAG_HIGH_SHIFT = 32

    public fun decodeOpenHowFlags(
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
