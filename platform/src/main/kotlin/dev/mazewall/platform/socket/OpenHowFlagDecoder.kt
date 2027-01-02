package dev.mazewall.platform.socket

import dev.mazewall.ffi.Layouts
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Closed decode outcome for Linux `openat2(2)` `struct open_how` flags. */
@MazewallInternal
public sealed interface OpenHowDecodeResult {
    @MazewallInternal
    public data class Valid(
        public val flags: Long,
    ) : OpenHowDecodeResult

    @MazewallInternal
    public data object NullBuffer : OpenHowDecodeResult

    @MazewallInternal
    public data class InvalidSize(
        public val size: Long,
    ) : OpenHowDecodeResult

    @MazewallInternal
    public data object NonZeroExtensionBytes : OpenHowDecodeResult

    @MazewallInternal
    public data class UnsupportedHighBits(
        public val raw: Long,
    ) : OpenHowDecodeResult
}

/**
 * Fail-closed decoder for Linux `openat2(2)` `struct open_how` flags (minimum 24 bytes).
 */
@MazewallInternal
public object OpenHowFlagDecoder {
    public const val OPEN_HOW_MIN_SIZE: Long = Layouts.OPEN_HOW_SIZE
    public const val PAGE_SIZE: Long = 4096L
    private const val FLAG_HIGH_SHIFT = 32

    public fun decode(
        bytes: ByteArray?,
        size: Long,
        order: ByteOrder = ByteOrder.nativeOrder(),
    ): OpenHowDecodeResult {
        val minInt = OPEN_HOW_MIN_SIZE.toInt()
        return when {
            bytes == null -> OpenHowDecodeResult.NullBuffer
            size !in OPEN_HOW_MIN_SIZE..PAGE_SIZE || bytes.size < size.toInt() || bytes.size < minInt ->
                OpenHowDecodeResult.InvalidSize(size)
            hasNonZeroExtension(bytes, minInt, size.toInt()) -> OpenHowDecodeResult.NonZeroExtensionBytes
            else -> decodeFlags(bytes, order)
        }
    }

    private fun hasNonZeroExtension(
        bytes: ByteArray,
        minInt: Int,
        declaredSize: Int,
    ): Boolean = (minInt until declaredSize).any { bytes[it] != 0.toByte() }

    private fun decodeFlags(
        bytes: ByteArray,
        order: ByteOrder,
    ): OpenHowDecodeResult {
        val flags = ByteBuffer.wrap(bytes).order(order).getLong(Layouts.OPEN_HOW_FLAGS_OFFSET.toInt())
        return if ((flags ushr FLAG_HIGH_SHIFT) != 0L) {
            OpenHowDecodeResult.UnsupportedHighBits(flags)
        } else {
            OpenHowDecodeResult.Valid(flags)
        }
    }

    public fun decodeOpenHowFlags(
        bytes: ByteArray?,
        size: Long,
    ): Long? =
        when (val result = decode(bytes, size)) {
            is OpenHowDecodeResult.Valid -> result.flags
            OpenHowDecodeResult.NullBuffer,
            is OpenHowDecodeResult.InvalidSize,
            OpenHowDecodeResult.NonZeroExtensionBytes,
            is OpenHowDecodeResult.UnsupportedHighBits,
            -> null
        }
}
