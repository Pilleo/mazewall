package dev.mazewall.platform.socket

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class OpenHowFlagDecoderTest {
    @Test
    fun `decodes valid flags and classifies every failure mode`() {
        assertEquals(OpenHowDecodeResult.NullBuffer, OpenHowFlagDecoder.decode(null, 24L))
        assertNull(OpenHowFlagDecoder.decodeOpenHowFlags(null, 24L))

        val valid = ByteArray(24)
        val expected = NativeConstants.O_CLOEXEC.toLong() or NativeConstants.O_RDONLY.toLong()
        ByteBuffer.wrap(valid).order(ByteOrder.LITTLE_ENDIAN).putLong(Layouts.OPEN_HOW_FLAGS_OFFSET.toInt(), expected)
        assertEquals(OpenHowDecodeResult.Valid(expected), OpenHowFlagDecoder.decode(valid, 24L, ByteOrder.LITTLE_ENDIAN))
        assertEquals(expected, OpenHowFlagDecoder.decodeOpenHowFlags(valid, 24L))

        assertEquals(OpenHowDecodeResult.InvalidSize(16L), OpenHowFlagDecoder.decode(ByteArray(24), 16L))
        assertEquals(OpenHowDecodeResult.InvalidSize(4097L), OpenHowFlagDecoder.decode(ByteArray(4097), 4097L))
        assertEquals(OpenHowDecodeResult.InvalidSize(32L), OpenHowFlagDecoder.decode(ByteArray(24), 32L))

        val extendedNonZero = ByteArray(32)
        extendedNonZero[24] = 1
        assertEquals(
            OpenHowDecodeResult.NonZeroExtensionBytes,
            OpenHowFlagDecoder.decode(extendedNonZero, 32L, ByteOrder.LITTLE_ENDIAN),
        )
        assertNull(OpenHowFlagDecoder.decodeOpenHowFlags(extendedNonZero, 32L))

        val extendedZero = ByteArray(32)
        assertEquals(
            OpenHowDecodeResult.Valid(0L),
            OpenHowFlagDecoder.decode(extendedZero, 32L, ByteOrder.LITTLE_ENDIAN),
        )

        val oversizedScratch = ByteArray(64)
        oversizedScratch[40] = 0x7F
        assertEquals(
            OpenHowDecodeResult.Valid(0L),
            OpenHowFlagDecoder.decode(oversizedScratch, 32L, ByteOrder.LITTLE_ENDIAN),
        )

        val highBits = ByteArray(24)
        val rawHigh = 1L shl 32
        ByteBuffer.wrap(highBits).order(ByteOrder.LITTLE_ENDIAN).putLong(Layouts.OPEN_HOW_FLAGS_OFFSET.toInt(), rawHigh)
        assertEquals(
            OpenHowDecodeResult.UnsupportedHighBits(rawHigh),
            OpenHowFlagDecoder.decode(highBits, 24L, ByteOrder.LITTLE_ENDIAN),
        )
        assertNull(OpenHowFlagDecoder.decodeOpenHowFlags(highBits, 24L))
    }
}
