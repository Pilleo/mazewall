package dev.mazewall.portal.wire

import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInputSnapshot
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.nio.file.Path

class PortalCodecHardeningTest {
    @TempDir
    lateinit var spillDirectory: Path

    @Test
    fun rejectsBigDecimalExponentBomb() {
        for (bad in listOf("1E+2147483647", "1E-2147483647", "1".repeat(1_025), "9".repeat(4_097))) {
            val reader = PortalCodec.Reader(PortalCodec.encodeString(bad))
            assertThrows(PortalMalformedPayloadException::class.java, { reader.bigDecimal() }, "length=${bad.length}")
        }
        assertEquals(1_024, PortalCodec.MAX_DECIMAL_PRECISION)
        assertEquals(4_096, PortalCodec.MAX_DECIMAL_SCALE)
        val valid = PortalCodec.Reader(PortalCodec.encodeString("1.25")).bigDecimal()
        assertEquals("1.25", valid.toPlainString())
        val maxScale = PortalCodec.Reader(PortalCodec.encodeString("1E-4096")).bigDecimal()
        assertEquals(4_096, maxScale.scale())
    }

    @Test
    fun inputSnapshotReadsAtMostMaximumBytesPlusOne() {
        val writerStream = CountingInputStream(ByteArray(16_384))
        val writer = PortalRequestWriter()
        val writerFailure =
            assertThrows(PortalCallException::class.java) {
                writer.inputSnapshot(writerStream, maximumBytes = 4_096)
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, writerFailure.evidence)
        assertTrue(writerStream.bytesRead <= 4_097L, "writer over-read ${writerStream.bytesRead} bytes")

        val captureStream = CountingInputStream(ByteArray(16_384))
        val captureFailure =
            assertThrows(PortalCallException::class.java) {
                PortalInputSnapshot.capture(captureStream, maximumBytes = 4_096)
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, captureFailure.evidence)
        assertTrue(captureStream.bytesRead <= 4_097L, "capture over-read ${captureStream.bytesRead} bytes")

        val emptyStream = CountingInputStream(ByteArray(16_384))
        val zeroFailure =
            assertThrows(PortalCallException::class.java) {
                PortalRequestWriter().inputSnapshot(emptyStream, maximumBytes = 0)
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, zeroFailure.evidence)
        assertTrue(emptyStream.bytesRead <= 1L, "zero-limit over-read ${emptyStream.bytesRead} bytes")

        val exactStream = CountingInputStream(ByteArray(4_096))
        val exactWriter = PortalRequestWriter()
        exactWriter.inputSnapshot(exactStream, maximumBytes = 4_096)
        assertEquals(4_096L, exactStream.bytesRead)
        assertEquals(1 + 4 + 4_096, exactWriter.toByteArray().size)

        val maxIntStream = CountingInputStream(byteArrayOf(1, 2, 3))
        val maxIntWriter = PortalRequestWriter()
        maxIntWriter.inputSnapshot(maxIntStream, maximumBytes = Int.MAX_VALUE)
        assertEquals(3L, maxIntStream.bytesRead)
        assertEquals(8, maxIntWriter.toByteArray().size)
    }

    @Test
    fun closedSnapshotRejectsOpenStreamAndBytesForInMemoryAndSpilled() {
        val inMemory = PortalInputSnapshot.capture(ByteArrayInputStream("mem".encodeToByteArray()), 16)
        inMemory.close()
        assertThrows(IllegalStateException::class.java) { inMemory.openStream() }
        assertThrows(IllegalStateException::class.java) { inMemory.bytes() }
        inMemory.close()

        val spilled =
            PortalInputSnapshot.capture(
                ByteArrayInputStream("spilled".encodeToByteArray()),
                PortalInputSnapshot.Options(maximumBytes = 16, inMemoryThreshold = 2, spillDirectory = spillDirectory),
            )
        spilled.close()
        assertThrows(IllegalStateException::class.java) { spilled.openStream() }
        assertThrows(IllegalStateException::class.java) { spilled.bytes() }
        spilled.close()
    }

    @Test
    fun rejectsUnpairedSurrogatesAndNonZeroFrameReservedBytes() {
        for (badString in listOf("\uD800", "\uDC00", "a\uD800b", "\uD800\uD800", "low\uDC00")) {
            val failure =
                assertThrows(PortalCallException::class.java) {
                    PortalRequestWriter().string(badString)
                }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
        }
        val validWriter = PortalRequestWriter()
        validWriter.string("\uD83D\uDE80")
        assertEquals("\uD83D\uDE80", PortalCodec.Reader(validWriter.toByteArray()).string())

        for (badChar in listOf('\uD800', '\uDC00', '\uDFFF')) {
            val writeFailure =
                assertThrows(PortalCallException::class.java) {
                    PortalRequestWriter().char(badChar)
                }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, writeFailure.evidence)

            assertThrows(PortalMalformedPayloadException::class.java) {
                PortalCodec.Reader(PortalCodec.encodeChar(badChar)).char()
            }
        }
        val charWriter = PortalRequestWriter()
        charWriter.char('Ż')
        assertEquals('Ż', PortalCodec.Reader(charWriter.toByteArray()).char())

        for (offset in listOf(5, 6, 7, 21, 22, 23)) {
            val header = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload(ByteArray(0)), 0).headerBytes()
            header[offset] = 1
            assertThrows(IllegalArgumentException::class.java, { PortalFrame.parseHeader(header) }, "offset=$offset")
        }
    }

    private class CountingInputStream(
        data: ByteArray,
    ) : ByteArrayInputStream(data) {
        var bytesRead: Long = 0L

        override fun read(): Int {
            val value = super.read()
            if (value >= 0) bytesRead++
            return value
        }

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            val count = super.read(b, off, len)
            if (count > 0) bytesRead += count.toLong()
            return count
        }
    }
}
