package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.DataInputStream

class SupervisorValidationDecoderTest {
    @Test
    fun `rejects invalid handshake before a verdict can be read`() {
        assertInstanceOf(
            SupervisorValidationDecodeResult.ProtocolViolation::class.java,
            SupervisorValidationDecoder.handshake(0x7f),
        )
    }

    @Test
    fun `rejects negative string length without allocating`() {
        val input = DataInputStream(ByteArrayInputStream(byteArrayOf(1, 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte())))

        val result = SupervisorValidationDecoder.arguments(input, 1)

        assertInstanceOf(SupervisorValidationDecodeResult.ProtocolViolation::class.java, result)
    }

    @Test
    fun `rejects unknown argument tag`() {
        val input = DataInputStream(ByteArrayInputStream(byteArrayOf(99)))

        val result = SupervisorValidationDecoder.arguments(input, 1)

        assertInstanceOf(SupervisorValidationDecodeResult.ProtocolViolation::class.java, result)
    }

    @Test
    fun `decodes bounded arguments`() {
        val bytes = byteArrayOf(
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            7,
            1,
            0,
            0,
            0,
            2,
            'o'.code.toByte(),
            'k'.code.toByte(),
        )

        val result = SupervisorValidationDecoder.arguments(DataInputStream(ByteArrayInputStream(bytes)), 2)

        val decoded = assertInstanceOf(SupervisorValidationDecodeResult.Arguments::class.java, result)
        assertEquals(listOf(7L, "ok"), decoded.values)
        assertTrue(decoded.values.none { it is ByteArray })
    }
}
