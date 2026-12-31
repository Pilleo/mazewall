package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class PortalFrameTest {
    @Test
    fun `frame owns a stable payload copy`() {
        val source = byteArrayOf(1, 2)
        val frame = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, source, 0)
        source[0] = 9
        assertArrayEquals(byteArrayOf(1, 2), frame.payload.copyToByteArray())
        val exposed = frame.payload.copyToByteArray()
        exposed[0] = 8
        assertArrayEquals(byteArrayOf(1, 2), frame.payload.copyToByteArray())
    }

    @Test
    fun `header round trip`() {
        val frame = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(1, 2, 3), 1)
        val parsed = PortalFrame.parseHeader(frame.headerBytes())
        assertEquals(PortalKind.Request, parsed.kind)
        assertEquals(7, parsed.requestId)
        assertEquals(PortalMethod.Echo, parsed.method)
        assertEquals(3, parsed.payloadLen)
        assertEquals(1, parsed.fdCount)
    }

    @Test
    fun `header parsing classifies builtin and generated method ids`() {
        val builtin = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, ByteArray(0), 0)
        val generated = PortalFrame(PortalKind.Request, 8, PortalMethod.Generated(99), ByteArray(0), 0)

        assertEquals(PortalMethod.Echo, PortalFrame.parseHeader(builtin.headerBytes()).method)
        assertEquals(PortalMethod.Generated(99), PortalFrame.parseHeader(generated.headerBytes()).method)
    }

    @Test
    fun `response cannot carry FDs`() {
        assertThrows(IllegalArgumentException::class.java) {
            PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, ByteArray(0), 1)
        }
    }

    @Test
    fun `receiver rejects descriptor counts on both kinds of worker reply`() {
        val request = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(0), 1)
        val kindOffset = PortalFrame.MAGIC.size

        for (kind in listOf(PortalKind.Response, PortalKind.Error)) {
            val header = request.headerBytes()
            header[kindOffset] = kind.wire
            assertThrows(IllegalArgumentException::class.java) {
                PortalFrame.parseHeader(header)
            }
        }
    }

    @Test
    fun `bad magic is rejected`() {
        val bytes = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(0), 0).headerBytes()
        bytes[0] = 'X'.code.toByte()
        assertThrows(IllegalArgumentException::class.java) {
            PortalFrame.parseHeader(bytes)
        }
    }
}
