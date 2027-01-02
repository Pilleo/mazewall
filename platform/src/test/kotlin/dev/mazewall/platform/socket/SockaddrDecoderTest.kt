package dev.mazewall.platform.socket

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.NetworkEndpoint
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class SockaddrDecoderTest {
    @Test
    fun `decodes IPv4 IPv6 scoped IPv6 Unix Netlink and Unspec`() {
        val inet = ByteArray(16)
        ByteBuffer.wrap(inet).order(ByteOrder.LITTLE_ENDIAN).putShort(0, NativeConstants.AF_INET.toShort())
        inet[2] = 0x01
        inet[3] = 0xBB.toByte()
        inet[4] = 127
        inet[5] = 0
        inet[6] = 0
        inet[7] = 1
        assertEquals(
            ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 443)),
            SockaddrDecoder.decode(inet, ByteOrder.LITTLE_ENDIAN),
        )

        val inet6 = ByteArray(28)
        ByteBuffer.wrap(inet6).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, NativeConstants.AF_INET6.toShort())
            putInt(24, 3)
        }
        inet6[2] = 0x00
        inet6[3] = 0x50
        inet6[23] = 1
        assertEquals(
            ConnectResolution.Resolved(NetworkEndpoint("0:0:0:0:0:0:0:1%3", 80)),
            SockaddrDecoder.decode(inet6, ByteOrder.LITTLE_ENDIAN),
        )

        val unspec = ByteArray(2)
        ByteBuffer.wrap(unspec).order(ByteOrder.LITTLE_ENDIAN).putShort(0, NativeConstants.AF_UNSPEC.toShort())
        assertEquals(ConnectResolution.NotApplicable, SockaddrDecoder.decode(unspec, ByteOrder.LITTLE_ENDIAN))

        val netlink = ByteArray(12)
        ByteBuffer.wrap(netlink).order(ByteOrder.LITTLE_ENDIAN).putShort(0, NativeConstants.AF_NETLINK.toShort())
        assertEquals(
            ConnectResolution.Resolved(NetworkEndpoint("netlink:", null)),
            SockaddrDecoder.decode(netlink, ByteOrder.LITTLE_ENDIAN),
        )

        val unixPath = "/tmp/test.sock".toByteArray()
        val unix = ByteArray(2 + unixPath.size + 1)
        ByteBuffer.wrap(unix).order(ByteOrder.LITTLE_ENDIAN).putShort(0, NativeConstants.AF_UNIX.toShort())
        unixPath.copyInto(unix, destinationOffset = 2)
        assertEquals(
            ConnectResolution.Resolved(NetworkEndpoint("unix:/tmp/test.sock", null)),
            SockaddrDecoder.decode(unix, ByteOrder.LITTLE_ENDIAN),
        )

        val abstractUnix = ByteArray(5)
        ByteBuffer.wrap(abstractUnix).order(ByteOrder.LITTLE_ENDIAN).putShort(0, NativeConstants.AF_UNIX.toShort())
        abstractUnix[2] = 0
        abstractUnix[3] = 0x0A
        abstractUnix[4] = 0x0B
        assertEquals(
            ConnectResolution.Resolved(NetworkEndpoint("unix-abstract:0a0b", null)),
            SockaddrDecoder.decode(abstractUnix, ByteOrder.LITTLE_ENDIAN),
        )
    }

    @Test
    fun `rejects invalid sizes truncated addresses and unknown families`() {
        val tiny = assertIs<ConnectResolution.Failed>(SockaddrDecoder.decode(ByteArray(1)))
        assertEquals(ConnectResolution.Reason.INVALID_ARGUMENTS, tiny.reason)

        val truncatedV4 = ByteArray(8)
        ByteBuffer.wrap(truncatedV4).order(ByteOrder.LITTLE_ENDIAN).putShort(0, NativeConstants.AF_INET.toShort())
        val v4Fail = assertIs<ConnectResolution.Failed>(SockaddrDecoder.decode(truncatedV4, ByteOrder.LITTLE_ENDIAN))
        assertEquals(ConnectResolution.Reason.TRUNCATED, v4Fail.reason)

        val truncatedV6 = ByteArray(16)
        ByteBuffer.wrap(truncatedV6).order(ByteOrder.LITTLE_ENDIAN).putShort(0, NativeConstants.AF_INET6.toShort())
        val v6Fail = assertIs<ConnectResolution.Failed>(SockaddrDecoder.decode(truncatedV6, ByteOrder.LITTLE_ENDIAN))
        assertEquals(ConnectResolution.Reason.TRUNCATED, v6Fail.reason)

        val unknown = ByteArray(8)
        ByteBuffer.wrap(unknown).order(ByteOrder.LITTLE_ENDIAN).putShort(0, 999.toShort())
        val famFail = assertIs<ConnectResolution.Failed>(SockaddrDecoder.decode(unknown, ByteOrder.LITTLE_ENDIAN))
        assertEquals(ConnectResolution.Reason.UNSUPPORTED_FAMILY, famFail.reason)
    }

    @Test
    fun `NetworkEndpoint formats IPv4 IPv6 and portless endpoints`() {
        assertEquals("127.0.0.1:443", NetworkEndpoint("127.0.0.1", 443).toString())
        assertEquals("[::1]:8080", NetworkEndpoint("::1", 8080).toString())
        assertEquals("unix:/tmp/a", NetworkEndpoint("unix:/tmp/a", null).toString())
    }
}
