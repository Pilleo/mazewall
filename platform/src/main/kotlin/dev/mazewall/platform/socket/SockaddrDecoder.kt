package dev.mazewall.platform.socket

import dev.mazewall.ffi.SocketFamily
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.HexFormat

/** Heap-only Linux UAPI sockaddr codec; numeric formatting never resolves a hostname. */
@MazewallInternal
public object SockaddrDecoder {
    public const val MAX_BYTES: Int = 128
    private const val INET_BYTES = 16
    private const val INET6_BYTES = 28
    private const val UNIX_BYTES = 110
    private const val IPV6_ADDRESS_OFFSET = 8
    private const val IPV6_SCOPE_OFFSET = 24
    private const val IPV4_ADDRESS_OFFSET = 4
    private const val IPV4_ADDRESS_END = 8
    private const val FAMILY_BYTES = 2
    private const val FAMILY_MASK = 0xffff
    private const val BYTE_MASK = 0xff

    public fun decode(
        bytes: ByteArray,
        order: ByteOrder = ByteOrder.nativeOrder(),
    ): ConnectResolution {
        if (bytes.size !in FAMILY_BYTES..MAX_BYTES) {
            return failed(ConnectResolution.Reason.INVALID_ARGUMENTS, "invalid sockaddr size")
        }
        val buffer = ByteBuffer.wrap(bytes).order(order)
        val family = buffer.short.toInt() and FAMILY_MASK
        return when (val parsed = SocketFamily.fromRaw(family)) {
            SocketFamily.Unspec -> ConnectResolution.NotApplicable
            SocketFamily.Inet ->
                if (bytes.size < INET_BYTES) {
                    truncated()
                } else {
                    endpoint(
                        InetAddress.getByAddress(bytes.copyOfRange(IPV4_ADDRESS_OFFSET, IPV4_ADDRESS_END)).hostAddress,
                        port(bytes),
                    )
                }
            SocketFamily.Inet6 ->
                if (bytes.size < INET6_BYTES) {
                    truncated()
                } else {
                    val host = InetAddress.getByAddress(bytes.copyOfRange(IPV6_ADDRESS_OFFSET, IPV6_SCOPE_OFFSET)).hostAddress
                    val scope = buffer.getInt(IPV6_SCOPE_OFFSET)
                    endpoint(if (scope == 0) host else "$host%${Integer.toUnsignedString(scope)}", port(bytes))
                }
            SocketFamily.Unix -> unix(bytes)
            SocketFamily.Netlink -> endpoint("netlink:", null)
            is SocketFamily.Unknown ->
                failed(
                    ConnectResolution.Reason.UNSUPPORTED_FAMILY,
                    "unsupported CONNECT address family ${parsed.rawFamily}",
                )
        }
    }

    private fun unix(bytes: ByteArray): ConnectResolution {
        if (bytes.size == FAMILY_BYTES) {
            return endpoint("unix-abstract:", null)
        }
        if (bytes.size !in (FAMILY_BYTES + 1)..UNIX_BYTES) {
            return failed(ConnectResolution.Reason.INVALID_ARGUMENTS, "invalid Unix socket address size")
        }
        val sunPath = bytes.copyOfRange(FAMILY_BYTES, bytes.size)
        return if (sunPath[0] == 0.toByte()) {
            decodeAbstractUnix(sunPath)
        } else {
            decodeFilesystemUnix(sunPath)
        }
    }

    private fun decodeAbstractUnix(sunPath: ByteArray): ConnectResolution {
        val hex = HexFormat.of().formatHex(sunPath, 1, sunPath.size)
        return endpoint("unix-abstract:$hex", null)
    }

    private fun decodeFilesystemUnix(sunPath: ByteArray): ConnectResolution {
        val terminatorIndex = sunPath.indexOf(0)
        val rawUtf8 = if (terminatorIndex >= 0) sunPath.copyOf(terminatorIndex) else sunPath
        return try {
            endpoint("unix:${StrictUtf8.decode(rawUtf8)}", null)
        } catch (_: java.nio.charset.CharacterCodingException) {
            failed(ConnectResolution.Reason.INVALID_ARGUMENTS, "Unix socket pathname is not valid UTF-8")
        }
    }

    private fun port(bytes: ByteArray): Int {
        val hi = (bytes[FAMILY_BYTES].toInt() and BYTE_MASK) shl Byte.SIZE_BITS
        val lo = bytes[FAMILY_BYTES + 1].toInt() and BYTE_MASK
        return hi or lo
    }

    private fun endpoint(
        host: String,
        port: Int?,
    ): ConnectResolution = ConnectResolution.Resolved(NetworkEndpoint(host, port))

    private fun truncated(): ConnectResolution = failed(ConnectResolution.Reason.TRUNCATED, "truncated CONNECT socket address")

    private fun failed(
        reason: ConnectResolution.Reason,
        detail: String,
    ): ConnectResolution = ConnectResolution.Failed(reason, detail)
}
