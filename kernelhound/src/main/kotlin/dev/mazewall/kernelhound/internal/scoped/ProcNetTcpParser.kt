package dev.mazewall.kernelhound.internal.scoped

import java.nio.file.Files
import java.nio.file.Path

/**
 * Parses Linux `/proc/net/tcp` and `/proc/net/tcp6` socket tables into normalized
 * `localIp:localPort->remoteIp:remotePort` tuple-to-inode maps.
 */
internal object ProcNetTcpParser {
    private const val MIN_PROC_TCP_COLUMNS = 10
    private const val HEX_RADIX = 16
    private const val IPV4_HEX_LEN = 8
    private const val IPV6_HEX_LEN = 32
    private const val IPV6_BYTE_LEN = 16
    private const val IPV6_WORD_COUNT = 4
    private const val IPV6_WORD_HEX_LEN = 8
    private const val IPV6_WORD_BYTES = 4
    private const val IPV4_MAPPED_HEX_START = 24
    private const val BYTE_MASK = 0xFFL
    private const val SHIFT_BYTE_1 = 8
    private const val SHIFT_BYTE_2 = 16
    private const val SHIFT_BYTE_3 = 24
    private const val HEX_PAIR_LEN = 2
    private const val HEX_OFF_2 = 2
    private const val HEX_OFF_4 = 4
    private const val HEX_OFF_6 = 6
    private const val HEX_OFF_8 = 8
    private val WHITESPACE = Regex("\\s+")

    internal fun parseAll(): Map<String, Long> {
        val map = HashMap<String, Long>()
        readLinesQuietly("/proc/net/tcp")?.let { map.putAll(parseLines(it, isV6 = false)) }
        readLinesQuietly("/proc/net/tcp6")?.let { map.putAll(parseLines(it, isV6 = true)) }
        return map
    }

    internal fun parseLines(
        lines: List<String>,
        isV6: Boolean,
    ): Map<String, Long> {
        val result = HashMap<String, Long>()
        for (index in 1 until lines.size) {
            parseLine(lines[index], isV6)?.let { (tuple, inode) ->
                result[tuple] = inode
            }
        }
        return result
    }

    internal fun formatTuple(
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int,
    ): String = "${normalizeIpHost(localIp)}:$localPort->${normalizeIpHost(remoteIp)}:$remotePort"

    private fun parseLine(
        line: String,
        isV6: Boolean,
    ): Pair<String, Long>? {
        val parts = line.trim().split(WHITESPACE)
        val localParts = parts.getOrNull(1)?.split(':')
        val remoteParts = parts.getOrNull(2)?.split(':')
        val valid = parts.size >= MIN_PROC_TCP_COLUMNS && localParts?.size == 2 && remoteParts?.size == 2
        if (!valid) return null
        val localIp = decodeHexIp(localParts[0], isV6)
        val remoteIp = decodeHexIp(remoteParts[0], isV6)
        val localPort = localParts[1].toIntOrNull(HEX_RADIX)
        val remotePort = remoteParts[1].toIntOrNull(HEX_RADIX)
        val inode = parts[MIN_PROC_TCP_COLUMNS - 1].toLongOrNull()
        return if (localIp != null && remoteIp != null && localPort != null && remotePort != null && inode != null && inode > 0L) {
            formatTuple(localIp, localPort, remoteIp, remotePort) to inode
        } else {
            null
        }
    }

    private fun readLinesQuietly(path: String): List<String>? =
        try {
            Files.readAllLines(Path.of(path))
        } catch (_: java.io.IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

    private fun decodeHexIp(
        hex: String,
        isV6: Boolean,
    ): String? =
        if (!isV6 && hex.length == IPV4_HEX_LEN) {
            decodeIpv4Hex(hex)
        } else if (isV6 && hex.length == IPV6_HEX_LEN) {
            decodeIpv6Hex(hex)
        } else {
            null
        }

    private fun decodeIpv4Hex(hex: String): String? {
        val v = hex.toLongOrNull(HEX_RADIX) ?: return null
        return "${v and BYTE_MASK}.${(v shr SHIFT_BYTE_1) and BYTE_MASK}.${(v shr SHIFT_BYTE_2) and BYTE_MASK}.${(v shr SHIFT_BYTE_3) and BYTE_MASK}"
    }

    private fun decodeIpv6Hex(hex: String): String? {
        val upper = hex.uppercase(java.util.Locale.ROOT)
        return when {
            upper.startsWith("0000000000000000FFFF0000") -> decodeIpv4Hex(hex.substring(IPV4_MAPPED_HEX_START))
            upper == "00000000000000000000000001000000" -> "::1"
            else -> decodeFullIpv6Bytes(hex)
        }
    }

    private fun decodeFullIpv6Bytes(hex: String): String? {
        val bytes = ByteArray(IPV6_BYTE_LEN)
        for (wordIdx in 0 until IPV6_WORD_COUNT) {
            val word = hex.substring(wordIdx * IPV6_WORD_HEX_LEN, wordIdx * IPV6_WORD_HEX_LEN + IPV6_WORD_HEX_LEN)
            val parsed = parseWordLittleEndian(word) ?: return null
            System.arraycopy(parsed, 0, bytes, wordIdx * IPV6_WORD_BYTES, IPV6_WORD_BYTES)
        }
        return try {
            java.net.InetAddress
                .getByAddress(bytes)
                .hostAddress
        } catch (_: java.net.UnknownHostException) {
            null
        }
    }

    private fun parseWordLittleEndian(word: String): ByteArray? {
        val b0 = word.substring(HEX_OFF_6, HEX_OFF_8).toIntOrNull(HEX_RADIX)
        val b1 = word.substring(HEX_OFF_4, HEX_OFF_6).toIntOrNull(HEX_RADIX)
        val b2 = word.substring(HEX_OFF_2, HEX_OFF_4).toIntOrNull(HEX_RADIX)
        val b3 = word.substring(0, HEX_PAIR_LEN).toIntOrNull(HEX_RADIX)
        return if (b0 != null && b1 != null && b2 != null && b3 != null) {
            byteArrayOf(b0.toByte(), b1.toByte(), b2.toByte(), b3.toByte())
        } else {
            null
        }
    }
}
