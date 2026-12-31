package dev.mazewall.sbob.schema

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Deterministic lowercase hexadecimal SHA-256 digest helpers used across SBoB manifests.
 */
public object Sha256 {
    private const val SHA256_HEX_LENGTH = 64
    private const val BYTE_MASK = 0xFF
    private const val NIBBLE_MASK = 0x0F
    private const val BITS_PER_NIBBLE = 4
    private val hexChars = "0123456789abcdef".toCharArray()

    /** Computes lowercase 64-character hex SHA-256 over raw bytes. */
    public fun hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return encodeHex(digest)
    }

    /** Computes lowercase 64-character hex SHA-256 over UTF-8 text. */
    public fun hexUtf8(text: String): String = hex(text.toByteArray(StandardCharsets.UTF_8))

    /** Returns true when [value] is exactly 64 lowercase hexadecimal characters. */
    public fun isValidHex(value: String): Boolean = value.length == SHA256_HEX_LENGTH && value.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }

    /** Encodes raw digest [bytes] as lowercase hexadecimal. */
    public fun encodeHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        for (index in bytes.indices) {
            val unsigned = bytes[index].toInt() and BYTE_MASK
            chars[index * 2] = hexChars[unsigned ushr BITS_PER_NIBBLE]
            chars[index * 2 + 1] = hexChars[unsigned and NIBBLE_MASK]
        }
        return String(chars)
    }
}
