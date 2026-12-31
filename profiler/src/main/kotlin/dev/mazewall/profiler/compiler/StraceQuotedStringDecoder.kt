package dev.mazewall.profiler.compiler

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction

/** Decodes quoted `strace` pathname operands using the host filesystem charset. */
internal object StraceQuotedStringDecoder {
    private const val HEX_RADIX = 16
    private const val OCTAL_RADIX = 8
    private const val ASCII_BELL = 0x07
    private const val ASCII_BACKSPACE = 0x08
    private const val ASCII_TAB = 0x09
    private const val ASCII_NEWLINE = 0x0a
    private const val ASCII_VERTICAL_TAB = 0x0b
    private const val ASCII_FORM_FEED = 0x0c
    private const val ASCII_CARRIAGE_RETURN = 0x0d
    private val escapedByteValues = mapOf(
        '\\' to '\\'.code,
        '"' to '"'.code,
        'a' to ASCII_BELL,
        'b' to ASCII_BACKSPACE,
        't' to ASCII_TAB,
        'n' to ASCII_NEWLINE,
        'v' to ASCII_VERTICAL_TAB,
        'f' to ASCII_FORM_FEED,
        'r' to ASCII_CARRIAGE_RETURN,
    )

    private val fileSystemCharset: Charset
        get() = System
            .getProperty("sun.jnu.encoding")
            ?.takeIf(String::isNotBlank)
            ?.let { name ->
                try {
                    Charset.forName(name)
                } catch (_: IllegalArgumentException) {
                    null
                }
            }
            ?: Charsets.UTF_8

    sealed interface DecodedPath {
        data class Complete(
            val value: String,
        ) : DecodedPath

        data class Incomplete(
            val detail: String,
        ) : DecodedPath
    }

    fun decodeQuoted(raw: String): DecodedPath? {
        val text = raw.trim()
        if (text.length < 2 || text.first() != '"') return null
        val bytes = ByteArrayOutputStream()
        val literal = StringBuilder()
        var index = 1
        var outcome: DecodedPath? = null
        while (index < text.length && outcome == null) {
            val char = text[index++]
            when {
                char == '"' -> outcome = finishQuoted(text, index, literal, bytes)
                char != '\\' || index >= text.length -> literal.append(char)
                !flushLiteral(literal, bytes) -> outcome = DecodedPath.Incomplete("pathname is not encodable as ${fileSystemCharset.name()}")
                else -> index = decodeEscape(text, index, bytes)
            }
        }
        return outcome ?: DecodedPath.Incomplete("strace did not terminate the quoted pathname")
    }

    private fun finishQuoted(
        text: String,
        index: Int,
        literal: StringBuilder,
        bytes: ByteArrayOutputStream,
    ): DecodedPath {
        val suffix = text.substring(index).trim()
        if (suffix.isNotEmpty()) {
            return DecodedPath.Incomplete(
                if (suffix.startsWith("...")) "strace truncated the quoted pathname" else "unexpected text after quoted pathname: $suffix",
            )
        }
        if (!flushLiteral(literal, bytes)) return DecodedPath.Incomplete("pathname is not encodable as ${fileSystemCharset.name()}")
        return try {
            val decoded = fileSystemCharset
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes.toByteArray()))
            DecodedPath.Complete(decoded.toString())
        } catch (_: CharacterCodingException) {
            DecodedPath.Incomplete("pathname contains undecodable ${fileSystemCharset.name()} bytes")
        }
    }

    private fun decodeEscape(
        text: String,
        escapeIndex: Int,
        bytes: ByteArrayOutputStream,
    ): Int {
        val escape = text[escapeIndex]
        escapedByteValues[escape]?.let {
            bytes.write(it)
            return escapeIndex + 1
        }
        var next = escapeIndex + 1
        when {
            escape == 'x' -> {
                val digits = text.substring(next, (next + 2).coerceAtMost(text.length)).takeWhile { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
                bytes.write(if (digits.isEmpty()) 'x'.code else digits.toInt(HEX_RADIX))
                next += digits.length
            }
            escape in '0'..'7' -> {
                val tail = text.substring(next, (next + 2).coerceAtMost(text.length)).takeWhile { it in '0'..'7' }
                bytes.write((escape + tail).toInt(OCTAL_RADIX))
                next += tail.length
            }
            else -> bytes.write(escape.code)
        }
        return next
    }

    private fun flushLiteral(
        literal: StringBuilder,
        output: ByteArrayOutputStream,
    ): Boolean {
        if (literal.isEmpty()) return true
        return try {
            val encoded = fileSystemCharset
                .newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(literal))
            output.write(encoded.toByteArray())
            literal.setLength(0)
            true
        } catch (_: CharacterCodingException) {
            false
        }
    }

    private fun ByteBuffer.toByteArray(): ByteArray = ByteArray(remaining()).also(::get)
}
