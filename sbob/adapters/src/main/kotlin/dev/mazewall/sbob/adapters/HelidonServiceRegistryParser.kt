package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bounded, strict RFC 8259 parser for Helidon `META-INF/helidon/.../service-registry.json` files.
 */
internal object HelidonServiceRegistryParser {
    private const val MAX_DEPTH = 32
    private const val HEX_RADIX = 16
    private const val UNICODE_HEX_DIGITS = 4
    private const val MIN_UNESCAPED_CHAR = 0x20
    private const val LABEL = "Helidon service registry"

    fun parseDescriptors(
        raw: ByteArray,
        path: String,
    ): Set<String> {
        val text = AdapterEntrypointSupport.decodeStrictUtf8(raw, path, LABEL)
        val root = JsonCursor(text, path).parseRoot()
        val modules = root as? List<*> ?: fail(path, "expected top-level JSON array")
        val descriptors = sortedSetOf<String>()
        for (moduleEntry in modules) {
            val moduleObj = moduleEntry as? Map<*, *> ?: fail(path, "expected module entry object")
            val servicesRaw = moduleObj["services"] ?: continue
            val services = servicesRaw as? List<*> ?: fail(path, "expected 'services' array")
            collectServiceDescriptors(services, path, descriptors)
        }
        return descriptors
    }

    private fun collectServiceDescriptors(
        services: List<*>,
        path: String,
        out: MutableSet<String>,
    ) {
        for (serviceEntry in services) {
            val serviceObj = serviceEntry as? Map<*, *> ?: fail(path, "expected service entry object")
            val descriptorRaw = serviceObj["descriptor"] ?: continue
            val descriptor = descriptorRaw as? String ?: fail(path, "expected string 'descriptor' field")
            if (!AdapterEntrypointSupport.isValidJavaClassName(descriptor)) {
                fail(path, "invalid service descriptor class name '$descriptor'")
            }
            out.add(descriptor.replace('.', '/'))
        }
    }

    private fun fail(
        path: String,
        detail: String,
    ): Nothing =
        throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "Malformed $LABEL '$path': $detail",
        )

    private class JsonCursor(
        private val input: String,
        private val path: String,
    ) {
        private var pos = 0

        fun parseRoot(): Any? {
            skipWhitespace()
            val value = parseValue(depth = 0)
            skipWhitespace()
            if (pos != input.length) {
                fail(path, "unexpected trailing content at offset $pos")
            }
            return value
        }

        private fun parseValue(depth: Int): Any? {
            if (depth > MAX_DEPTH) {
                fail(path, "JSON nesting exceeds maximum depth $MAX_DEPTH")
            }
            skipWhitespace()
            if (pos >= input.length) {
                fail(path, "unexpected end of input")
            }
            return when (val ch = input[pos]) {
                '{' -> parseObject(depth + 1)
                '[' -> parseArray(depth + 1)
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> fail(path, "unexpected character '$ch' at offset $pos")
            }
        }

        private fun parseObject(depth: Int): Map<String, Any?> {
            pos++
            skipWhitespace()
            val out = LinkedHashMap<String, Any?>()
            if (consumeIf('}')) {
                return out
            }
            while (true) {
                skipWhitespace()
                if (pos >= input.length || input[pos] != '"') {
                    fail(path, "expected object key string at offset $pos")
                }
                val key = parseString()
                skipWhitespace()
                expect(':')
                if (out.containsKey(key)) {
                    fail(path, "duplicate object key '$key'")
                }
                out[key] = parseValue(depth)
                skipWhitespace()
                if (consumeIf('}')) {
                    return out
                }
                expect(',')
            }
        }

        private fun parseArray(depth: Int): List<Any?> {
            pos++
            skipWhitespace()
            val out = mutableListOf<Any?>()
            if (consumeIf(']')) {
                return out
            }
            while (true) {
                out.add(parseValue(depth))
                skipWhitespace()
                if (consumeIf(']')) {
                    return out
                }
                expect(',')
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < input.length) {
                val ch = input[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> sb.append(parseEscape())
                    ch.code < MIN_UNESCAPED_CHAR -> fail(path, "unescaped control character in string at offset ${pos - 1}")
                    else -> sb.append(ch)
                }
            }
            fail(path, "unterminated string literal")
        }

        private fun parseEscape(): Char {
            if (pos >= input.length) {
                fail(path, "unterminated escape sequence")
            }
            return when (val esc = input[pos++]) {
                '"', '\\', '/' -> esc
                'b' -> '\b'
                'f' -> '\u000C'
                'n' -> '\n'
                'r' -> '\r'
                't' -> '\t'
                'u' -> parseUnicodeEscape()
                else -> fail(path, "invalid escape '\\$esc' at offset ${pos - 1}")
            }
        }

        private fun parseUnicodeEscape(): Char {
            if (pos + UNICODE_HEX_DIGITS > input.length) {
                fail(path, "incomplete unicode escape at offset $pos")
            }
            val hex = input.substring(pos, pos + UNICODE_HEX_DIGITS)
            if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                fail(path, "invalid unicode escape '\\u$hex'")
            }
            val code = hex.toInt(HEX_RADIX)
            pos += UNICODE_HEX_DIGITS
            return code.toChar()
        }

        private fun parseLiteral(
            literal: String,
            value: Any?,
        ): Any? {
            if (!input.startsWith(literal, pos)) {
                fail(path, "invalid token at offset $pos")
            }
            pos += literal.length
            return value
        }

        private fun parseNumber(): Number {
            val start = pos
            val _ = consumeIf('-')
            if (pos >= input.length || !input[pos].isDigit()) {
                fail(path, "invalid number at offset $start")
            }
            if (input[pos] == '0') {
                pos++
            } else {
                val _ = consumeDigits()
            }
            if (consumeIf('.')) {
                if (consumeDigits() == 0) {
                    fail(path, "invalid fractional number at offset $start")
                }
            }
            if (consumeIf('e') || consumeIf('E')) {
                if (!consumeIf('+')) {
                    val _ = consumeIf('-')
                }
                if (consumeDigits() == 0) {
                    fail(path, "invalid exponent at offset $start")
                }
            }
            val token = input.substring(start, pos)
            return token.toDoubleOrNull() ?: fail(path, "invalid number '$token'")
        }

        private fun consumeDigits(): Int {
            val start = pos
            while (pos < input.length && input[pos] in '0'..'9') {
                pos++
            }
            return pos - start
        }

        private fun skipWhitespace() {
            while (pos < input.length) {
                when (input[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        private fun consumeIf(expected: Char): Boolean {
            if (pos < input.length && input[pos] == expected) {
                pos++
                return true
            }
            return false
        }

        private fun expect(expected: Char) {
            if (!consumeIf(expected)) {
                fail(path, "expected '$expected' at offset $pos")
            }
        }
    }
}
