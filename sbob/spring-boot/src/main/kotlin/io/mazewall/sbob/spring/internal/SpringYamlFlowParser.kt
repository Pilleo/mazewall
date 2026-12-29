package io.mazewall.sbob.spring.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Flow-node parser and shared scalar/merge helpers for [SpringYamlLoggingParser].
 */
internal class SpringYamlFlowParser(
    private val input: String,
    private val sourcePath: String,
    private val aliasResolver: (String) -> Any?,
    private val anchorStarter: (String) -> Unit,
    private val anchorRecorder: (String, Any?) -> Unit,
) {
    private var pos = 0

    fun isAtEnd(): Boolean = pos >= input.length

    fun skipWhitespace() {
        while (pos < input.length && input[pos].isWhitespace()) {
            pos++
        }
    }

    fun parseValue(depth: Int): Any? {
        if (depth > MAX_WALK_DEPTH) {
            failYaml(sourcePath, "flow nesting depth exceeds $MAX_WALK_DEPTH")
        }
        skipWhitespace()
        if (isAtEnd()) {
            return null
        }
        return when (input[pos]) {
            '{' -> parseFlowMap(depth + 1)
            '[' -> parseFlowSeq(depth + 1)
            '&' -> parseAnchoredValue(depth)
            '*' -> {
                pos++
                aliasResolver(readToken(flowValueStopChars))
            }
            '"' -> readDoubleQuoted()
            '\'' -> readSingleQuoted()
            else -> {
                val raw = readToken(flowValueStopChars)
                if (raw.contains(": ") || raw.endsWith(':')) {
                    failYaml(sourcePath, "unexpected ':' in plain flow scalar '$raw'")
                }
                plainScalarOrNull(raw)
            }
        }
    }

    private fun parseAnchoredValue(depth: Int): Any? {
        pos++ // '&'
        val start = pos
        while (pos < input.length && !input[pos].isWhitespace() && input[pos] !in flowValueStopChars) {
            pos++
        }
        val name = input.substring(start, pos)
        anchorStarter(name)
        val parsed = parseValue(depth)
        anchorRecorder(name, parsed)
        return parsed
    }

    private fun parseFlowMap(depth: Int): Map<String, Any?> {
        pos++ // '{'
        val map = LinkedHashMap<String, Any?>()
        while (!isAtEnd()) {
            skipWhitespace()
            if (pos < input.length && input[pos] == '}') {
                pos++
                return map
            }
            parseFlowMapEntry(map, depth)
            skipWhitespace()
            if (!consumeSeparator('}')) {
                return map
            }
        }
        failYaml(sourcePath, "unterminated flow mapping")
    }

    private fun parseFlowMapEntry(
        map: MutableMap<String, Any?>,
        depth: Int,
    ) {
        val key = parseFlowKey()
        skipWhitespace()
        if (isAtEnd() || input[pos] != ':') {
            failYaml(sourcePath, "expected ':' after flow key '$key'")
        }
        pos++
        val value = parseValue(depth)
        if (key == "<<") {
            applyMerge(map, value, sourcePath)
        } else {
            if (key in map) {
                failYaml(sourcePath, "duplicate flow key '$key'")
            }
            map[key] = value
        }
    }

    private fun parseFlowKey(): String =
        when (input[pos]) {
            '"' -> readDoubleQuoted()
            '\'' -> readSingleQuoted()
            else -> readToken(flowKeyStopChars)
        }

    private fun parseFlowSeq(depth: Int): List<Any?> {
        pos++ // '['
        val items = mutableListOf<Any?>()
        while (!isAtEnd()) {
            skipWhitespace()
            if (pos < input.length && input[pos] == ']') {
                pos++
                return items
            }
            items.add(parseValue(depth))
            skipWhitespace()
            if (!consumeSeparator(']')) {
                return items
            }
        }
        failYaml(sourcePath, "unterminated flow sequence")
    }

    private fun consumeSeparator(closing: Char): Boolean {
        if (isAtEnd()) {
            failYaml(sourcePath, "expected '$closing' or ','")
        }
        return when (input[pos]) {
            ',' -> {
                pos++
                true
            }
            closing -> {
                pos++
                false
            }
            else -> failYaml(sourcePath, "unexpected character '${input[pos]}' in flow node")
        }
    }

    private fun readDoubleQuoted(): String {
        pos++ // '"'
        val out = StringBuilder()
        while (pos < input.length) {
            val ch = input[pos++]
            if (ch == '"') {
                return out.toString()
            }
            if (ch == '\\') {
                out.append(readEscapeSequence())
            } else {
                out.append(ch)
            }
        }
        failYaml(sourcePath, "unterminated double-quoted scalar")
    }

    private fun readEscapeSequence(): Char {
        if (pos >= input.length) {
            failYaml(sourcePath, "unterminated escape sequence")
        }
        return when (val esc = input[pos++]) {
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'f' -> '\u000C'
            '0' -> '\u0000'
            '\\', '"', '/' -> esc
            'u' -> readUnicodeEscape()
            else -> esc
        }
    }

    private fun readUnicodeEscape(): Char {
        if (pos + UNICODE_HEX_LENGTH > input.length) {
            failYaml(sourcePath, "truncated unicode escape")
        }
        val hex = input.substring(pos, pos + UNICODE_HEX_LENGTH)
        pos += UNICODE_HEX_LENGTH
        val code = hex.toIntOrNull(HEX_RADIX) ?: failYaml(sourcePath, "invalid unicode escape '\\u$hex'")
        return code.toChar()
    }

    private fun readSingleQuoted(): String {
        pos++ // '\''
        val out = StringBuilder()
        while (pos < input.length) {
            val ch = input[pos++]
            if (ch == '\'') {
                if (pos < input.length && input[pos] == '\'') {
                    pos++
                    out.append('\'')
                } else {
                    return out.toString()
                }
            } else {
                out.append(ch)
            }
        }
        failYaml(sourcePath, "unterminated single-quoted scalar")
    }

    private fun readToken(stopChars: Set<Char>): String {
        val start = pos
        while (pos < input.length && input[pos] !in stopChars) {
            pos++
        }
        return input.substring(start, pos).trim()
    }

    companion object {
        const val MAX_WALK_DEPTH = 32
        private const val UNICODE_HEX_LENGTH = 4
        private const val HEX_RADIX = 16
        private val flowValueStopChars = setOf(',', '}', ']')
        private val flowKeyStopChars = setOf(':')

        fun failYaml(
            sourcePath: String,
            message: String,
        ): Nothing =
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Malformed Spring logging YAML '$sourcePath': $message",
            )

        fun applyMerge(
            target: MutableMap<String, Any?>,
            value: Any?,
            sourcePath: String,
        ) {
            when (value) {
                is Map<*, *> -> value.forEach { (k, v) -> k?.let { target.putIfAbsent(it.toString(), v) } }
                is List<*> -> value.forEach { item -> if (item is Map<*, *>) applyMerge(target, item, sourcePath) }
                else -> failYaml(sourcePath, "merge key '<<' must reference a mapping or sequence of mappings")
            }
        }

        fun plainScalarOrNull(token: String): String? = if (token.isEmpty() || token == "~" || token.equals("null", ignoreCase = true)) null else token

        fun unquoteKeyOrScalar(
            raw: String,
            sourcePath: String,
        ): String? =
            if (raw.startsWith('"') || raw.startsWith('\'')) {
                val parser =
                    SpringYamlFlowParser(
                        input = raw,
                        sourcePath = sourcePath,
                        aliasResolver = { failYaml(sourcePath, "unexpected alias") },
                        anchorStarter = { failYaml(sourcePath, "unexpected anchor") },
                        anchorRecorder = { _, _ -> failYaml(sourcePath, "unexpected anchor") },
                    )
                val result = parser.parseValue(0)?.toString().orEmpty()
                parser.skipWhitespace()
                if (!parser.isAtEnd()) {
                    failYaml(sourcePath, "trailing content after quoted scalar")
                }
                result
            } else {
                plainScalarOrNull(raw)
            }
    }
}
