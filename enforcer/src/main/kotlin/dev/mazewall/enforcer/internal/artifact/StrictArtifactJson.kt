package dev.mazewall.enforcer.internal.artifact

private const val MAX_JSON_DEPTH = 32
private const val MAX_DOCUMENT_CHARS = 2_097_152
private const val MAX_NODES = 32_768
private const val MAX_STRING_CHARS = 16_384
private const val MAX_INT_DIGITS = 11
private const val MAX_ERROR_TOKEN_CHARS = 64
private const val CONTROL_CHAR_LIMIT = 0x20
private const val HEX_DIGITS = "0123456789abcdef"
private const val UNICODE_ESCAPE_LENGTH = 4
private const val HEX_SHIFT_THREE_NIBBLES = 12
private const val HEX_SHIFT_TWO_NIBBLES = 8
private const val HEX_SHIFT_ONE_NIBBLE = 4
private const val HEX_NIBBLE_MASK = 0x0f
private const val HEX_LETTER_OFFSET = 10
private const val SHORT_ESCAPE_FORM_FEED = '\u000C'
private const val LITERAL_TRUE = "true"
private const val LITERAL_FALSE = "false"
private const val LITERAL_NULL = "null"

/** Zero-dependency strict canonical JSON AST used for security policy and operation artifacts. */
internal sealed interface ArtifactJson {
    fun toJson(): String = buildString { writeJson(this@ArtifactJson, this) }

    public class Obj(
        entries: Map<String, ArtifactJson>,
    ) : ArtifactJson {
        public val entries: Map<String, ArtifactJson> =
            java.util.Collections.unmodifiableMap(LinkedHashMap(entries))

        val keys: Set<String> get() = entries.keys

        operator fun get(key: String): ArtifactJson? = entries[key]

        fun getValue(key: String): ArtifactJson = entries.getValue(key)

        operator fun contains(key: String): Boolean = key in entries

        override fun equals(other: Any?): Boolean = other is Obj && entries == other.entries

        override fun hashCode(): Int = entries.hashCode()

        override fun toString(): String = "Obj(entries=$entries)"
    }

    data class Arr(
        val items: List<ArtifactJson>,
    ) : ArtifactJson

    data class Str(
        val value: String,
    ) : ArtifactJson

    data class Num(
        val value: Int,
    ) : ArtifactJson

    data class Bool(
        val value: Boolean,
    ) : ArtifactJson

    data object Null : ArtifactJson
}

internal class ArtifactJsonObjectBuilder {
    private val entries = LinkedHashMap<String, ArtifactJson>()

    fun put(
        key: String,
        value: ArtifactJson,
    ) {
        require(key !in entries) { "Duplicate field in artifact JSON builder: $key" }
        entries[key] = value
    }

    fun put(
        key: String,
        value: String,
    ) = put(key, ArtifactJson.Str(value))

    fun put(
        key: String,
        value: Int,
    ) = put(key, ArtifactJson.Num(value))

    fun put(
        key: String,
        value: Boolean,
    ) = put(key, ArtifactJson.Bool(value))

    fun build(): ArtifactJson.Obj = ArtifactJson.Obj(java.util.Collections.unmodifiableMap(LinkedHashMap(entries)))
}

internal fun buildArtifactJsonObject(block: ArtifactJsonObjectBuilder.() -> Unit): ArtifactJson.Obj = ArtifactJsonObjectBuilder().apply(block).build()

/** Artifacts accept canonical JSON token spelling with optional RFC 8259 formatting whitespace. */
internal object StrictArtifactJson {
    fun parse(document: String): ArtifactJson.Obj = StrictJsonParser(document).parseRootObject()
}

internal fun ArtifactJson.Obj.fields(vararg names: String): ArtifactJson.Obj = also { require(keys == names.toSet()) { "Artifact fields differ from required schema: $keys" } }

internal fun ArtifactJson.Obj.fields(
    required: Set<String>,
    optional: Set<String> = emptySet(),
): ArtifactJson.Obj =
    also { obj ->
        require(obj.keys.containsAll(required) && (obj.keys - required).all { key -> key in optional }) {
            "Artifact fields differ from allowed schema: ${obj.keys}"
        }
    }

internal fun ArtifactJson.objectValue(): ArtifactJson.Obj = this as? ArtifactJson.Obj ?: throw IllegalArgumentException("Expected artifact object")

internal fun ArtifactJson.arrayValue(): List<ArtifactJson> = (this as? ArtifactJson.Arr)?.items ?: throw IllegalArgumentException("Expected artifact array")

internal fun ArtifactJson.stringValue(): String = (this as? ArtifactJson.Str)?.value ?: throw IllegalArgumentException("Expected artifact string")

internal fun ArtifactJson.intValue(): Int = (this as? ArtifactJson.Num)?.value ?: throw IllegalArgumentException("Expected artifact integer")

internal fun ArtifactJson.booleanValue(): Boolean = (this as? ArtifactJson.Bool)?.value ?: throw IllegalArgumentException("Expected artifact boolean")

private fun writeJson(
    element: ArtifactJson,
    out: StringBuilder,
) {
    when (element) {
        is ArtifactJson.Obj -> writeObject(element, out)
        is ArtifactJson.Arr -> writeArray(element, out)
        is ArtifactJson.Str -> writeCanonicalString(element.value, out)
        is ArtifactJson.Num -> out.append(element.value)
        is ArtifactJson.Bool -> out.append(if (element.value) LITERAL_TRUE else LITERAL_FALSE)
        ArtifactJson.Null -> out.append(LITERAL_NULL)
    }
}

private fun writeObject(
    obj: ArtifactJson.Obj,
    out: StringBuilder,
) {
    out.append('{')
    var first = true
    for ((key, value) in obj.entries) {
        if (!first) out.append(',')
        first = false
        writeCanonicalString(key, out)
        out.append(':')
        writeJson(value, out)
    }
    out.append('}')
}

private fun writeArray(
    arr: ArtifactJson.Arr,
    out: StringBuilder,
) {
    out.append('[')
    arr.items.forEachIndexed { index, item ->
        if (index > 0) out.append(',')
        writeJson(item, out)
    }
    out.append(']')
}

private fun writeCanonicalString(
    value: String,
    out: StringBuilder,
) {
    out.append('"')
    var index = 0
    while (index < value.length) {
        val ch = value[index]
        when {
            ch.isHighSurrogate() -> {
                require(index + 1 < value.length && value[index + 1].isLowSurrogate()) {
                    "Unpaired high surrogate in artifact string"
                }
                out.append(ch).append(value[index + 1])
                index += 2
            }
            ch.isLowSurrogate() -> throw IllegalArgumentException("Unpaired low surrogate in artifact string")
            else -> {
                writeCanonicalBmpChar(ch, out)
                index += 1
            }
        }
    }
    out.append('"')
}

private fun writeCanonicalBmpChar(
    ch: Char,
    out: StringBuilder,
) {
    when (ch) {
        '"' -> out.append("\\\"")
        '\\' -> out.append("\\\\")
        '\b' -> out.append("\\b")
        SHORT_ESCAPE_FORM_FEED -> out.append("\\f")
        '\n' -> out.append("\\n")
        '\r' -> out.append("\\r")
        '\t' -> out.append("\\t")
        else -> {
            if (ch.code < CONTROL_CHAR_LIMIT) {
                appendLowercaseUnicodeEscape(ch.code, out)
            } else {
                out.append(ch)
            }
        }
    }
}

private fun appendLowercaseUnicodeEscape(
    code: Int,
    out: StringBuilder,
) {
    out.append("\\u")
    out.append(HEX_DIGITS[(code ushr HEX_SHIFT_THREE_NIBBLES) and HEX_NIBBLE_MASK])
    out.append(HEX_DIGITS[(code ushr HEX_SHIFT_TWO_NIBBLES) and HEX_NIBBLE_MASK])
    out.append(HEX_DIGITS[(code ushr HEX_SHIFT_ONE_NIBBLE) and HEX_NIBBLE_MASK])
    out.append(HEX_DIGITS[code and HEX_NIBBLE_MASK])
}

private class StrictJsonParser(
    private val input: String,
) {
    private var pos = 0
    private var nodeCount = 0

    fun parseRootObject(): ArtifactJson.Obj {
        require(input.length <= MAX_DOCUMENT_CHARS) { "Artifact JSON exceeds maximum length of $MAX_DOCUMENT_CHARS characters" }
        skipWhitespace()
        val value = parseValue(depth = 1)
        skipWhitespace()
        require(pos == input.length) { "Trailing content after artifact JSON root" }
        return value as? ArtifactJson.Obj ?: throw IllegalArgumentException("Artifact root must be an object")
    }

    private fun parseValue(depth: Int): ArtifactJson {
        nodeCount += 1
        require(nodeCount <= MAX_NODES) { "Artifact JSON exceeds maximum node count of $MAX_NODES" }
        require(depth <= MAX_JSON_DEPTH) { "Artifact JSON exceeds maximum nesting depth" }
        require(pos < input.length) { "Unexpected end of artifact JSON" }
        val ch = input[pos]
        return when {
            ch == '{' -> parseObject(depth)
            ch == '[' -> parseArray(depth)
            ch == '"' -> ArtifactJson.Str(parseString())
            ch == 't' -> parseLiteral(LITERAL_TRUE, ArtifactJson.Bool(true))
            ch == 'f' -> parseLiteral(LITERAL_FALSE, ArtifactJson.Bool(false))
            ch == 'n' -> parseLiteral(LITERAL_NULL, ArtifactJson.Null)
            ch == '-' || ch in '0'..'9' -> ArtifactJson.Num(parseInt())
            else -> throw IllegalArgumentException("Unexpected token in artifact JSON at index $pos")
        }
    }

    private fun parseObject(depth: Int): ArtifactJson.Obj {
        expect('{')
        skipWhitespace()
        val entries = LinkedHashMap<String, ArtifactJson>()
        if (peek() == '}') {
            pos += 1
            return ArtifactJson.Obj(java.util.Collections.emptyMap())
        }
        while (true) {
            skipWhitespace()
            require(peek() == '"') { "Expected object field name string at index $pos" }
            val key = parseString()
            require(key !in entries) { "Duplicate field in artifact JSON: ${truncateToken(key)}" }
            skipWhitespace()
            expect(':')
            skipWhitespace()
            entries[key] = parseValue(depth + 1)
            skipWhitespace()
            val next = peek() ?: throw IllegalArgumentException("Unterminated artifact JSON object")
            if (next == '}') {
                pos += 1
                return ArtifactJson.Obj(java.util.Collections.unmodifiableMap(entries))
            }
            require(next == ',') { "Expected ',' or '}' in artifact JSON object at index $pos" }
            pos += 1
        }
    }

    private fun parseArray(depth: Int): ArtifactJson.Arr {
        expect('[')
        skipWhitespace()
        val items = ArrayList<ArtifactJson>()
        if (peek() == ']') {
            pos += 1
            return ArtifactJson.Arr(java.util.Collections.emptyList())
        }
        while (true) {
            skipWhitespace()
            items.add(parseValue(depth + 1))
            skipWhitespace()
            val next = peek() ?: throw IllegalArgumentException("Unterminated artifact JSON array")
            if (next == ']') {
                pos += 1
                return ArtifactJson.Arr(java.util.Collections.unmodifiableList(items))
            }
            require(next == ',') { "Expected ',' or ']' in artifact JSON array at index $pos" }
            pos += 1
        }
    }

    private fun parseString(): String {
        expect('"')
        val out = StringBuilder()
        while (pos < input.length) {
            val ch = input[pos]
            if (ch == '"') {
                pos += 1
                return out.toString()
            }
            if (ch == '\\') {
                pos += 1
                out.append(parseEscape())
            } else {
                appendUnescapedChar(ch, out)
            }
            require(out.length <= MAX_STRING_CHARS) { "Artifact JSON string exceeds maximum length of $MAX_STRING_CHARS characters" }
        }
        throw IllegalArgumentException("Unterminated artifact JSON string")
    }

    private fun appendUnescapedChar(
        ch: Char,
        out: StringBuilder,
    ) {
        require(ch.code >= CONTROL_CHAR_LIMIT) { "Unescaped control character in artifact JSON string" }
        if (ch.isHighSurrogate()) {
            require(pos + 1 < input.length && input[pos + 1].isLowSurrogate()) {
                "Unpaired high surrogate in artifact JSON string"
            }
            out.append(ch).append(input[pos + 1])
            pos += 2
            return
        }
        require(!ch.isLowSurrogate()) { "Unpaired low surrogate in artifact JSON string" }
        out.append(ch)
        pos += 1
    }

    private fun parseEscape(): Char {
        require(pos < input.length) { "Truncated escape sequence in artifact JSON string" }
        val esc = input[pos]
        pos += 1
        return when (esc) {
            '"' -> '"'
            '\\' -> '\\'
            'b' -> '\b'
            'f' -> SHORT_ESCAPE_FORM_FEED
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> parseUnicodeControlEscape()
            else -> throw IllegalArgumentException("Noncanonical or invalid escape sequence in artifact JSON string")
        }
    }

    private fun parseUnicodeControlEscape(): Char {
        require(pos + UNICODE_ESCAPE_LENGTH <= input.length) { "Truncated unicode escape in artifact JSON string" }
        var code = 0
        repeat(UNICODE_ESCAPE_LENGTH) {
            val digit = input[pos]
            pos += 1
            val value = parseLowercaseHexDigit(digit)
            code = (code shl HEX_SHIFT_ONE_NIBBLE) or value
        }
        require(code in 1 until CONTROL_CHAR_LIMIT) { "Noncanonical or forbidden unicode escape in artifact JSON string" }
        val ch = code.toChar()
        require(!isShortEscapedControl(ch)) { "Control character must use short escape in artifact JSON string" }
        return ch
    }

    private fun parseLowercaseHexDigit(digit: Char): Int =
        when (digit) {
            in '0'..'9' -> digit - '0'
            in 'a'..'f' -> digit - 'a' + HEX_LETTER_OFFSET
            else -> throw IllegalArgumentException("Unicode escape must use lowercase hex digits in artifact JSON")
        }

    private fun isShortEscapedControl(ch: Char): Boolean = ch == '\b' || ch == SHORT_ESCAPE_FORM_FEED || ch == '\n' || ch == '\r' || ch == '\t'

    private fun parseInt(): Int {
        val start = pos
        if (peek() == '-') {
            pos += 1
            require(pos < input.length && input[pos] in '0'..'9') { "Invalid number in artifact JSON at index $start" }
        }
        val digitStart = pos
        val firstDigit = input[pos]
        pos += 1
        if (firstDigit == '0') {
            require(peek() !in '0'..'9') { "Leading zero in artifact JSON integer at index $start" }
        } else {
            while (pos < input.length && input[pos] in '0'..'9') {
                pos += 1
                require(pos - digitStart <= MAX_INT_DIGITS) { "Artifact JSON integer exceeds maximum digit length of $MAX_INT_DIGITS" }
            }
        }
        val trailing = peek()
        require(trailing != '.' && trailing != 'e' && trailing != 'E') {
            "Floating-point numbers are not allowed in canonical artifact JSON"
        }
        val raw = input.substring(start, pos)
        require(!(raw == "-0" && pos - digitStart == 1)) { "Noncanonical negative zero in artifact JSON" }
        val parsed = raw.toIntOrNull() ?: throw IllegalArgumentException("Artifact JSON integer out of range: ${truncateToken(raw)}")
        require(parsed.toString() == raw) { "Noncanonical integer spelling in artifact JSON: ${truncateToken(raw)}" }
        return parsed
    }

    private fun parseLiteral(
        literal: String,
        result: ArtifactJson,
    ): ArtifactJson {
        require(input.startsWith(literal, pos)) { "Invalid token in artifact JSON at index $pos" }
        pos += literal.length
        return result
    }

    private fun skipWhitespace() {
        while (pos < input.length) {
            val ch = input[pos]
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                pos += 1
            } else {
                break
            }
        }
    }

    private fun peek(): Char? = if (pos < input.length) input[pos] else null

    private fun expect(expected: Char) {
        require(pos < input.length && input[pos] == expected) {
            "Expected '$expected' in artifact JSON at index $pos"
        }
        pos += 1
    }

    private fun truncateToken(token: String): String = if (token.length <= MAX_ERROR_TOKEN_CHARS) token else token.take(MAX_ERROR_TOKEN_CHARS) + "..."
}
