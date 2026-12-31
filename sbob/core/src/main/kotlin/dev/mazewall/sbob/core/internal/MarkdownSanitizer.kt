package dev.mazewall.sbob.core.internal

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Shared escaping and sanitization helpers for offline Markdown, GFM tables, inline code spans,
 * and terminal stdout output containing untrusted artifact, trace, or container metadata.
 */
internal object MarkdownSanitizer {
    private const val C0_END = 0x1F
    private const val DEL_CHAR = 0x7F
    private const val C1_END = 0x9F
    private const val BIDI_ALM = 0x061C
    private const val BIDI_LRM = 0x200E
    private const val BIDI_RLM = 0x200F
    private const val BIDI_EMBED_START = 0x202A
    private const val BIDI_EMBED_END = 0x202E
    private const val BIDI_ISOLATE_START = 0x2066
    private const val BIDI_ISOLATE_END = 0x2069

    // Strip ANSI OSC (ESC ] ... BEL/ST) and CSI (ESC [ ... final, or 8-bit 0x9B ... final) sequences.
    private val ansiOscRegex = Regex("""(?:\u001B\]|\u009D)[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\|\u009C)?""")
    private val ansiCsiRegex = Regex("""(?:\u001B\[|\u009B)[0-?]*[ -/]*[@-~]""")
    private val ansiTwoCharEscapeRegex = Regex("""\u001B[@-Z\\-_]""")

    fun sanitizeInlineText(raw: String): String {
        val stripped = stripAnsi(raw)
        return buildString(stripped.length) {
            for (ch in stripped) {
                when {
                    isBidiControlChar(ch) -> Unit
                    isControlChar(ch) -> append(' ')
                    else -> append(ch)
                }
            }
        }
    }

    fun sanitizeMd(raw: String): String {
        val stripped = stripAnsi(raw)
        return buildString(stripped.length) {
            for (ch in stripped) {
                when {
                    isBidiControlChar(ch) -> Unit
                    isControlChar(ch) -> append(' ')
                    ch == '&' -> append("&amp;")
                    ch == '<' -> append("&lt;")
                    ch == '>' -> append("&gt;")
                    ch in "\\`*_[]()!~|" -> {
                        append('\\')
                        append(ch)
                    }
                    else -> append(ch)
                }
            }
        }
    }

    fun mdCode(
        raw: String,
        inTable: Boolean = false,
    ): String {
        val baseText = sanitizeInlineText(raw)
        if (baseText.isEmpty()) return "(empty)"
        val cleaned = if (inTable) escapeTablePipes(baseText) else baseText
        var longest = 0
        var current = 0
        for (ch in cleaned) {
            if (ch == '`') {
                current++
                if (current > longest) longest = current
            } else {
                current = 0
            }
        }
        val fence = "`".repeat(longest + 1)
        val padded = if (cleaned.startsWith('`') || cleaned.endsWith('`')) " $cleaned " else cleaned
        return "$fence$padded$fence"
    }

    fun escapeTablePipes(text: String): String =
        buildString(text.length) {
            var pendingBackslashes = 0
            for (ch in text) {
                when (ch) {
                    '\\' -> pendingBackslashes++
                    '|' -> {
                        repeat(pendingBackslashes * 2 + 1) { append('\\') }
                        append('|')
                        pendingBackslashes = 0
                    }
                    else -> {
                        repeat(pendingBackslashes) { append('\\') }
                        pendingBackslashes = 0
                        append(ch)
                    }
                }
            }
            repeat(pendingBackslashes) { append('\\') }
        }

    fun sanitizeTerminal(raw: String): String = sanitizeInlineText(raw)

    fun isControlOrBidiChar(ch: Char): Boolean = isControlChar(ch) || isBidiControlChar(ch)

    private fun stripAnsi(raw: String): String {
        val withoutOsc = ansiOscRegex.replace(raw, "")
        val withoutCsi = ansiCsiRegex.replace(withoutOsc, "")
        return ansiTwoCharEscapeRegex.replace(withoutCsi, "")
    }

    private fun isControlChar(ch: Char): Boolean {
        val code = ch.code
        return code <= C0_END || code in DEL_CHAR..C1_END
    }

    private fun isBidiControlChar(ch: Char): Boolean {
        val code = ch.code
        return code == BIDI_ALM ||
            code in BIDI_LRM..BIDI_RLM ||
            code in BIDI_EMBED_START..BIDI_EMBED_END ||
            code in BIDI_ISOLATE_START..BIDI_ISOLATE_END
    }
}
