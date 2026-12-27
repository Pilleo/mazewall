package io.mazewall.sbob.core.internal

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Shared escaping and sanitization helpers for offline Markdown, GFM tables, inline code spans,
 * and terminal stdout output containing untrusted artifact, trace, or container metadata.
 */
internal object MarkdownSanitizer {
    private const val C0_END = 0x1F
    private const val DEL_CHAR = 0x7F
    private const val C1_END = 0x9F

    // Strip ANSI OSC (ESC ] ... BEL/ST) and CSI (ESC [ ... final, or 8-bit 0x9B ... final) sequences.
    private val ansiOscRegex = Regex("""(?:\u001B\]|\u009D)[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\|\u009C)?""")
    private val ansiCsiRegex = Regex("""(?:\u001B\[|\u009B)[0-?]*[ -/]*[@-~]""")
    private val ansiTwoCharEscapeRegex = Regex("""\u001B[@-Z\\-_]""")

    fun sanitizeInlineText(raw: String): String =
        buildString(raw.length) {
            for (ch in raw) {
                append(if (isControlChar(ch)) ' ' else ch)
            }
        }

    fun sanitizeMd(raw: String): String =
        buildString(raw.length) {
            for (ch in raw) {
                when {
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

    fun sanitizeTerminal(raw: String): String {
        val withoutOsc = ansiOscRegex.replace(raw, "")
        val withoutCsi = ansiCsiRegex.replace(withoutOsc, "")
        val withoutEsc = ansiTwoCharEscapeRegex.replace(withoutCsi, "")
        return sanitizeInlineText(withoutEsc)
    }

    private fun isControlChar(ch: Char): Boolean {
        val code = ch.code
        return code <= C0_END || code in DEL_CHAR..C1_END
    }
}
