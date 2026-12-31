package dev.mazewall.profiler.compiler

import dev.mazewall.profiler.api.NetworkEndpoint

/** Scans and tokenizes `strace` call argument lists and `connect()` socket addresses. */
internal object StraceArgumentTokenizer {
    private val inet = Regex("""sin_port=htons\((\d+)\).*sin_addr=inet_addr\("([^"]+)"\)""")
    private val inetRev = Regex("""sin_addr=inet_addr\("([^"]+)"\).*sin_port=htons\((\d+)\)""")
    private val inet6 = Regex("""sin6_port=htons\((\d+)\).*inet_pton\(AF_INET6,\s*"([^"]+)"""")
    private val inet6Rev = Regex("""inet_pton\(AF_INET6,\s*"([^"]+)".*sin6_port=htons\((\d+)\)""")
    private const val MAX_PORT = 65535

    fun completedArguments(
        line: String,
        openParen: Int,
    ): String? {
        val state = ParenScannerState()
        for (index in openParen + 1 until line.length) {
            if (state.advance(line[index])) {
                return line.substring(openParen + 1, index)
            }
        }
        return null
    }

    fun tokenizeArguments(arguments: String): List<String> {
        val result = mutableListOf<String>()
        var quoted = false
        var escaped = false
        var depth = 0
        var start = 0
        arguments.forEachIndexed { index, char ->
            if (quoted) {
                if (escaped) {
                    escaped = false
                } else if (char == '\\') {
                    escaped = true
                } else if (char == '"') {
                    quoted = false
                }
            } else {
                when (char) {
                    '"' -> quoted = true
                    '(', '[', '{' -> depth++
                    ')', ']', '}' -> depth--
                    ',' -> if (depth == 0) {
                        result += arguments.substring(start, index).trim()
                        start = index + 1
                    }
                }
            }
        }
        result += arguments.substring(start).trim()
        return java.util.List.copyOf(result)
    }

    fun parseConnect(args: String): NetworkEndpoint? =
        matchHostPort(inet, args, hostGroup = 2, portGroup = 1)
            ?: matchHostPort(inetRev, args, hostGroup = 1, portGroup = 2)
            ?: matchHostPort(inet6, args, hostGroup = 2, portGroup = 1)
            ?: matchHostPort(inet6Rev, args, hostGroup = 1, portGroup = 2)

    private fun matchHostPort(
        pattern: Regex,
        args: String,
        hostGroup: Int,
        portGroup: Int,
    ): NetworkEndpoint? {
        val match = pattern.find(args) ?: return null
        val port = match.groupValues[portGroup].toIntOrNull()?.takeIf { it in 0..MAX_PORT } ?: return null
        return NetworkEndpoint(match.groupValues[hostGroup], port)
    }

    private class ParenScannerState {
        private var quoted = false
        private var escaped = false
        private var depth = 1

        fun advance(char: Char): Boolean {
            if (quoted) {
                advanceQuoted(char)
                return false
            }
            when (char) {
                '"' -> quoted = true
                '(' -> depth++
                ')' -> return --depth == 0
            }
            return false
        }

        private fun advanceQuoted(char: Char) {
            when {
                escaped -> escaped = false
                char == '\\' -> escaped = true
                char == '"' -> quoted = false
            }
        }
    }
}
