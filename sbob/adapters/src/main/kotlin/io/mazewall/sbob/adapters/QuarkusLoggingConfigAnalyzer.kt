package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.StringReader
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bounded analyzer for Quarkus `application*.properties|yml|yaml` descriptors detecting file
 * logging (`quarkus.log.file.enable`, `quarkus.log.file.enabled`, `quarkus.log.file.path`).
 */
internal object QuarkusLoggingConfigAnalyzer {
    private const val MAX_YAML_DEPTH = 32
    private const val LABEL = "Quarkus logging configuration"
    private val CONFIG_PATH_PATTERN = Regex("^(?:config/)?application(?:-[A-Za-z0-9._-]+)?\\.(?:properties|ya?ml)$")
    private val PROFILE_PREFIX_PATTERN = Regex("^%([A-Za-z0-9_-]+)\\.(.+)$")
    private const val FILE_ENABLE_KEY = "quarkus.log.file.enable"
    private const val FILE_ENABLED_KEY = "quarkus.log.file.enabled"
    private const val FILE_PATH_KEY = "quarkus.log.file.path"

    fun writesLogFile(universe: ClasspathUniverse): Boolean {
        val candidates =
            (universe.listResources("application") + universe.listResources("config/application"))
                .distinct()
                .filter { path -> CONFIG_PATH_PATTERN.matches(path) }
        return candidates.any { path ->
            universe.readAllResources(path).any { raw ->
                configWritesLogFile(path, raw)
            }
        }
    }

    private fun configWritesLogFile(
        path: String,
        raw: ByteArray,
    ): Boolean {
        val text = AdapterEntrypointSupport.decodeStrictUtf8(raw, path, LABEL)
        val entries =
            when {
                path.endsWith(".properties") -> loadPropertiesEntries(text, path)
                else -> parseYamlEntries(text, path)
            }
        return evaluateEntries(entries)
    }

    private fun loadPropertiesEntries(
        text: String,
        path: String,
    ): List<Pair<String, String>> {
        val props = Properties()
        try {
            StringReader(text).use(props::load)
        } catch (ex: IOException) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Failed reading $LABEL '$path'", cause = ex)
        } catch (ex: IllegalArgumentException) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Malformed $LABEL '$path'", cause = ex)
        }
        return props.stringPropertyNames().map { key -> key to props.getProperty(key).orEmpty() }
    }

    private class ProfileLogState(
        var explicitlyEnabled: Boolean = false,
        var explicitlyDisabled: Boolean = false,
        var hasPath: Boolean = false,
    )

    private fun evaluateEntries(entries: List<Pair<String, String>>): Boolean {
        val byProfile = linkedMapOf<String, ProfileLogState>()
        for ((rawKey, rawValue) in entries) {
            val match = PROFILE_PREFIX_PATTERN.matchEntire(rawKey.trim())
            val profile = match?.groupValues?.get(1).orEmpty()
            val key = match?.groupValues?.get(2) ?: rawKey.trim()
            val value = rawValue.trim()
            val state = byProfile.computeIfAbsent(profile) { ProfileLogState() }
            when (key) {
                FILE_ENABLE_KEY, FILE_ENABLED_KEY -> recordEnableFlag(state, value)
                FILE_PATH_KEY ->
                    if (value.isNotEmpty() && value != "~" && !value.equals("null", ignoreCase = true)) {
                        state.hasPath = true
                    }
            }
        }
        return byProfile.values.any { state ->
            state.explicitlyEnabled || (state.hasPath && !state.explicitlyDisabled)
        }
    }

    private fun recordEnableFlag(
        state: ProfileLogState,
        value: String,
    ) {
        if (value.equals("true", ignoreCase = true)) {
            state.explicitlyEnabled = true
        } else if (value.equals("false", ignoreCase = true)) {
            state.explicitlyDisabled = true
        }
    }

    private fun parseYamlEntries(
        rawText: String,
        path: String,
    ): List<Pair<String, String>> {
        val text = rawText.removePrefix("\uFEFF")
        val entries = mutableListOf<Pair<String, String>>()
        val stack = ArrayDeque<Pair<Int, String>>()
        for (rawLine in text.lineSequence()) {
            val cleaned = stripYamlComment(rawLine)
            val trimmed = cleaned.trim()
            if (trimmed.isEmpty()) {
                continue
            }
            if (trimmed == "---" || trimmed == "...") {
                stack.clear()
                continue
            }
            val indent = cleaned.indexOfFirst { !it.isWhitespace() }
            while (stack.isNotEmpty() && indent <= stack.last().first) {
                stack.removeLast()
            }
            processYamlLine(trimmed, indent, stack, entries, path)
        }
        return entries
    }

    private fun processYamlLine(
        trimmed: String,
        indent: Int,
        stack: ArrayDeque<Pair<Int, String>>,
        entries: MutableList<Pair<String, String>>,
        path: String,
    ) {
        val colonIdx = findMappingColon(trimmed)
        if (colonIdx <= 0) {
            return
        }
        val key = unquoteYamlScalar(trimmed.substring(0, colonIdx).trim())
        val valueRaw = trimmed.substring(colonIdx + 1).trim()
        val prefix = stack.joinToString(".") { it.second }
        val fullKey = if (prefix.isEmpty()) key else "$prefix.$key"
        val depth = stack.size + key.count { it == '.' } + 1
        if (depth > MAX_YAML_DEPTH) {
            failYaml(path, "YAML nesting exceeds maximum depth $MAX_YAML_DEPTH")
        }
        when {
            valueRaw.isEmpty() -> stack.addLast(indent to key)
            valueRaw.startsWith('{') -> FlowYamlCursor(valueRaw, path).parseRootMapping(fullKey, depth, entries)
            else -> entries.add(fullKey to unquoteYamlScalar(valueRaw))
        }
    }

    private fun findMappingColon(line: String): Int {
        var inSingle = false
        var inDouble = false
        var i = 0
        while (i < line.length) {
            val ch = line[i]
            when {
                ch == '\\' && inDouble -> i++
                ch == '\'' && !inDouble -> inSingle = !inSingle
                ch == '"' && !inSingle -> inDouble = !inDouble
                ch == ':' && !inSingle && !inDouble && (i + 1 == line.length || line[i + 1].isWhitespace()) -> return i
            }
            i++
        }
        return -1
    }

    private fun stripYamlComment(line: String): String {
        var inSingle = false
        var inDouble = false
        var i = 0
        while (i < line.length) {
            val ch = line[i]
            when {
                ch == '\\' && inDouble -> i++
                ch == '\'' && !inDouble -> inSingle = !inSingle
                ch == '"' && !inSingle -> inDouble = !inDouble
                ch == '#' && !inSingle && !inDouble && (i == 0 || line[i - 1].isWhitespace()) -> return line.substring(0, i)
            }
            i++
        }
        return line
    }

    private fun unquoteYamlScalar(raw: String): String =
        when {
            raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"') ->
                unescapeDoubleQuoted(raw.substring(1, raw.length - 1))
            raw.length >= 2 && raw.startsWith('\'') && raw.endsWith('\'') ->
                raw.substring(1, raw.length - 1).replace("''", "'")
            else -> raw
        }

    private fun unescapeDoubleQuoted(inner: String): String {
        val sb = StringBuilder(inner.length)
        var i = 0
        while (i < inner.length) {
            val ch = inner[i++]
            if (ch == '\\' && i < inner.length) {
                val next = inner[i++]
                sb.append(
                    when (next) {
                        'n' -> '\n'
                        'r' -> '\r'
                        't' -> '\t'
                        else -> next
                    },
                )
            } else {
                sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun failYaml(
        path: String,
        detail: String,
    ): Nothing =
        throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "Malformed $LABEL '$path': $detail",
        )

    private class FlowYamlCursor(
        private val input: String,
        private val path: String,
    ) {
        private var pos = 0

        fun parseRootMapping(
            prefix: String,
            depth: Int,
            entries: MutableList<Pair<String, String>>,
        ) {
            parseMapping(prefix, depth, entries)
            skipSpaces()
            if (pos != input.length) {
                failYaml(path, "unexpected trailing content in flow mapping at offset $pos")
            }
        }

        private fun parseMapping(
            prefix: String,
            depth: Int,
            entries: MutableList<Pair<String, String>>,
        ) {
            if (depth > MAX_YAML_DEPTH) {
                failYaml(path, "YAML flow nesting exceeds maximum depth $MAX_YAML_DEPTH")
            }
            expect('{')
            skipSpaces()
            if (consumeIf('}')) {
                return
            }
            while (true) {
                skipSpaces()
                val key = readFlowToken(stopAtColon = true)
                if (key.isEmpty()) {
                    failYaml(path, "empty key in flow mapping at offset $pos")
                }
                skipSpaces()
                expect(':')
                skipSpaces()
                val fullKey = if (prefix.isEmpty()) key else "$prefix.$key"
                if (pos < input.length && input[pos] == '{') {
                    parseMapping(fullKey, depth + 1, entries)
                } else {
                    entries.add(fullKey to readFlowToken(stopAtColon = false))
                }
                skipSpaces()
                if (consumeIf('}')) {
                    return
                }
                expect(',')
            }
        }

        private fun readFlowToken(stopAtColon: Boolean): String {
            skipSpaces()
            if (pos >= input.length) {
                failYaml(path, "unterminated flow mapping")
            }
            val startChar = input[pos]
            if (startChar == '"' || startChar == '\'') {
                return readQuoted(startChar)
            }
            val start = pos
            while (pos < input.length) {
                val ch = input[pos]
                val endOfToken =
                    ch == ',' ||
                        ch == '}' ||
                        (stopAtColon && ch == ':')
                if (endOfToken) {
                    break
                }
                pos++
            }
            return input.substring(start, pos).trim()
        }

        private fun readQuoted(quote: Char): String {
            val start = pos++
            while (pos < input.length) {
                val ch = input[pos++]
                when {
                    quote == '"' && ch == '\\' && pos < input.length -> pos++
                    quote == '\'' && ch == '\'' && pos < input.length && input[pos] == '\'' -> pos++
                    ch == quote -> return unquoteYamlScalar(input.substring(start, pos))
                }
            }
            failYaml(path, "unterminated quoted string in flow mapping")
        }

        private fun skipSpaces() {
            while (pos < input.length && input[pos].isWhitespace()) {
                pos++
            }
        }

        private fun consumeIf(ch: Char): Boolean {
            if (pos < input.length && input[pos] == ch) {
                pos++
                return true
            }
            return false
        }

        private fun expect(ch: Char) {
            if (!consumeIf(ch)) {
                failYaml(path, "expected '$ch' in flow mapping at offset $pos")
            }
        }
    }
}
