package io.mazewall.sbob.spring.internal

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Strictly bounded YAML parser used by [SpringLoggingConfigAnalyzer] because `snakeyaml-engine`
 * is `implementation`-scoped in `:sbob:core`/`:sbob:schema` and absent from `:sbob:spring-boot`'s
 * compile classpath. Supports multi-document streams, non-zero-indented block mappings, flow
 * mappings/sequences (via [SpringYamlFlowParser]), quoted scalars with escapes, block scalars,
 * anchors/aliases with cycle and expansion caps, merge keys (`<<`), and duplicate-key rejection.
 */
internal object SpringYamlLoggingParser {
    private const val MAX_YAML_ALIASES = 50
    private const val MAX_SNIPPET_LEN = 40
    private const val UTF8_BOM = '\uFEFF'

    fun parseDocuments(
        rawYaml: String,
        sourcePath: String,
    ): List<Any?> {
        val text = if (rawYaml.startsWith(UTF8_BOM)) rawYaml.substring(1) else rawYaml
        val documents = mutableListOf<Any?>()
        val lines = text.replace("\r\n", "\n").replace('\r', '\n').split('\n')
        val docLines = mutableListOf<String>()
        val aliasBudget = AliasBudget()
        for (line in lines) {
            if (isDocumentMarker(line)) {
                flushDocument(docLines, sourcePath, aliasBudget, documents)
            } else {
                docLines.add(line)
            }
        }
        flushDocument(docLines, sourcePath, aliasBudget, documents)
        return documents
    }

    private class AliasBudget {
        var used: Int = 0

        fun consume(sourcePath: String) {
            used++
            if (used > MAX_YAML_ALIASES) {
                SpringYamlFlowParser.failYaml(sourcePath, "alias expansion exceeds $MAX_YAML_ALIASES")
            }
        }
    }

    private class QuoteState {
        var inSingle: Boolean = false
        var inDouble: Boolean = false

        fun isQuoted(): Boolean = inSingle || inDouble

        /** Advances over [line] at [index], returning the next index to inspect or `-1` if consumed as quote/escape. */
        fun step(
            line: CharSequence,
            index: Int,
        ): Int {
            val ch = line[index]
            return when {
                inDouble && ch == '\\' -> index + 2
                inSingle && ch == '\'' -> stepClosingSingleQuote(line, index)
                ch == '\'' && !inDouble -> {
                    inSingle = true
                    index + 1
                }
                ch == '"' && !inSingle -> {
                    inDouble = !inDouble
                    index + 1
                }
                else -> -1
            }
        }

        private fun stepClosingSingleQuote(
            line: CharSequence,
            index: Int,
        ): Int {
            if (index + 1 < line.length && line[index + 1] == '\'') {
                return index + 2
            }
            inSingle = false
            return index + 1
        }
    }

    private fun isDocumentMarker(line: String): Boolean {
        val stripped = stripComment(line).trimEnd()
        return stripped == "---" || stripped == "..."
    }

    private fun flushDocument(
        docLines: MutableList<String>,
        sourcePath: String,
        aliasBudget: AliasBudget,
        documents: MutableList<Any?>,
    ) {
        if (docLines.isEmpty()) {
            return
        }
        val state = DocParser(docLines.toList(), sourcePath, aliasBudget)
        docLines.clear()
        state.parseDocument()?.let(documents::add)
    }

    internal fun stripComment(line: String): String {
        val quotes = QuoteState()
        var i = 0
        while (i < line.length) {
            val next = quotes.step(line, i)
            if (next >= 0) {
                i = next
            } else {
                if (line[i] == '#' && !quotes.isQuoted() && (i == 0 || line[i - 1].isWhitespace())) {
                    return line.substring(0, i)
                }
                i++
            }
        }
        return line
    }

    private class DocParser(
        private val lines: List<String>,
        private val sourcePath: String,
        private val aliasBudget: AliasBudget,
    ) {
        private var index = 0
        private val anchors = LinkedHashMap<String, Any?>()
        private val activeAnchors = LinkedHashSet<String>()

        fun parseDocument(): Any? {
            skipIgnorableLines()
            if (index >= lines.size) {
                return null
            }
            val line = stripComment(lines[index])
            val trimmed = line.trim()
            if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
                return parseFlowFromLines(depth = 0)
            }
            val baseIndent = countIndent(line)
            return if (trimmed.startsWith("- ") || trimmed == "-") {
                parseBlockSequence(baseIndent, depth = 0)
            } else {
                parseBlockMapping(baseIndent, depth = 0)
            }
        }

        private fun checkDepth(depth: Int) {
            if (depth > SpringYamlFlowParser.MAX_WALK_DEPTH) {
                SpringYamlFlowParser.failYaml(sourcePath, "nesting depth exceeds ${SpringYamlFlowParser.MAX_WALK_DEPTH}")
            }
        }

        private fun skipIgnorableLines() {
            while (index < lines.size) {
                if (stripComment(lines[index]).trim().isNotEmpty()) {
                    return
                }
                index++
            }
        }

        private fun countIndent(line: String): Int {
            var col = 0
            while (col < line.length && line[col] == ' ') {
                col++
            }
            if (col < line.length && line[col] == '\t') {
                SpringYamlFlowParser.failYaml(sourcePath, "tab indentation is not permitted")
            }
            return col
        }

        private fun parseBlockMapping(
            baseIndent: Int,
            depth: Int,
        ): Map<String, Any?> {
            checkDepth(depth)
            val map = LinkedHashMap<String, Any?>()
            while (parseNextBlockMappingEntry(baseIndent, depth, map)) {
                // Loop body handled in parseNextBlockMappingEntry.
            }
            return map
        }

        private fun parseNextBlockMappingEntry(
            baseIndent: Int,
            depth: Int,
            map: MutableMap<String, Any?>,
        ): Boolean {
            skipIgnorableLines()
            val clean = if (index < lines.size) stripComment(lines[index]) else return false
            val indent = countIndent(clean)
            if (indent > baseIndent) {
                SpringYamlFlowParser.failYaml(sourcePath, "unexpected indentation at line ${index + 1}")
            }
            val trimmed = clean.substring(indent).trimEnd()
            val isEntry = indent == baseIndent && !trimmed.startsWith("- ") && trimmed != "-"
            if (isEntry) {
                parseMappingEntry(trimmed, indent, depth, map)
            }
            return isEntry
        }

        private fun parseMappingEntry(
            trimmed: String,
            indent: Int,
            depth: Int,
            target: MutableMap<String, Any?>,
        ) {
            val colonIdx = findMappingColon(trimmed)
            if (colonIdx <= 0) {
                SpringYamlFlowParser.failYaml(sourcePath, "expected mapping key near '${trimmed.take(MAX_SNIPPET_LEN)}'")
            }
            val rawKey = SpringYamlFlowParser.unquoteKeyOrScalar(trimmed.substring(0, colonIdx).trim(), sourcePath).orEmpty()
            val rawRest = trimmed.substring(colonIdx + 1).trim()
            index++
            val value = parseEntryValue(rawRest, indent, depth + 1)
            if (rawKey == "<<") {
                SpringYamlFlowParser.applyMerge(target, value, sourcePath)
            } else {
                if (rawKey in target) {
                    SpringYamlFlowParser.failYaml(sourcePath, "duplicate key '$rawKey'")
                }
                target[rawKey] = value
            }
        }

        private fun parseEntryValue(
            rawRest: String,
            parentIndent: Int,
            depth: Int,
        ): Any? {
            checkDepth(depth)
            val (anchorName, rest) = extractAnchor(rawRest)
            val parsed = parseAnchorBody(rest, parentIndent, depth)
            if (anchorName != null) {
                anchors[anchorName] = parsed
                activeAnchors.remove(anchorName)
            }
            return parsed
        }

        private fun parseAnchorBody(
            rest: String,
            parentIndent: Int,
            depth: Int,
        ): Any? =
            when {
                rest.isEmpty() -> parseNestedOrNull(parentIndent, depth)
                rest.startsWith('*') -> resolveAlias(rest.substring(1).trim())
                rest.startsWith('{') || rest.startsWith('[') -> parseFlowFromSeed(rest, depth)
                isBlockScalarHeader(rest) -> consumeBlockScalar(parentIndent)
                else -> SpringYamlFlowParser.unquoteKeyOrScalar(rest, sourcePath)
            }

        private fun parseNestedOrNull(
            parentIndent: Int,
            depth: Int,
        ): Any? {
            skipIgnorableLines()
            val nextClean = if (index < lines.size) stripComment(lines[index]) else null
            val nextIndent = nextClean?.let(::countIndent)
            return if (nextClean == null || nextIndent == null || nextIndent <= parentIndent) {
                null
            } else {
                val nextTrimmed = nextClean.substring(nextIndent).trimEnd()
                if (nextTrimmed.startsWith("- ") || nextTrimmed == "-") {
                    parseBlockSequence(nextIndent, depth)
                } else {
                    parseBlockMapping(nextIndent, depth)
                }
            }
        }

        private fun parseBlockSequence(
            baseIndent: Int,
            depth: Int,
        ): List<Any?> {
            checkDepth(depth)
            val items = mutableListOf<Any?>()
            while (parseNextBlockSequenceItem(baseIndent, depth, items)) {
                // Loop body handled in parseNextBlockSequenceItem.
            }
            return items
        }

        private fun parseNextBlockSequenceItem(
            baseIndent: Int,
            depth: Int,
            items: MutableList<Any?>,
        ): Boolean {
            skipIgnorableLines()
            val clean = if (index < lines.size) stripComment(lines[index]) else return false
            val indent = countIndent(clean)
            val trimmed = clean.substring(indent).trimEnd()
            val isItem = indent >= baseIndent && (trimmed == "-" || trimmed.startsWith("- "))
            if (isItem) {
                index++
                val rest = if (trimmed == "-") "" else trimmed.substring(2).trim()
                items.add(parseEntryValue(rest, indent, depth + 1))
            }
            return isItem
        }

        private fun isBlockScalarHeader(rest: String): Boolean {
            if (rest.isEmpty() || (rest[0] != '|' && rest[0] != '>')) {
                return false
            }
            return rest.drop(1).all { it == '-' || it == '+' || it.isDigit() }
        }

        private fun consumeBlockScalar(parentIndent: Int): String {
            val content = StringBuilder()
            while (index < lines.size) {
                val raw = lines[index]
                if (raw.isBlank()) {
                    content.append('\n')
                    index++
                } else {
                    val indent = countIndent(raw)
                    if (indent <= parentIndent) {
                        break
                    }
                    content.append(raw.substring(indent)).append('\n')
                    index++
                }
            }
            return content.toString().trimEnd('\n')
        }

        private fun extractAnchor(rawRest: String): Pair<String?, String> {
            if (!rawRest.startsWith('&')) {
                return null to rawRest
            }
            val spaceIdx = rawRest.indexOfFirst(Char::isWhitespace)
            val name = if (spaceIdx < 0) rawRest.substring(1) else rawRest.substring(1, spaceIdx)
            val remainder = if (spaceIdx < 0) "" else rawRest.substring(spaceIdx + 1).trim()
            if (name.isEmpty()) {
                SpringYamlFlowParser.failYaml(sourcePath, "empty anchor name")
            }
            if (!activeAnchors.add(name)) {
                SpringYamlFlowParser.failYaml(sourcePath, "recursive anchor '&$name'")
            }
            return name to remainder
        }

        private fun resolveAlias(name: String): Any? {
            aliasBudget.consume(sourcePath)
            if (name in activeAnchors) {
                SpringYamlFlowParser.failYaml(sourcePath, "recursive alias '*$name'")
            }
            if (name !in anchors) {
                SpringYamlFlowParser.failYaml(sourcePath, "unknown alias '*$name'")
            }
            return anchors[name]
        }

        private fun recordAnchor(
            name: String,
            value: Any?,
        ) {
            anchors[name] = value
            activeAnchors.remove(name)
        }

        private fun parseFlowFromLines(depth: Int): Any? {
            val seed = stripComment(lines[index]).trim()
            index++
            return parseFlowFromSeed(seed, depth)
        }

        private fun parseFlowFromSeed(
            seed: String,
            depth: Int,
        ): Any? {
            val buffer = StringBuilder(seed)
            while (!isFlowBalanced(buffer) && index < lines.size) {
                buffer.append(' ').append(stripComment(lines[index]).trim())
                index++
            }
            val flow =
                SpringYamlFlowParser(
                    input = buffer.toString(),
                    sourcePath = sourcePath,
                    aliasResolver = ::resolveAlias,
                    anchorStarter = { name ->
                        if (name.isEmpty() || !activeAnchors.add(name)) {
                            SpringYamlFlowParser.failYaml(sourcePath, "invalid or recursive anchor '&$name'")
                        }
                    },
                    anchorRecorder = ::recordAnchor,
                )
            val result = flow.parseValue(depth)
            flow.skipWhitespace()
            if (!flow.isAtEnd()) {
                SpringYamlFlowParser.failYaml(sourcePath, "trailing content after flow node")
            }
            return result
        }

        private fun isFlowBalanced(text: CharSequence): Boolean {
            val quotes = QuoteState()
            var depth = 0
            var i = 0
            while (i < text.length) {
                val next = quotes.step(text, i)
                if (next >= 0) {
                    i = next
                } else {
                    val ch = text[i]
                    if (!quotes.isQuoted()) {
                        if (ch == '{' || ch == '[') {
                            depth++
                        } else if (ch == '}' || ch == ']') {
                            depth--
                        }
                    }
                    i++
                }
            }
            return !quotes.isQuoted() && depth <= 0
        }

        private fun findMappingColon(line: String): Int {
            val quotes = QuoteState()
            var i = 0
            while (i < line.length) {
                val next = quotes.step(line, i)
                if (next >= 0) {
                    i = next
                } else {
                    if (line[i] == ':' && !quotes.isQuoted() && (i == line.lastIndex || line[i + 1].isWhitespace())) {
                        return i
                    }
                    i++
                }
            }
            return -1
        }
    }
}
