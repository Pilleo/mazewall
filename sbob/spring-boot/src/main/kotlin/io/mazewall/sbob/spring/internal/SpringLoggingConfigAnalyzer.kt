package io.mazewall.sbob.spring.internal

import io.mazewall.sbob.core.ClasspathUniverse
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Spring-specific logging configuration analyzer for `application*.properties|yml|yaml`.
 * XML logging descriptors (`logback-spring.xml`, `log4j2-spring.xml`, etc.) are passed to
 * `:sbob:core` via `FrameworkContribution.additionalLoggingXmlPaths` so XXE-hardened DOM
 * parsing lives in a single implementation.
 */
internal object SpringLoggingConfigAnalyzer {
    fun writesLogFile(universe: ClasspathUniverse): Boolean {
        val propertyPaths =
            universe.listResources("BOOT-INF/classes/application") +
                universe.listResources("application")
        return propertyPaths.distinct().any { cfgPath ->
            universe.readAllResources(cfgPath).any { raw ->
                configWritesLogFile(cfgPath, raw)
            }
        }
    }

    private fun configWritesLogFile(
        path: String,
        bytes: ByteArray,
    ): Boolean =
        when {
            path.endsWith(".properties") -> {
                val props = Properties().apply { load(ByteArrayInputStream(bytes)) }
                !props.getProperty("logging.file.name").isNullOrBlank() ||
                    !props.getProperty("logging.file.path").isNullOrBlank()
            }
            path.endsWith(".yml") || path.endsWith(".yaml") -> {
                yamlWritesLogFile(String(bytes, StandardCharsets.UTF_8))
            }
            else -> false
        }

    private data class YamlEntry(
        val indent: Int,
        val key: String,
        val value: String,
    )

    private class YamlLoggingState {
        private var loggingIndent: Int? = null
        private var fileIndent: Int? = null

        fun reset() {
            loggingIndent = null
            fileIndent = null
        }

        fun matchesFileOutput(entry: YamlEntry): Boolean {
            if (isFlatLoggingFileKey(entry.key) && entry.value.isNotEmpty()) {
                return true
            }
            popOutdentedScopes(entry.indent)
            return updateAndCheckScope(entry)
        }

        private fun popOutdentedScopes(indent: Int) {
            val curLog = loggingIndent
            if (curLog != null && indent <= curLog) {
                reset()
            } else {
                val curFile = fileIndent
                if (curFile != null && indent <= curFile) {
                    fileIndent = null
                }
            }
        }

        private fun updateAndCheckScope(entry: YamlEntry): Boolean {
            val curLog = loggingIndent
            val curFile = fileIndent
            return when {
                entry.key == "logging" && entry.indent == 0 -> {
                    loggingIndent = entry.indent
                    false
                }
                entry.key == "logging.file" && entry.indent == 0 -> {
                    loggingIndent = entry.indent
                    fileIndent = entry.indent
                    false
                }
                entry.key == "file" && curLog != null && entry.indent > curLog -> {
                    fileIndent = entry.indent
                    false
                }
                else -> (entry.key == "name" || entry.key == "path") && curFile != null && entry.indent > curFile && entry.value.isNotEmpty()
            }
        }
    }

    internal fun yamlWritesLogFile(yaml: String): Boolean {
        val state = YamlLoggingState()
        return yaml.lineSequence().any { rawLine ->
            val trimmed = stripYamlComment(rawLine).trim()
            if (trimmed == "---" || trimmed == "...") {
                state.reset()
                false
            } else {
                val entry = parseYamlEntry(rawLine, trimmed)
                entry != null && state.matchesFileOutput(entry)
            }
        }
    }

    private fun parseYamlEntry(
        rawLine: String,
        trimmed: String,
    ): YamlEntry? {
        val colonIdx = trimmed.indexOf(':')
        if (trimmed.isEmpty() || colonIdx <= 0) {
            return null
        }
        val indent = rawLine.indexOfFirst { !it.isWhitespace() }
        val key = trimmed.substring(0, colonIdx).trim().trim('"', '\'')
        val value = trimmed.substring(colonIdx + 1).trim().trim('"', '\'')
        return YamlEntry(indent, key, value)
    }

    private fun isFlatLoggingFileKey(key: String): Boolean = key == "logging.file.name" || key == "logging.file.path"

    private fun stripYamlComment(line: String): String {
        var inSingle = false
        var inDouble = false
        for (i in line.indices) {
            val ch = line[i]
            when {
                ch == '\'' && !inDouble -> inSingle = !inSingle
                ch == '"' && !inSingle -> inDouble = !inDouble
                ch == '#' && !inSingle && !inDouble && (i == 0 || line[i - 1].isWhitespace()) -> return line.substring(0, i)
            }
        }
        return line
    }
}
