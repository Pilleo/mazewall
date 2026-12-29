package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.internal.BoundedYamlConfigLoader
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.StringReader
import java.util.Locale
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bounded analyzer for Quarkus `application*.properties|yml|yaml` descriptors detecting file
 * logging (`quarkus.log.file.*` and named `quarkus.log.handler.file.<name>.*`).
 */
internal object QuarkusLoggingConfigAnalyzer {
    private const val LABEL = "Quarkus logging configuration"
    private const val UTF8_BOM = "\uFEFF"
    private const val MAX_PLACEHOLDER_DEPTH = 16
    private val CONFIG_PATH_PATTERN = Regex("^(?:config/)?application(?:-[A-Za-z0-9._-]+)?\\.(?:properties|ya?ml)$")
    private val PROFILE_PREFIX_PATTERN = Regex("^%([A-Za-z0-9_,-]+)\\.(.+)$")
    private val NAMED_HANDLER_PATTERN = Regex("^quarkus\\.log\\.handler\\.file\\.(\"[^\"]+\"|[^.]+)\\.(enable|enabled|path)$")
    private val TRUTHY_BOOLEANS = setOf("true", "1", "yes", "y", "on")
    private val FALSY_BOOLEANS = setOf("false", "0", "no", "n", "off")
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
                else -> {
                    val docs = BoundedYamlConfigLoader.parseDocuments(text, path, label = LABEL)
                    BoundedYamlConfigLoader.flattenScalarEntries(docs, path, label = LABEL)
                }
            }
        return evaluateEntries(entries)
    }

    private fun loadPropertiesEntries(
        rawText: String,
        path: String,
    ): List<Pair<String, String>> {
        val text = rawText.removePrefix(UTF8_BOM)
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
        val byProfileAndHandler = linkedMapOf<Pair<String, String>, ProfileLogState>()
        for ((rawKey, rawValue) in entries) {
            val match = PROFILE_PREFIX_PATTERN.matchEntire(rawKey.trim())
            val profiles =
                match
                    ?.groupValues
                    ?.get(1)
                    ?.split(',')
                    ?.filter(String::isNotEmpty)
                    ?.ifEmpty { listOf("") }
                    ?: listOf("")
            val key = match?.groupValues?.get(2) ?: rawKey.trim()
            val value = rawValue.trim()
            for (profile in profiles) {
                recordPropertyForProfile(profile, key, value, byProfileAndHandler)
            }
        }
        return byProfileAndHandler.values.any { state ->
            state.explicitlyEnabled || (state.hasPath && !state.explicitlyDisabled)
        }
    }

    private fun recordPropertyForProfile(
        profile: String,
        key: String,
        value: String,
        states: MutableMap<Pair<String, String>, ProfileLogState>,
    ) {
        when (key) {
            FILE_ENABLE_KEY, FILE_ENABLED_KEY -> {
                val state = states.computeIfAbsent(profile to "") { ProfileLogState() }
                recordEnableFlag(state, value)
            }
            FILE_PATH_KEY -> {
                val state = states.computeIfAbsent(profile to "") { ProfileLogState() }
                recordFilePath(state, value)
            }
            else -> {
                val named = NAMED_HANDLER_PATTERN.matchEntire(key) ?: return
                val handlerId = named.groupValues[1].removeSurrounding("\"")
                val field = named.groupValues[2]
                val state = states.computeIfAbsent(profile to handlerId) { ProfileLogState() }
                if (field == "path") recordFilePath(state, value) else recordEnableFlag(state, value)
            }
        }
    }

    private fun recordEnableFlag(
        state: ProfileLogState,
        rawValue: String,
    ) {
        val value = resolveDefaultExpression(rawValue)?.lowercase(Locale.ROOT)
        when {
            value == null -> state.explicitlyEnabled = true
            value in TRUTHY_BOOLEANS -> state.explicitlyEnabled = true
            value in FALSY_BOOLEANS -> state.explicitlyDisabled = true
        }
    }

    private fun recordFilePath(
        state: ProfileLogState,
        rawValue: String,
    ) {
        val value = resolveDefaultExpression(rawValue) ?: rawValue
        if (value.isNotEmpty() && value != "~" && !value.equals("null", ignoreCase = true)) {
            state.hasPath = true
        }
    }

    /**
     * Iteratively unwraps balanced `${VAR:default}` expressions (up to [MAX_PLACEHOLDER_DEPTH]
     * levels). Returns `null` if any unresolved placeholder remains.
     */
    private fun resolveDefaultExpression(rawValue: String): String? {
        var current = rawValue.trim()
        var steps = 0
        while (steps < MAX_PLACEHOLDER_DEPTH && current.startsWith("\${")) {
            val unwrapped = unwrapSinglePlaceholderDefault(current) ?: return null
            current = unwrapped.trim()
            steps++
        }
        return if ("\${" in current) null else current
    }

    private fun unwrapSinglePlaceholderDefault(expr: String): String? {
        var depth = 1
        var colonIdx = -1
        var i = 2
        while (i < expr.length) {
            when {
                expr[i] == '$' && i + 1 < expr.length && expr[i + 1] == '{' -> {
                    depth++
                    i += 2
                    continue
                }
                expr[i] == '}' -> {
                    depth--
                    if (depth == 0) {
                        return if (i == expr.lastIndex && colonIdx >= 0) {
                            expr.substring(colonIdx + 1, expr.lastIndex)
                        } else {
                            null
                        }
                    }
                }
                expr[i] == ':' && depth == 1 && colonIdx < 0 -> colonIdx = i
            }
            i++
        }
        return null
    }
}
