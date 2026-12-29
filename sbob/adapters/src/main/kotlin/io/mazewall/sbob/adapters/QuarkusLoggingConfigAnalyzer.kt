package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.internal.BoundedYamlConfigLoader
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.StringReader
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bounded analyzer for Quarkus `application*.properties|yml|yaml` descriptors detecting file
 * logging (`quarkus.log.file.*` and named `quarkus.log.handler.file.<name>.*`).
 */
internal object QuarkusLoggingConfigAnalyzer {
    private const val LABEL = "Quarkus logging configuration"
    private const val UTF8_BOM = "\uFEFF"
    private val CONFIG_PATH_PATTERN = Regex("^(?:config/)?application(?:-[A-Za-z0-9._-]+)?\\.(?:properties|ya?ml)$")
    private val PROFILE_PREFIX_PATTERN = Regex("^%([A-Za-z0-9_,-]+)\\.(.+)$")
    private val NAMED_HANDLER_PATTERN = Regex("^quarkus\\.log\\.handler\\.file\\.([^.]+)\\.(enable|enabled|path)$")
    private val PLACEHOLDER_WITH_DEFAULT = Regex("^\\$\\{[^{}:]+:(.*)}$")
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
                val handlerId = named.groupValues[1]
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
        val value = resolveDefaultExpression(rawValue)
        when {
            value == null -> state.explicitlyEnabled = true
            value.equals("true", ignoreCase = true) -> state.explicitlyEnabled = true
            value.equals("false", ignoreCase = true) -> state.explicitlyDisabled = true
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

    /** Returns the default inside `${VAR:default}`, `null` for `${VAR}` with no default, or [rawValue] if literal. */
    private fun resolveDefaultExpression(rawValue: String): String? {
        val trimmed = rawValue.trim()
        val withDefault = PLACEHOLDER_WITH_DEFAULT.matchEntire(trimmed)
        if (withDefault != null) {
            return withDefault.groupValues[1].trim()
        }
        return if ("\${" in trimmed) null else trimmed
    }
}
