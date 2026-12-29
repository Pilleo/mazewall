package io.mazewall.sbob.core.internal

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * XXE-safe static analyzer over Logback, Log4j2 (XML/YAML/JSON/Properties), and JUL/JBoss
 * `logging.properties` descriptors to detect file/network appenders and fail closed on dynamic
 * `<include>` or `${...}` class injection.
 */
internal object LoggingStructuredConfigInspector {
    fun inspectJson(
        content: String,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
    ) {
        val root =
            try {
                LoggingConfigAnalyzer.json.parseToJsonElement(content)
            } catch (ex: SerializationException) {
                LoggingConfigAnalyzer.throwConfigFailure("Malformed logging JSON '$path'", ex)
            } catch (ex: IllegalArgumentException) {
                LoggingConfigAnalyzer.throwConfigFailure("Malformed logging JSON '$path'", ex)
            }
        walkJsonElement(root, path, findings, depth = 0)
    }

    private fun walkJsonElement(
        element: JsonElement,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
        depth: Int,
    ) {
        if (depth > LoggingConfigAnalyzer.MAX_WALK_DEPTH) {
            LoggingConfigAnalyzer.throwConfigFailure("Logging JSON nesting exceeds limit ($LoggingConfigAnalyzer.MAX_WALK_DEPTH) in '$path'", null)
        }
        when (element) {
            is JsonObject -> walkJsonObject(element, path, findings, depth)
            is JsonArray -> element.forEach { walkJsonElement(it, path, findings, depth + 1) }
            is JsonPrimitive -> if (element.isString) LoggingConfigAnalyzer.rejectJndiLookup(element.contentOrNull.orEmpty(), "JSON value", path)
        }
    }

    private fun walkJsonObject(
        obj: JsonObject,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
        depth: Int,
    ) {
        val protocol = (obj["protocol"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.trim()
        for ((key, value) in obj) {
            inspectJsonEntry(key, value, protocol, path, findings, depth)
        }
    }

    private fun inspectJsonEntry(
        key: String,
        value: JsonElement,
        protocol: String?,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
        depth: Int,
    ) {
        LoggingConfigAnalyzer.rejectJndiLookup(key, "JSON key", path)
        LoggingConfigAnalyzer.rejectJndiTagOrType(key, path)
        when (value) {
            is JsonArray -> value.forEach { item -> findings.recordTagOrType(key, extractProtocol(item)) }
            is JsonObject, is JsonPrimitive -> findings.recordTagOrType(key, extractProtocol(value))
        }
        if ((key.equals("type", ignoreCase = true) || key.equals("class", ignoreCase = true)) && value is JsonPrimitive) {
            recordTypedValue(key, value.contentOrNull.orEmpty(), protocol, "JSON", path, findings)
        } else {
            walkJsonElement(value, path, findings, depth + 1)
        }
    }

    private fun extractProtocol(element: JsonElement): String? {
        val raw = (element as? JsonObject)?.get("protocol") as? JsonPrimitive
        return raw?.takeIf { it.isString }?.contentOrNull?.trim()
    }

    fun inspectYaml(
        content: String,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
    ) {
        val settings =
            LoadSettings
                .builder()
                .setAllowDuplicateKeys(false)
                .setAllowRecursiveKeys(false)
                .setCodePointLimit(LoggingConfigAnalyzer.MAX_CONFIG_BYTES)
                .setMaxAliasesForCollections(LoggingConfigAnalyzer.MAX_YAML_ALIASES)
                .build()
        KubescapeCrdDocumentParser.verifyYamlEventDepth(content, settings, LoggingConfigAnalyzer.MAX_WALK_DEPTH) { msg, cause ->
            LoggingConfigAnalyzer.throwConfigFailure("Logging YAML '$path': $msg", cause)
        }
        val root =
            try {
                Load(settings).loadFromString(content)
            } catch (ex: YamlEngineException) {
                LoggingConfigAnalyzer.throwConfigFailure("Malformed logging YAML '$path'", ex)
            } catch (ex: IllegalArgumentException) {
                LoggingConfigAnalyzer.throwConfigFailure("Malformed logging YAML '$path'", ex)
            }
        walkYamlValue(root, path, findings, depth = 0)
    }

    private fun walkYamlValue(
        value: Any?,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
        depth: Int,
    ) {
        if (depth > LoggingConfigAnalyzer.MAX_WALK_DEPTH) {
            LoggingConfigAnalyzer.throwConfigFailure("Logging YAML nesting exceeds limit ($LoggingConfigAnalyzer.MAX_WALK_DEPTH) in '$path'", null)
        }
        when (value) {
            is Map<*, *> -> walkYamlMap(value, path, findings, depth)
            is List<*> -> value.forEach { walkYamlValue(it, path, findings, depth + 1) }
            is String -> LoggingConfigAnalyzer.rejectJndiLookup(value, "YAML value", path)
        }
    }

    private fun walkYamlMap(
        map: Map<*, *>,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
        depth: Int,
    ) {
        val protocol = yamlProtocol(map)
        for ((k, v) in map) {
            inspectYamlEntry(k?.toString().orEmpty(), v, protocol, path, findings, depth)
        }
    }

    private fun inspectYamlEntry(
        key: String,
        value: Any?,
        protocol: String?,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
        depth: Int,
    ) {
        LoggingConfigAnalyzer.rejectJndiLookup(key, "YAML key", path)
        LoggingConfigAnalyzer.rejectJndiTagOrType(key, path)
        when (value) {
            is List<*> -> value.forEach { item -> findings.recordTagOrType(key, yamlProtocol(item as? Map<*, *>)) }
            else -> findings.recordTagOrType(key, yamlProtocol(value as? Map<*, *>))
        }
        if ((key.equals("type", ignoreCase = true) || key.equals("class", ignoreCase = true)) && value is String) {
            recordTypedValue(key, value, protocol, "YAML", path, findings)
        } else {
            walkYamlValue(value, path, findings, depth + 1)
        }
    }

    private fun yamlProtocol(map: Map<*, *>?): String? =
        map
            ?.entries
            ?.firstOrNull { it.key?.toString().equals("protocol", ignoreCase = true) }
            ?.value
            ?.toString()
            ?.trim()

    private fun recordTypedValue(
        key: String,
        rawValue: String,
        protocol: String?,
        format: String,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
    ) {
        val raw = rawValue.trim()
        if (raw.isEmpty()) return
        LoggingConfigAnalyzer.rejectDynamicPlaceholder(raw, "logging $format '$key'", path)
        LoggingConfigAnalyzer.rejectJndiTagOrType(raw, path)
        if (key.equals("class", ignoreCase = true)) findings.recordClass(raw) else findings.recordTagOrType(raw, protocol)
    }

    fun inspectProperties(
        raw: ByteArray,
        path: String,
        findings: LoggingConfigAnalyzer.MutableFindings,
    ) {
        val props = Properties()
        try {
            ByteArrayInputStream(raw).use(props::load)
        } catch (ex: IOException) {
            LoggingConfigAnalyzer.throwConfigFailure("Failed reading logging properties '$path'", ex)
        } catch (ex: IllegalArgumentException) {
            LoggingConfigAnalyzer.throwConfigFailure("Malformed logging properties '$path'", ex)
        }
        val protocols = HashMap<String, String>()
        for (name in props.stringPropertyNames()) {
            if (name.startsWith("appender.") && name.endsWith(".protocol")) {
                val id = name.removePrefix("appender.").removeSuffix(".protocol")
                protocols[id] = props.getProperty(name).trim()
            }
        }
        for (name in props.stringPropertyNames()) {
            inspectPropertyEntry(name, props.getProperty(name).trim(), path, protocols, findings)
        }
    }

    private fun inspectPropertyEntry(
        name: String,
        value: String,
        path: String,
        protocols: Map<String, String>,
        findings: LoggingConfigAnalyzer.MutableFindings,
    ) {
        if (value.isEmpty()) return
        LoggingConfigAnalyzer.rejectJndiLookup(value, "logging property '$name'", path)
        when {
            name.startsWith("appender.") && name.endsWith(".type") -> {
                LoggingConfigAnalyzer.rejectDynamicPlaceholder(value, "logging property '$name'", path)
                LoggingConfigAnalyzer.rejectJndiTagOrType(value, path)
                val id = name.removePrefix("appender.").removeSuffix(".type")
                findings.recordTagOrType(value, protocols[id])
            }
            name == "handlers" || name.endsWith(".handlers") ->
                value
                    .split(LoggingConfigAnalyzer.HANDLER_LIST_SEPARATOR)
                    .map(String::trim)
                    .filter(String::isNotEmpty)
                    .forEach { handler ->
                        LoggingConfigAnalyzer.rejectDynamicPlaceholder(handler, "logging property '$name'", path)
                        LoggingConfigAnalyzer.rejectJndiTagOrType(handler, path)
                        if ('.' in handler) findings.recordClass(handler)
                    }
            name.startsWith("handler.") && (name.count { it == '.' } == 1 || name.endsWith(".class")) -> {
                LoggingConfigAnalyzer.rejectDynamicPlaceholder(value, "logging property '$name'", path)
                LoggingConfigAnalyzer.rejectJndiTagOrType(value, path)
                if ('.' in value) findings.recordClass(value)
            }
        }
    }
}
