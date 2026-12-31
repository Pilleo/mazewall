package dev.mazewall.sbob.core.internal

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
import java.util.IdentityHashMap
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * XXE-safe static analyzer over Logback, Log4j2 (XML/YAML/JSON/Properties), and JUL/JBoss
 * `logging.properties` descriptors to detect file/network appenders and fail closed on dynamic
 * `<include>` or `${...}` class injection.
 */
internal object LoggingStructuredConfigInspector {
    private const val UTF8_BOM = "\uFEFF"
    private const val NODE_COUNT_CAP = BoundedYamlConfigLoader.MAX_EXPANDED_NODES + 1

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
            LoggingConfigAnalyzer.throwConfigFailure("Logging JSON nesting exceeds limit (${LoggingConfigAnalyzer.MAX_WALK_DEPTH}) in '$path'", null)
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
        val text = content.removePrefix(UTF8_BOM)
        val settings =
            LoadSettings
                .builder()
                .setAllowDuplicateKeys(false)
                .setAllowRecursiveKeys(false)
                .setCodePointLimit(LoggingConfigAnalyzer.MAX_CONFIG_BYTES)
                .setMaxAliasesForCollections(LoggingConfigAnalyzer.MAX_YAML_ALIASES)
                .build()
        BoundedYamlConfigLoader.verifyYamlEvents(
            text,
            settings,
            LoggingConfigAnalyzer.MAX_WALK_DEPTH,
            maxAliases = LoggingConfigAnalyzer.MAX_YAML_ALIASES,
        ) { msg, cause ->
            LoggingConfigAnalyzer.throwConfigFailure("Logging YAML '$path': $msg", cause)
        }
        val root =
            try {
                Load(settings).loadFromString(text)
            } catch (ex: YamlEngineException) {
                LoggingConfigAnalyzer.throwConfigFailure("Malformed logging YAML '$path'", ex)
            } catch (ex: IllegalArgumentException) {
                LoggingConfigAnalyzer.throwConfigFailure("Malformed logging YAML '$path'", ex)
            }
        val state = YamlWalkState(path, findings)
        val _ = walkYamlValue(root, depth = 0, state = state)
    }

    private data class SubtreeStats(
        val height: Int,
        val saturatedNodes: Int,
    )

    private class YamlWalkState(
        val path: String,
        val findings: LoggingConfigAnalyzer.MutableFindings,
        val activeStack: IdentityHashMap<Any, Boolean> = IdentityHashMap(),
        val memoSubtree: IdentityHashMap<Any, SubtreeStats> = IdentityHashMap(),
        val protocolCache: IdentityHashMap<Map<*, *>, String> = IdentityHashMap(),
        var expandedNodes: Int = 0,
    )

    private fun saturatedAdd(
        a: Int,
        b: Int,
        cap: Int,
    ): Int = if (b >= cap - a) cap else a + b

    private fun accountExpandedNodes(
        delta: Int,
        state: YamlWalkState,
    ) {
        state.expandedNodes = saturatedAdd(state.expandedNodes, delta, NODE_COUNT_CAP)
        if (state.expandedNodes > BoundedYamlConfigLoader.MAX_EXPANDED_NODES) {
            LoggingConfigAnalyzer.throwConfigFailure(
                "Logging YAML node count exceeds limit (${BoundedYamlConfigLoader.MAX_EXPANDED_NODES}) in '${state.path}'",
                null,
            )
        }
    }

    private fun checkYamlDepth(
        depth: Int,
        path: String,
    ) {
        if (depth > LoggingConfigAnalyzer.MAX_WALK_DEPTH) {
            LoggingConfigAnalyzer.throwConfigFailure(
                "Logging YAML nesting exceeds limit (${LoggingConfigAnalyzer.MAX_WALK_DEPTH}) in '$path'",
                null,
            )
        }
    }

    private fun walkYamlValue(
        value: Any?,
        depth: Int,
        state: YamlWalkState,
    ): Int {
        checkYamlDepth(depth, state.path)
        return when (value) {
            is Map<*, *> -> walkYamlContainer(value, depth, state) { walkYamlMap(value, depth, state) }
            is List<*> -> walkYamlContainer(value, depth, state) { walkYamlList(value, depth, state) }
            is String -> {
                LoggingConfigAnalyzer.rejectJndiLookup(value, "YAML value", state.path)
                0
            }
            null, is Number, is Boolean -> 0
            else ->
                LoggingConfigAnalyzer.throwConfigFailure(
                    "Unsupported YAML value type '${value::class.java.name}' in '${state.path}'",
                    null,
                )
        }
    }

    private fun walkYamlContainer(
        container: Any,
        depth: Int,
        state: YamlWalkState,
        body: () -> Int,
    ): Int {
        state.memoSubtree[container]?.let { cached ->
            checkYamlDepth(depth + cached.height, state.path)
            accountExpandedNodes(cached.saturatedNodes, state)
            return cached.height
        }
        val nodesBefore = state.expandedNodes
        accountExpandedNodes(1, state)
        if (state.activeStack.put(container, java.lang.Boolean.TRUE) != null) {
            LoggingConfigAnalyzer.throwConfigFailure("Logging YAML contains recursive alias cycle in '${state.path}'", null)
        }
        return try {
            val height = body()
            val subtreeNodes = (state.expandedNodes - nodesBefore).coerceAtMost(NODE_COUNT_CAP)
            state.memoSubtree[container] = SubtreeStats(height, subtreeNodes)
            height
        } finally {
            state.activeStack.remove(container)
        }
    }

    private fun walkYamlList(
        list: List<*>,
        depth: Int,
        state: YamlWalkState,
    ): Int {
        var maxChild = 0
        for (item in list) {
            val childHeight = walkYamlValue(item, depth + 1, state) + 1
            if (childHeight > maxChild) maxChild = childHeight
        }
        return maxChild
    }

    private fun walkYamlMap(
        map: Map<*, *>,
        depth: Int,
        state: YamlWalkState,
    ): Int {
        val protocol = yamlProtocol(map, state.protocolCache)
        var maxChild = 0
        for ((k, v) in map) {
            val childHeight = inspectYamlEntry(k?.toString().orEmpty(), v, protocol, depth, state) + 1
            if (childHeight > maxChild) maxChild = childHeight
        }
        return maxChild
    }

    private fun inspectYamlEntry(
        key: String,
        value: Any?,
        protocol: String?,
        depth: Int,
        state: YamlWalkState,
    ): Int {
        LoggingConfigAnalyzer.rejectJndiLookup(key, "YAML key", state.path)
        LoggingConfigAnalyzer.rejectJndiTagOrType(key, state.path)
        when (value) {
            is List<*> -> value.forEach { item -> state.findings.recordTagOrType(key, yamlProtocol(item as? Map<*, *>, state.protocolCache)) }
            else -> state.findings.recordTagOrType(key, yamlProtocol(value as? Map<*, *>, state.protocolCache))
        }
        return if ((key.equals("type", ignoreCase = true) || key.equals("class", ignoreCase = true)) && value is String) {
            checkYamlDepth(depth + 1, state.path)
            recordTypedValue(key, value, protocol, "YAML", state.path, state.findings)
            0
        } else {
            walkYamlValue(value, depth + 1, state)
        }
    }

    private fun yamlProtocol(
        map: Map<*, *>?,
        cache: IdentityHashMap<Map<*, *>, String>,
    ): String? {
        if (map == null) return null
        val cached = cache[map]
        if (cached != null) {
            return cached.ifEmpty { null }
        }
        // Cache absent/blank protocols with "" so repeated aliased list items remain O(1).
        val computed =
            map.entries
                .firstOrNull { it.key?.toString().equals("protocol", ignoreCase = true) }
                ?.value
                ?.toString()
                ?.trim()
                .orEmpty()
        cache[map] = computed
        return computed.ifEmpty { null }
    }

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
