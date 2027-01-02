package dev.mazewall.sbob.schema.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import org.snakeyaml.engine.v2.api.Dump
import org.snakeyaml.engine.v2.api.DumpSettings
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.api.RepresentToNode
import org.snakeyaml.engine.v2.common.FlowStyle
import org.snakeyaml.engine.v2.common.ScalarStyle
import org.snakeyaml.engine.v2.events.AliasEvent
import org.snakeyaml.engine.v2.events.MappingEndEvent
import org.snakeyaml.engine.v2.events.MappingStartEvent
import org.snakeyaml.engine.v2.events.SequenceEndEvent
import org.snakeyaml.engine.v2.events.SequenceStartEvent
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import org.snakeyaml.engine.v2.nodes.Tag
import org.snakeyaml.engine.v2.parser.ParserImpl
import org.snakeyaml.engine.v2.representer.StandardRepresenter
import org.snakeyaml.engine.v2.scanner.StreamReader
import java.util.Locale

internal object YamlSupport {
    private const val MAX_YAML_CODE_POINTS = 4 * 1024 * 1024
    private const val MAX_YAML_DEPTH = 256
    private const val MAX_YAML_EVENTS = 250_000
    private const val MAX_YAML_ALIASES = 0
    private const val DUMP_WIDTH = 120

    private val jsonFormat = Json {
        prettyPrint = false
        encodeDefaults = true
    }

    private fun newLoadSettings(): LoadSettings =
        LoadSettings
            .builder()
            .setAllowDuplicateKeys(false)
            .setAllowRecursiveKeys(false)
            .setMaxAliasesForCollections(MAX_YAML_ALIASES)
            .setCodePointLimit(MAX_YAML_CODE_POINTS)
            .build()

    private fun verifyYamlEventLimits(
        yaml: String,
        sourceName: String,
        settings: LoadSettings,
    ) {
        var depth = 0
        var eventCount = 0
        var aliasCount = 0
        try {
            val parser = ParserImpl(settings, StreamReader(settings, yaml))
            while (parser.hasNext()) {
                val event = parser.next()
                eventCount++
                if (eventCount > MAX_YAML_EVENTS) {
                    throwInvalidConfig("$sourceName YAML event count exceeds maximum limit of $MAX_YAML_EVENTS")
                }
                when (event) {
                    is AliasEvent -> {
                        aliasCount++
                        if (aliasCount > MAX_YAML_ALIASES) {
                            throwInvalidConfig("$sourceName YAML alias count exceeds maximum limit of $MAX_YAML_ALIASES")
                        }
                    }
                    is MappingStartEvent, is SequenceStartEvent -> {
                        depth++
                        if (depth > MAX_YAML_DEPTH) {
                            throwInvalidConfig("$sourceName YAML nesting depth exceeds maximum limit of $MAX_YAML_DEPTH")
                        }
                    }
                    is MappingEndEvent, is SequenceEndEvent -> depth = (depth - 1).coerceAtLeast(0)
                    else -> Unit
                }
            }
        } catch (ex: YamlEngineException) {
            throwParseFailure(sourceName, ex)
        } catch (ex: IllegalArgumentException) {
            throwParseFailure(sourceName, ex)
        }
    }

    private fun throwInvalidConfig(message: String): Nothing = throw invalidConfig(message)

    private fun throwParseFailure(
        sourceName: String,
        ex: Throwable,
    ): Nothing =
        throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "Failed to parse $sourceName YAML: ${ex.message.orEmpty()}",
            cause = ex,
        )

    private fun newDumper(): Dump {
        val settings =
            DumpSettings
                .builder()
                .setDefaultFlowStyle(FlowStyle.BLOCK)
                .setDefaultScalarStyle(ScalarStyle.PLAIN)
                .setIndent(2)
                .setIndicatorIndent(2)
                .setIndentWithIndicator(true)
                .setWidth(DUMP_WIDTH)
                .setSplitLines(false)
                .build()
        return Dump(settings, DeterministicRepresenter(settings))
    }

    fun loadRootMap(
        yaml: String,
        sourceName: String,
    ): Map<String, Any?> {
        val settings = newLoadSettings()
        verifyYamlEventLimits(yaml, sourceName, settings)
        val parsed =
            try {
                Load(settings).loadFromString(yaml)
            } catch (ex: YamlEngineException) {
                throwParseFailure(sourceName, ex)
            } catch (ex: IllegalArgumentException) {
                throwParseFailure(sourceName, ex)
            }
        return toStringKeyMap(parsed)
            ?: throwInvalidConfig("$sourceName must decode to a YAML mapping")
    }

    fun dumpYaml(model: Map<String, Any?>): String {
        val uniqueTree = deepCopyCollections(model)
        val dumped = newDumper().dumpToString(uniqueTree)
        return if (dumped.endsWith('\n')) dumped else "$dumped\n"
    }

    private fun deepCopyCollections(value: Any?): Any? =
        when (value) {
            is Map<*, *> -> {
                val copy = LinkedHashMap<Any?, Any?>(value.size)
                for ((k, v) in value) {
                    copy[k] = deepCopyCollections(v)
                }
                copy
            }
            is List<*> -> {
                val copy = ArrayList<Any?>(value.size)
                for (item in value) {
                    copy.add(deepCopyCollections(item))
                }
                copy
            }
            else -> value
        }

    fun toJsonElement(value: Any?): JsonElement =
        when (value) {
            null -> JsonNull
            is JsonElement -> value
            is Boolean -> JsonPrimitive(value)
            is Number -> JsonPrimitive(value)
            is String -> JsonPrimitive(value)
            is List<*> -> JsonArray(value.map { toJsonElement(it) })
            is Map<*, *> -> mapToJsonObject(value)
            else -> throw invalidConfig("Unsupported YAML scalar type '${value::class.qualifiedName ?: value::class.simpleName}'")
        }

    fun fromJsonElement(element: JsonElement): Any? =
        when (element) {
            is JsonNull -> null
            is JsonPrimitive -> primitiveValue(element)
            is JsonArray -> element.map { fromJsonElement(it) }
            is JsonObject -> element.entries.sortedBy { it.key }.associate { it.key to fromJsonElement(it.value) }
        }

    fun encodeCanonicalJson(element: JsonElement): String = jsonFormat.encodeToString(element)

    fun extractExtra(
        raw: Map<String, Any?>,
        knownKeys: Set<String>,
    ): Map<String, JsonElement> {
        val extra = linkedMapOf<String, JsonElement>()
        for (key in raw.keys.sorted()) {
            if (key !in knownKeys) {
                extra[key] = toJsonElement(raw[key])
            }
        }
        return extra
    }

    fun mergeExtra(
        target: MutableMap<String, Any?>,
        extra: Map<String, JsonElement>,
    ) {
        for (key in extra.keys.sorted()) {
            target[key] = fromJsonElement(extra.getValue(key))
        }
    }

    private fun mapToJsonObject(raw: Map<*, *>): JsonObject {
        val entries = linkedMapOf<String, JsonElement>()
        for ((k, v) in raw) {
            val key =
                k as? String
                    ?: throw invalidConfig("YAML map keys must be strings, got '${k?.let { it::class.simpleName } ?: "null"}'")
            entries[key] = toJsonElement(v)
        }
        return JsonObject(entries)
    }

    private fun primitiveValue(element: JsonPrimitive): Any {
        val boolVal = element.booleanOrNull
        val longVal = element.longOrNull
        val doubleVal = element.doubleOrNull
        return when {
            element.isString -> element.content
            boolVal != null -> boolVal
            longVal != null -> longVal
            doubleVal != null -> doubleVal
            else -> element.content
        }
    }

    private class DeterministicRepresenter(
        settings: DumpSettings,
    ) : StandardRepresenter(settings) {
        init {
            representers[String::class.java] = RepresentToNode { data ->
                val str = data as String
                val style =
                    if (needsDoubleQuotes(str)) {
                        ScalarStyle.DOUBLE_QUOTED
                    } else {
                        ScalarStyle.PLAIN
                    }
                representScalar(Tag.STR, str, style)
            }
        }

        private fun needsDoubleQuotes(value: String): Boolean {
            if (value.isEmpty() || value.lowercase(Locale.ROOT) in reservedWords) {
                return true
            }
            val first = value.first()
            val hasEdgeWhitespace = first.isWhitespace() || value.last().isWhitespace()
            val unsafeStart = first.isDigit() || first == '+' || first == '-' || first in yamlIndicatorPrefixes
            val unsafeBody =
                value.endsWith(':') ||
                    value.contains(": ") ||
                    value.contains(" #") ||
                    value.any { ch -> ch == '\n' || ch == '\r' || ch == '\t' }
            return hasEdgeWhitespace || unsafeStart || unsafeBody
        }

        private companion object {
            val reservedWords = setOf(
                "true",
                "false",
                "null",
                "yes",
                "no",
                "on",
                "off",
                "~",
                ".inf",
                "-.inf",
                "+.inf",
                ".nan",
            )
            val yamlIndicatorPrefixes = setOf(
                ':',
                '*',
                '@',
                '{',
                '[',
                '}',
                ']',
                ',',
                '&',
                '!',
                '?',
                '>',
                '|',
                '%',
                '`',
                '\'',
                '"',
                '#',
                '.',
            )
        }
    }
}

internal fun toStringKeyMap(raw: Any?): Map<String, Any?>? {
    val map = raw as? Map<*, *> ?: return null
    val result = LinkedHashMap<String, Any?>(map.size)
    for ((k, v) in map) {
        val key =
            k as? String
                ?: throw invalidConfig("YAML map keys must be strings, got '${k?.let { it::class.simpleName } ?: "null"}'")
        result[key] = v
    }
    return result
}

internal fun Map<String, Any?>.requireAllowedKeys(
    allowed: Set<String>,
    context: String,
) {
    val unknown = keys.firstOrNull { it !in allowed } ?: return
    throw invalidConfig("Unknown key '$unknown' in $context")
}

internal fun Map<String, Any?>.requireString(
    key: String,
    context: String,
): String {
    val raw = this[key] ?: throw invalidConfig("Missing required key '$key' in $context")
    return raw as? String ?: throw invalidConfig("Key '$key' in $context must be a string")
}

internal fun Map<String, Any?>.optionalString(key: String): String? =
    when (val raw = this[key]) {
        null -> null
        is String -> raw
        else -> throw invalidConfig("Key '$key' must be a string")
    }

internal fun Map<String, Any?>.optionalBoolean(key: String): Boolean? =
    when (val value = this[key]) {
        null -> null
        is Boolean -> value
        else -> throw invalidConfig("Key '$key' must be a boolean")
    }

internal fun Map<String, Any?>.optionalInt(key: String): Int? = this[key]?.let { value -> requireExactInt(value, "Key '$key' must be an exact integer in Int range") }

internal fun requireExactInt(
    value: Any?,
    errorMessage: String,
): Int =
    when (value) {
        is Byte -> value.toInt()
        is Short -> value.toInt()
        is Int -> value
        is Long ->
            if (value in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) {
                value.toInt()
            } else {
                throw invalidConfig(errorMessage)
            }
        is java.math.BigInteger ->
            try {
                value.intValueExact()
            } catch (_: ArithmeticException) {
                throw invalidConfig(errorMessage)
            }
        else -> throw invalidConfig(errorMessage)
    }

internal fun Map<String, Any?>.requireStringList(
    key: String,
    context: String,
): List<String> {
    if (key !in this || this[key] == null) {
        throw invalidConfig("Missing required key '$key' in $context")
    }
    return optionalStringList(key)
}

internal fun Map<String, Any?>.optionalStringList(key: String): List<String> {
    val raw = this[key] ?: return emptyList()
    val list = raw as? List<*> ?: throw invalidConfig("Key '$key' must be a list")
    return list.map { element ->
        element as? String ?: throw invalidConfig("Elements of '$key' must be strings")
    }
}

internal fun Map<String, Any?>.optionalStringMap(key: String): Map<String, String> {
    val raw = this[key] ?: return emptyMap()
    val map = raw as? Map<*, *> ?: throw invalidConfig("Key '$key' must be a map")
    return map.entries.associate { (k, v) ->
        requireStringScalar(k, "Keys of '$key' must be strings") to
            requireStringScalar(v, "Values of '$key' must be strings")
    }
}

private fun requireStringScalar(
    value: Any?,
    errorMessage: String,
): String = value as? String ?: throw invalidConfig(errorMessage)

internal fun Map<String, Any?>.optionalMapList(key: String): List<Map<String, Any?>> {
    val raw = this[key] ?: return emptyList()
    val list = raw as? List<*> ?: throw invalidConfig("Key '$key' must be a list of maps")
    return list.map { entry ->
        toStringKeyMap(entry) ?: throw invalidConfig("Element of '$key' must be a map")
    }
}

internal fun Map<String, Any?>.optionalMap(key: String): Map<String, Any?>? {
    val raw = this[key] ?: return null
    return toStringKeyMap(raw) ?: throw invalidConfig("Key '$key' must be a map")
}

internal fun invalidConfig(message: String): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
