package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.RuntimeObservation
import dev.mazewall.sbob.core.internal.JvmEnricherDocumentParser.invalidConfig
import dev.mazewall.sbob.core.internal.JvmEnricherDocumentParser.str
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `mw-ig-enricher` NDJSON (`schema: "mw-ig-event.v1"`) and
 * standard Inspektor Gadget `ig -o json` events (NDJSON or JSON array `[...]`).
 */
internal object IgStackEventParser {
    private const val MW_IG_EVENT_SCHEMA = "mw-ig-event.v1"
    private val extraPathKeys = listOf("fname", "filename", "fpath")
    private val extraFlagKeys = listOf("flags", "flagsRaw")
    private val extraFrameKeys = listOf("ustack", "user_stack")

    fun looksLikeIgEvent(obj: JsonObject): Boolean =
        obj.str("schema") == MW_IG_EVENT_SCHEMA ||
            obj.containsKey("ustack") ||
            obj.containsKey("user_stack") ||
            (obj.containsKey("syscall") && hasIgContextField(obj))

    private fun hasIgContextField(obj: JsonObject): Boolean =
        obj.containsKey("frames") ||
            obj.containsKey("k8s") ||
            obj.containsKey("runtime") ||
            obj.containsKey("k8s.containerName") ||
            obj.containsKey("runtime.containerName") ||
            obj.containsKey("path") ||
            extraPathKeys.any(obj::containsKey)

    fun parse(
        rawJson: String,
        containerName: String? = null,
    ): List<RuntimeObservation> = parse(parseEventsOrThrow(rawJson), containerName)

    internal fun parse(
        events: List<JsonObject>,
        containerName: String? = null,
    ): List<RuntimeObservation> {
        if (events.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "IG stack event trace contains no events",
            )
        }
        val normalizedTarget = containerName?.trim()?.takeIf(String::isNotEmpty)
        val selected = selectEventContainers(events, normalizedTarget)
        return selected.map { obj ->
            JvmEnricherDocumentParser.decodeObservation(
                obj = obj,
                extraPathKeys = extraPathKeys,
                extraFlagKeys = extraFlagKeys,
                extraFrameKeys = extraFrameKeys,
            )
        }
    }

    internal fun parseEventsOrThrow(rawJson: String): List<JsonObject> {
        if (rawJson.length > JvmEnricherDocumentParser.MAX_TRACE_BYTES) {
            invalidConfig("IG stack event payload exceeds maximum size of ${JvmEnricherDocumentParser.MAX_TRACE_BYTES} characters")
        }
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty()) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "IG stack event payload is blank")
        }
        return when {
            trimmed.startsWith("[") -> parseJsonArray(trimmed)
            trimmed.startsWith("{") -> parseSingleObjectOrNdjson(trimmed)
            else -> parseNdjsonLines(trimmed)
        }
    }

    private fun parseSingleObjectOrNdjson(trimmed: String): List<JsonObject> {
        val single =
            try {
                JvmEnricherDocumentParser.json.parseToJsonElement(trimmed)
            } catch (ex: SerializationException) {
                if (looksLikeMultiLineNdjson(trimmed)) {
                    return parseNdjsonLines(trimmed)
                }
                invalidConfig("Malformed IG JSON object: ${ex.message ?: "parse error"}", cause = ex)
            }
        val obj = single as? JsonObject ?: invalidConfig("Expected JSON object for IG event payload")
        if (!looksLikeIgEvent(obj)) {
            invalidConfig("Unrecognized IG JSON event shape (keys: ${obj.keys.sorted()})")
        }
        return listOf(obj)
    }

    internal fun looksLikeMultiLineNdjson(trimmed: String): Boolean {
        val hasNewline = '\n' in trimmed || '\r' in trimmed
        val firstLine = if (hasNewline) trimmed.lineSequence().map(String::trim).firstOrNull(String::isNotEmpty) else null
        return if (firstLine != null && firstLine.startsWith('{') && firstLine.endsWith('}')) {
            try {
                JvmEnricherDocumentParser.json.parseToJsonElement(firstLine) is JsonObject
            } catch (_: SerializationException) {
                false
            }
        } else {
            false
        }
    }

    private fun parseJsonArray(trimmed: String): List<JsonObject> {
        val element =
            try {
                JvmEnricherDocumentParser.json.parseToJsonElement(trimmed)
            } catch (ex: SerializationException) {
                invalidConfig("Malformed IG JSON array: ${ex.message ?: "parse error"}", cause = ex)
            }
        val array = element as? JsonArray ?: invalidConfig("Expected JSON array for IG event payload")
        if (array.isEmpty()) {
            invalidConfig("Empty JSON array is not a recognized runtime trace format")
        }
        if (array.size > JvmEnricherDocumentParser.MAX_TRACE_EVENTS) {
            invalidConfig("IG JSON array exceeds max limit of ${JvmEnricherDocumentParser.MAX_TRACE_EVENTS} events")
        }
        return array.mapIndexed { index, elem ->
            val obj = elem as? JsonObject ?: invalidConfig("IG JSON array element at index $index must be a JSON object")
            if (!looksLikeIgEvent(obj)) {
                invalidConfig("Unrecognized IG JSON event shape at index $index (keys: ${obj.keys.sorted()})")
            }
            obj
        }
    }

    private fun parseNdjsonLines(trimmed: String): List<JsonObject> {
        val out = mutableListOf<JsonObject>()
        val lines =
            trimmed
                .lineSequence()
                .map(String::trim)
                .filter(String::isNotEmpty)
                .withIndex()
        for ((lineIdx, line) in lines) {
            if (out.size >= JvmEnricherDocumentParser.MAX_TRACE_EVENTS) {
                invalidConfig("IG NDJSON stream exceeds max limit of ${JvmEnricherDocumentParser.MAX_TRACE_EVENTS} events")
            }
            val elem =
                try {
                    JvmEnricherDocumentParser.json.parseToJsonElement(line)
                } catch (ex: SerializationException) {
                    invalidConfig("Malformed IG NDJSON line ${lineIdx + 1}: ${ex.message ?: "parse error"}", cause = ex)
                }
            val obj = elem as? JsonObject ?: invalidConfig("IG NDJSON line ${lineIdx + 1} must be a JSON object")
            if (!looksLikeIgEvent(obj)) {
                invalidConfig("Unrecognized IG NDJSON event shape at line ${lineIdx + 1} (keys: ${obj.keys.sorted()})")
            }
            out.add(obj)
        }
        return out
    }

    private fun selectEventContainers(
        events: List<JsonObject>,
        requestedName: String?,
    ): List<JsonObject> =
        if (requestedName != null) {
            selectNamedContainerEvents(events, requestedName)
        } else {
            val distinctContainers = events.map { extractContainerGroupKey(it) ?: "<unattributed>" }.distinct()
            if (distinctContainers.size > 1) {
                invalidConfig("Multiple containers found in IG stack events (${distinctContainers.sorted()}); specify --container <name>")
            }
            events
        }

    private fun selectNamedContainerEvents(
        events: List<JsonObject>,
        requestedName: String,
    ): List<JsonObject> {
        val matched =
            events.filter { event ->
                extractContainerGroupKey(event) == requestedName || extractContainerName(event) == requestedName
            }
        if (matched.isEmpty()) {
            val available = events.mapNotNull(::extractContainerGroupKey).distinct().sorted()
            invalidConfig("No IG stack event matched --container '$requestedName' (available: $available)")
        }
        val distinctMatched = matched.map { extractContainerGroupKey(it) ?: "<unattributed>" }.distinct()
        if (distinctMatched.size > 1) {
            invalidConfig(
                "Multiple pods/namespaces matched --container '$requestedName' (${distinctMatched.sorted()}); " +
                    "specify namespace/pod/container",
            )
        }
        return matched
    }

    private fun extractContainerGroupKey(event: JsonObject): String? {
        val name = extractContainerName(event) ?: return null
        val k8s = event["k8s"] as? JsonObject
        val ns =
            event.str("namespace")?.takeIf(String::isNotBlank)
                ?: k8s?.str("namespace")?.takeIf(String::isNotBlank)
                ?: event.str("k8s.namespace")?.takeIf(String::isNotBlank)
        val pod =
            event.str("pod_name")?.takeIf(String::isNotBlank)
                ?: event.str("podName")?.takeIf(String::isNotBlank)
                ?: k8s?.str("podName")?.takeIf(String::isNotBlank)
                ?: event.str("k8s.podName")?.takeIf(String::isNotBlank)
        return listOfNotNull(ns, pod, name).joinToString("/")
    }

    private fun extractContainerName(event: JsonObject): String? =
        event.str("container_name")?.takeIf(String::isNotBlank)
            ?: event.str("containerName")?.takeIf(String::isNotBlank)
            ?: (event["k8s"] as? JsonObject)?.str("containerName")?.takeIf(String::isNotBlank)
            ?: (event["runtime"] as? JsonObject)?.str("containerName")?.takeIf(String::isNotBlank)
            ?: event.str("k8s.containerName")?.takeIf(String::isNotBlank)
            ?: event.str("runtime.containerName")?.takeIf(String::isNotBlank)
}
