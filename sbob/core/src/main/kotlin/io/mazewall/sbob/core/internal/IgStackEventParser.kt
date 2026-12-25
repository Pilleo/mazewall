package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.internal.JvmEnricherDocumentParser.invalidConfig
import io.mazewall.sbob.core.internal.JvmEnricherDocumentParser.str
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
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
    private val extraFrameKeys = listOf("ustack")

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
    ): List<RuntimeObservation> {
        val events = parseEventsOrThrow(rawJson)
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
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty()) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "IG stack event payload is blank")
        }
        return if (trimmed.startsWith("[")) {
            parseJsonArray(trimmed)
        } else {
            parseNdjsonLines(trimmed)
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
        return array.mapIndexed { index, elem ->
            val obj = elem as? JsonObject ?: invalidConfig("IG JSON array element at index $index must be a JSON object")
            if (!looksLikeIgEvent(obj)) {
                invalidConfig("Unrecognized IG JSON event shape at index $index (keys: ${obj.keys.sorted()})")
            }
            obj
        }
    }

    private fun parseNdjsonLines(trimmed: String): List<JsonObject> =
        trimmed
            .lineSequence()
            .map(String::trim)
            .filter(String::isNotEmpty)
            .mapIndexed { lineIdx, line ->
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
                obj
            }.toList()

    private fun selectEventContainers(
        events: List<JsonObject>,
        requestedName: String?,
    ): List<JsonObject> {
        if (requestedName != null) {
            val matched = events.filter { extractContainerName(it) == requestedName }
            if (matched.isEmpty()) {
                val available = events.mapNotNull(::extractContainerName).distinct().sorted()
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "No IG stack event matched --container '$requestedName' (available: $available)",
                )
            }
            return matched
        }
        val distinctContainers = events.map { extractContainerName(it) ?: "<unattributed>" }.distinct()
        if (distinctContainers.size > 1) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Multiple containers found in IG stack events (${distinctContainers.sorted()}); specify --container <name>",
            )
        }
        return events
    }

    private fun extractContainerName(event: JsonObject): String? =
        event.str("container_name")?.takeIf(String::isNotBlank)
            ?: event.str("containerName")?.takeIf(String::isNotBlank)
            ?: (event["k8s"] as? JsonObject)?.str("containerName")?.takeIf(String::isNotBlank)
            ?: (event["runtime"] as? JsonObject)?.str("containerName")?.takeIf(String::isNotBlank)
            ?: event.str("k8s.containerName")?.takeIf(String::isNotBlank)
            ?: event.str("runtime.containerName")?.takeIf(String::isNotBlank)
}
