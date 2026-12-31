package dev.mazewall.sbob.core.internal

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonObject

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal enum class RuntimeTraceFormat {
    PROFILE_DOCUMENT_V1,
    JVM_ENRICHER_OBSERVATIONS,
    KUBESCAPE_MERGED_ENRICHMENT,
    IG_STACK_EVENTS,
    KUBESCAPE_CONTAINER_PROFILE_CRD,
}

internal data class ClassifiedTraceResult(
    val format: RuntimeTraceFormat,
    val rootObject: JsonObject? = null,
    val igEvents: List<JsonObject>? = null,
)

/** Classifies untrusted runtime trace JSON, NDJSON, or Kubescape CRD YAML payloads. */
internal object TraceFormatClassifier {
    fun classify(rawPayload: String): RuntimeTraceFormat = classifyWithParsed(rawPayload).format

    internal fun classifyWithParsed(rawPayload: String): ClassifiedTraceResult {
        if (rawPayload.length > JvmEnricherDocumentParser.MAX_TRACE_BYTES) {
            JvmEnricherDocumentParser.invalidConfig(
                "Runtime trace payload exceeds maximum size of ${JvmEnricherDocumentParser.MAX_TRACE_BYTES} characters",
            )
        }
        val trimmed = rawPayload.trim()
        if (trimmed.isEmpty()) {
            JvmEnricherDocumentParser.invalidConfig("Runtime trace payload is blank")
        }
        return when {
            trimmed.startsWith("[") ->
                ClassifiedTraceResult(
                    format = RuntimeTraceFormat.IG_STACK_EVENTS,
                    igEvents = IgStackEventParser.parseEventsOrThrow(trimmed),
                )
            !trimmed.startsWith("{") -> {
                if (KubescapeCrdDocumentParser.looksLikeYamlCrd(trimmed)) {
                    ClassifiedTraceResult(format = RuntimeTraceFormat.KUBESCAPE_CONTAINER_PROFILE_CRD)
                } else {
                    JvmEnricherDocumentParser.invalidConfig(
                        "Runtime trace payload must be a JSON object, JSON array, NDJSON stream, " +
                            "or Kubescape ContainerProfile/ApplicationProfile YAML",
                    )
                }
            }
            else -> classifyJsonObjectOrNdjson(trimmed)
        }
    }

    private fun classifyJsonObjectOrNdjson(trimmed: String): ClassifiedTraceResult {
        val singleElement =
            try {
                JvmEnricherDocumentParser.json.parseToJsonElement(trimmed)
            } catch (ex: SerializationException) {
                if (IgStackEventParser.looksLikeMultiLineNdjson(trimmed)) {
                    return ClassifiedTraceResult(
                        format = RuntimeTraceFormat.IG_STACK_EVENTS,
                        igEvents = IgStackEventParser.parseEventsOrThrow(trimmed),
                    )
                }
                JvmEnricherDocumentParser.invalidConfig(
                    "Malformed runtime trace JSON: ${ex.message ?: "parse error"}",
                    cause = ex,
                )
            }
        val obj =
            singleElement as? JsonObject
                ?: JvmEnricherDocumentParser.invalidConfig(
                    "Expected JSON object, JSON array, or NDJSON stream for runtime trace payload",
                )
        val hasBehaviorObject = obj["behavior"] is JsonObject
        return when {
            KubescapeCrdDocumentParser.isKubescapeCrdJsonObject(obj) ->
                ClassifiedTraceResult(format = RuntimeTraceFormat.KUBESCAPE_CONTAINER_PROFILE_CRD, rootObject = obj)
            obj.containsKey("workloads") ->
                ClassifiedTraceResult(format = RuntimeTraceFormat.KUBESCAPE_MERGED_ENRICHMENT, rootObject = obj)
            obj.containsKey("containers") || obj.containsKey("observations") ->
                ClassifiedTraceResult(format = RuntimeTraceFormat.JVM_ENRICHER_OBSERVATIONS, rootObject = obj)
            hasBehaviorObject ->
                ClassifiedTraceResult(format = RuntimeTraceFormat.PROFILE_DOCUMENT_V1, rootObject = obj)
            IgStackEventParser.looksLikeIgEvent(obj) ->
                ClassifiedTraceResult(format = RuntimeTraceFormat.IG_STACK_EVENTS, igEvents = listOf(obj))
            else ->
                JvmEnricherDocumentParser.invalidConfig(
                    "Unrecognized runtime trace JSON schema (keys: ${obj.keys.sorted()})",
                )
        }
    }
}
