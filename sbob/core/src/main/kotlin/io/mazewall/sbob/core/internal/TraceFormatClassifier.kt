package io.mazewall.sbob.core.internal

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

/** Classifies untrusted runtime trace JSON, NDJSON, or Kubescape CRD YAML payloads. */
internal object TraceFormatClassifier {
    fun classify(rawPayload: String): RuntimeTraceFormat {
        val trimmed = rawPayload.trim()
        if (trimmed.isEmpty()) {
            JvmEnricherDocumentParser.invalidConfig("Runtime trace payload is blank")
        }
        return when {
            trimmed.startsWith("[") -> {
                val _ = IgStackEventParser.parseEventsOrThrow(trimmed)
                RuntimeTraceFormat.IG_STACK_EVENTS
            }
            !trimmed.startsWith("{") -> {
                if (KubescapeCrdDocumentParser.looksLikeYamlCrd(trimmed)) {
                    RuntimeTraceFormat.KUBESCAPE_CONTAINER_PROFILE_CRD
                } else {
                    JvmEnricherDocumentParser.invalidConfig(
                        "Runtime trace payload must be a JSON object, JSON array, NDJSON stream, or Kubescape ContainerProfile/ApplicationProfile YAML",
                    )
                }
            }
            else -> classifyJsonObjectOrNdjson(trimmed)
        }
    }

    private fun classifyJsonObjectOrNdjson(trimmed: String): RuntimeTraceFormat {
        val singleElement =
            try {
                JvmEnricherDocumentParser.json.parseToJsonElement(trimmed)
            } catch (_: SerializationException) {
                // Multi-line NDJSON fails single-document parsing due to trailing tokens.
                val _ = IgStackEventParser.parseEventsOrThrow(trimmed)
                return RuntimeTraceFormat.IG_STACK_EVENTS
            }
        val obj =
            singleElement as? JsonObject
                ?: JvmEnricherDocumentParser.invalidConfig(
                    "Expected JSON object, JSON array, or NDJSON stream for runtime trace payload",
                )
        val hasBehaviorObject = obj["behavior"] is JsonObject
        return when {
            KubescapeCrdDocumentParser.isKubescapeCrdJsonObject(obj) -> RuntimeTraceFormat.KUBESCAPE_CONTAINER_PROFILE_CRD
            obj.containsKey("workloads") -> RuntimeTraceFormat.KUBESCAPE_MERGED_ENRICHMENT
            obj.containsKey("containers") || obj.containsKey("observations") -> RuntimeTraceFormat.JVM_ENRICHER_OBSERVATIONS
            hasBehaviorObject -> RuntimeTraceFormat.PROFILE_DOCUMENT_V1
            IgStackEventParser.looksLikeIgEvent(obj) -> RuntimeTraceFormat.IG_STACK_EVENTS
            else ->
                JvmEnricherDocumentParser.invalidConfig(
                    "Unrecognized runtime trace JSON schema (keys: ${obj.keys.sorted()})",
                )
        }
    }
}
