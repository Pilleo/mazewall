package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.internal.JvmEnricherDocumentParser.str
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `mw-kubescape-merge` `EnrichmentDocument` JSON
 * (`workloads[].matched_observations[].observation` + `workloads[].unmatched_observations[]`).
 */
internal object KubescapeEnrichmentDocumentParser {
    fun parse(
        rawJson: String,
        containerName: String? = null,
    ): List<RuntimeObservation> {
        val root = JvmEnricherDocumentParser.parseJsonObjectOrThrow(rawJson, "mw-kubescape-merge EnrichmentDocument")
        val workloadsArray =
            root["workloads"] as? JsonArray
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Expected 'workloads' JSON array in mw-kubescape-merge EnrichmentDocument",
                )
        val workloads = workloadsArray.mapNotNull { it as? JsonObject }
        val normalizedTarget = containerName?.trim()?.takeIf(String::isNotEmpty)
        val selected = selectWorkloads(workloads, normalizedTarget)
        return selected.flatMap(::extractWorkloadObservations)
    }

    private fun selectWorkloads(
        workloads: List<JsonObject>,
        requestedName: String?,
    ): List<JsonObject> {
        if (requestedName != null) {
            // Prefer exact identity.container_name match before falling back to partition_key/container_id/pod_uid.
            val exactContainerMatches = workloads.filter { identityContainerName(it) == requestedName }
            if (exactContainerMatches.isNotEmpty()) {
                return exactContainerMatches
            }
            return JvmEnricherDocumentParser.selectContainers(
                items = workloads,
                requestedName = requestedName,
                formatLabel = "mw-kubescape-merge EnrichmentDocument",
                primaryNameOf = ::workloadLabel,
                matchesName = { obj, target ->
                    obj.str("partition_key") == target ||
                        obj.str("container_id") == target ||
                        obj.str("pod_uid") == target
                },
            )
        }
        return JvmEnricherDocumentParser.selectContainers(
            items = workloads,
            requestedName = null,
            formatLabel = "mw-kubescape-merge EnrichmentDocument",
            primaryNameOf = ::workloadLabel,
            matchesName = { _, _ -> false },
        )
    }

    private fun extractWorkloadObservations(workload: JsonObject): List<RuntimeObservation> {
        val matched =
            (workload["matched_observations"] as? JsonArray)
                ?.mapNotNull { elem ->
                    ((elem as? JsonObject)?.get("observation") as? JsonObject)
                        ?.let(JvmEnricherDocumentParser::decodeObservation)
                }.orEmpty()
        val unmatched =
            (workload["unmatched_observations"] as? JsonArray)
                ?.mapNotNull { elem ->
                    (elem as? JsonObject)?.let(JvmEnricherDocumentParser::decodeObservation)
                }.orEmpty()
        return matched + unmatched
    }

    private fun identityContainerName(workload: JsonObject): String? = (workload["identity"] as? JsonObject)?.str("container_name")?.takeIf(String::isNotBlank)

    private fun workloadLabel(workload: JsonObject): String? =
        identityContainerName(workload)
            ?: workload.str("partition_key")?.takeIf(String::isNotBlank)
            ?: workload.str("container_id")?.takeIf(String::isNotBlank)
            ?: workload.str("pod_uid")?.takeIf(String::isNotBlank)
}
