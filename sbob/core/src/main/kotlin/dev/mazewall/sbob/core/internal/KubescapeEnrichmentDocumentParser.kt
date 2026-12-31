package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.RuntimeObservation
import dev.mazewall.sbob.core.internal.JvmEnricherDocumentParser.invalidConfig
import dev.mazewall.sbob.core.internal.JvmEnricherDocumentParser.str
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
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
    ): List<RuntimeObservation> = parse(JvmEnricherDocumentParser.parseJsonObjectOrThrow(rawJson, "mw-kubescape-merge EnrichmentDocument"), containerName)

    internal fun parse(
        root: JsonObject,
        containerName: String? = null,
    ): List<RuntimeObservation> {
        val workloadsArray =
            root["workloads"] as? JsonArray
                ?: invalidConfig("Expected 'workloads' JSON array in mw-kubescape-merge EnrichmentDocument")
        val workloads =
            workloadsArray.mapIndexed { idx, elem ->
                elem as? JsonObject
                    ?: invalidConfig("mw-kubescape-merge EnrichmentDocument workloads[$idx] must be a JSON object")
            }
        val normalizedTarget = containerName?.trim()?.takeIf(String::isNotEmpty)
        val selected = selectWorkloads(workloads, normalizedTarget)
        val obs = selected.flatMap(::extractWorkloadObservations)
        if (obs.size > JvmEnricherDocumentParser.MAX_TRACE_EVENTS) {
            invalidConfig(
                "mw-kubescape-merge EnrichmentDocument exceeds max limit of ${JvmEnricherDocumentParser.MAX_TRACE_EVENTS} observations",
            )
        }
        return obs
    }

    private fun selectWorkloads(
        workloads: List<JsonObject>,
        requestedName: String?,
    ): List<JsonObject> {
        val selected =
            if (requestedName != null) {
                val exactContainerMatches = workloads.filter { identityContainerName(it) == requestedName }
                val matched =
                    exactContainerMatches.ifEmpty {
                        JvmEnricherDocumentParser.selectContainers(
                            items = workloads,
                            requestedName = requestedName,
                            formatLabel = "mw-kubescape-merge EnrichmentDocument",
                            primaryNameOf = ::workloadLabel,
                            matchesName = { obj, target ->
                                obj.str("partition_key") == target ||
                                    obj.str("container_id") == target ||
                                    obj.str("cgroup_id")?.takeIf { it != "0" } == target ||
                                    obj.str("pod_uid") == target
                            },
                        )
                    }
                val distinctMatched = matched.mapNotNull(::workloadLabel).distinct()
                if (distinctMatched.size > 1) {
                    invalidConfig(
                        "Multiple workloads matched --container '$requestedName' (${distinctMatched.sorted()}); " +
                            "specify partition_key or container_id",
                    )
                }
                matched
            } else {
                JvmEnricherDocumentParser.selectContainers(
                    items = workloads,
                    requestedName = null,
                    formatLabel = "mw-kubescape-merge EnrichmentDocument",
                    primaryNameOf = ::workloadLabel,
                    matchesName = { _, _ -> false },
                )
            }
        return selected
    }

    private fun extractWorkloadObservations(workload: JsonObject): List<RuntimeObservation> {
        val matched =
            optArray(workload, "matched_observations")
                ?.mapIndexed { idx, elem ->
                    val wrapper =
                        elem as? JsonObject
                            ?: invalidConfig("mw-kubescape-merge matched_observations[$idx] must be a JSON object")
                    val obsObj =
                        wrapper["observation"] as? JsonObject
                            ?: invalidConfig("mw-kubescape-merge matched_observations[$idx].observation must be a JSON object")
                    JvmEnricherDocumentParser.decodeObservation(obsObj)
                }.orEmpty()
        val unmatched =
            optArray(workload, "unmatched_observations")
                ?.mapIndexed { idx, elem ->
                    val obsObj =
                        elem as? JsonObject
                            ?: invalidConfig("mw-kubescape-merge unmatched_observations[$idx] must be a JSON object")
                    JvmEnricherDocumentParser.decodeObservation(obsObj)
                }.orEmpty()
        return matched + unmatched
    }

    private fun optArray(
        obj: JsonObject,
        key: String,
    ): JsonArray? {
        val raw = obj[key] ?: return null
        return if (raw is JsonNull) {
            null
        } else {
            raw as? JsonArray ?: invalidConfig("mw-kubescape-merge EnrichmentDocument '$key' must be a JSON array")
        }
    }

    private fun identityContainerName(workload: JsonObject): String? {
        val rawIdentity = workload["identity"] ?: return null
        val identity =
            if (rawIdentity is JsonNull) {
                null
            } else {
                rawIdentity as? JsonObject ?: invalidConfig("mw-kubescape-merge EnrichmentDocument 'identity' must be a JSON object")
            }
        return identity?.str("container_name")?.takeIf(String::isNotBlank)
    }

    private fun workloadLabel(workload: JsonObject): String? =
        workload.str("partition_key")?.takeIf(String::isNotBlank)
            ?: workload.str("container_id")?.takeIf(String::isNotBlank)
            ?: workload.str("cgroup_id")?.takeIf { it.isNotBlank() && it != "0" }
            ?: identityContainerName(workload)
            ?: workload.str("pod_uid")?.takeIf(String::isNotBlank)
}
