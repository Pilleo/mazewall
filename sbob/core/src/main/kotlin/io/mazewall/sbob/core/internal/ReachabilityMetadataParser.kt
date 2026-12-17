package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Parses unified GraalVM / Spring Boot `reachability-metadata.json` files
 * supporting both `condition.typeReached` and legacy `condition.typeReachable`.
 */
internal object ReachabilityMetadataParser {
    private val json = Json { ignoreUnknownKeys = true }

    data class ReflectionBinding(
        val conditionTypeInternal: String?,
        val targetTypeInternal: String,
        val unsafeAllocated: Boolean,
    )

    data class ParsedMetadata(
        val unconditionalReflection: Set<String>,
        val conditionalReflectionByTrigger: Map<String, Set<String>>,
        val allRegisteredReflectionTargets: Set<String>,
        val unsafeAllocatedTypes: Set<String>,
        val conditionalProxyByTrigger: Map<String, List<List<String>>>,
        val unconditionalProxies: List<List<String>>,
        val jniTypes: Set<String>,
    )

    fun parse(universe: ClasspathUniverse): ParsedMetadata {
        val state = Accumulator()
        val metadataPaths = universe
            .listResources("META-INF/native-image/")
            .filter { it.endsWith("/reachability-metadata.json") || it == "META-INF/native-image/reachability-metadata.json" }
        for (path in metadataPaths) {
            for (rawBytes in universe.readAllResources(path)) {
                ingestJsonDocument(String(rawBytes, StandardCharsets.UTF_8), path, state)
            }
        }
        return state.build()
    }

    private fun ingestJsonDocument(
        rawJson: String,
        path: String,
        state: Accumulator,
    ) {
        val root =
            try {
                json.parseToJsonElement(rawJson) as? JsonObject
            } catch (ex: kotlinx.serialization.SerializationException) {
                val detail = ex.message.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Invalid JSON in $path: $detail",
                    cause = ex,
                )
            } catch (ex: IllegalArgumentException) {
                val detail = ex.message.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Invalid JSON in $path: $detail",
                    cause = ex,
                )
            } ?: return
        parseReflectionArray(root["reflection"] as? JsonArray, state)
        parseProxyArray(root["proxies"] as? JsonArray, state)
        parseJniArray(root["jni"] as? JsonArray, state)
    }

    private fun parseReflectionArray(
        entries: JsonArray?,
        state: Accumulator,
    ) {
        if (entries == null) {
            return
        }
        for (element in entries) {
            val obj = element as? JsonObject ?: continue
            val condition = extractConditionType(obj["condition"])
            val unsafe = (obj["unsafeAllocated"] as? JsonPrimitive)?.booleanOrNull == true
            val typeElem = obj["type"] ?: continue
            ingestTypeOrProxy(typeElem, condition, unsafe, state)
        }
    }

    private fun ingestTypeOrProxy(
        typeElem: JsonElement,
        condition: String?,
        unsafe: Boolean,
        state: Accumulator,
    ) {
        when {
            typeElem is JsonPrimitive -> {
                val internal = toInternalName(typeElem.contentOrNull) ?: return
                state.recordReflection(condition, internal, unsafe)
            }
            typeElem is JsonObject -> {
                val proxyList = (typeElem["proxy"] as? JsonArray)
                    ?.mapNotNull { item ->
                        toInternalName((item as? JsonPrimitive)?.contentOrNull)
                    }.orEmpty()
                if (proxyList.isNotEmpty()) {
                    state.recordProxy(condition, proxyList)
                }
            }
        }
    }

    private fun parseProxyArray(
        entries: JsonArray?,
        state: Accumulator,
    ) {
        if (entries == null) {
            return
        }
        for (element in entries) {
            if (element is JsonArray) {
                val interfaces = element.mapNotNull { item ->
                    toInternalName((item as? JsonPrimitive)?.contentOrNull)
                }
                if (interfaces.isNotEmpty()) {
                    state.recordProxy(null, interfaces)
                }
            } else if (element is JsonObject) {
                val condition = extractConditionType(element["condition"])
                val interfaces = (element["interfaces"] as? JsonArray)
                    ?.mapNotNull { item ->
                    toInternalName((item as? JsonPrimitive)?.contentOrNull)
                }.orEmpty()
                if (interfaces.isNotEmpty()) {
                    state.recordProxy(condition, interfaces)
                }
            }
        }
    }

    private fun parseJniArray(
        entries: JsonArray?,
        state: Accumulator,
    ) {
        if (entries == null) {
            return
        }
        for (element in entries) {
            val obj = element as? JsonObject ?: continue
            val name = toInternalName((obj["type"] as? JsonPrimitive)?.contentOrNull) ?: continue
            state.jniTypes.add(name)
        }
    }

    private fun extractConditionType(conditionElem: JsonElement?): String? {
        val obj = conditionElem as? JsonObject ?: return null
        val reached = (obj["typeReached"] as? JsonPrimitive)?.contentOrNull
        val legacyReachable = (obj["typeReachable"] as? JsonPrimitive)?.contentOrNull
        return toInternalName(reached ?: legacyReachable)
    }

    private fun toInternalName(dotOrDescriptor: String?): String? {
        val trimmed = dotOrDescriptor?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val withoutArray = trimmed.removeSuffix("[]")
        return withoutArray.replace('.', '/')
    }

    private class Accumulator {
        val unconditionalReflection = sortedSetOf<String>()
        val conditionalReflection = linkedMapOf<String, MutableSet<String>>()
        val allTargets = sortedSetOf<String>()
        val unsafeTypes = sortedSetOf<String>()
        val conditionalProxies = linkedMapOf<String, MutableList<List<String>>>()
        val unconditionalProxies = mutableListOf<List<String>>()
        val jniTypes = sortedSetOf<String>()

        fun recordReflection(
            condition: String?,
            target: String,
            unsafe: Boolean,
        ) {
            allTargets.add(target)
            if (unsafe) {
                unsafeTypes.add(target)
            }
            if (condition == null) {
                unconditionalReflection.add(target)
            } else {
                conditionalReflection.computeIfAbsent(condition) { sortedSetOf() }.add(target)
            }
        }

        fun recordProxy(
            condition: String?,
            interfaces: List<String>,
        ) {
            if (condition == null) {
                unconditionalProxies.add(interfaces)
            } else {
                conditionalProxies.computeIfAbsent(condition) { mutableListOf() }.add(interfaces)
            }
        }

        fun build(): ParsedMetadata =
            ParsedMetadata(
                unconditionalReflection = unconditionalReflection,
                conditionalReflectionByTrigger = conditionalReflection.mapValues { it.value.toSet() },
                allRegisteredReflectionTargets = allTargets,
                unsafeAllocatedTypes = unsafeTypes,
                conditionalProxyByTrigger = conditionalProxies.mapValues { it.value.toList() },
                unconditionalProxies = unconditionalProxies,
                jniTypes = jniTypes,
            )
    }
}
