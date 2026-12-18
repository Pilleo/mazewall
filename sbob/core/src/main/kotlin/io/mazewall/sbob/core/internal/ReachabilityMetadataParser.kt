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

    private val primitiveDescriptors = mapOf(
        "boolean" to "Z",
        "byte" to "B",
        "char" to "C",
        "short" to "S",
        "int" to "I",
        "long" to "J",
        "float" to "F",
        "double" to "D",
        "void" to "V",
    )

    data class ReflectionBinding(
        val conditionTypeInternal: String?,
        val targetTypeInternal: String,
        val unsafeAllocated: Boolean,
    )

    data class ReflectiveMethodRef(
        val name: String,
        /** JVM parameter descriptor prefix such as `"()"` or `"(I[Ljava/lang/String;)"`, or `null` when `parameterTypes` is omitted. */
        val parameterDescriptorPrefix: String?,
    )

    data class ParsedMetadata(
        val unconditionalReflection: Set<String>,
        val conditionalReflectionByTrigger: Map<String, Set<String>>,
        val allRegisteredReflectionTargets: Set<String>,
        val unsafeAllocatedTypes: Set<String>,
        val conditionalProxyByTrigger: Map<String, List<List<String>>>,
        val unconditionalProxies: List<List<String>>,
        val jniTypes: Set<String>,
        val instantiableReflectionTypes: Set<String> = emptySet(),
        val unconditionalReflectionMethods: Map<String, Set<ReflectiveMethodRef>> = emptyMap(),
        val conditionalReflectionMethodsByTrigger: Map<String, Map<String, Set<ReflectiveMethodRef>>> = emptyMap(),
    )

    fun parse(universe: ClasspathUniverse): ParsedMetadata {
        val state = Accumulator()
        val metadataFiles = setOf(
            "reachability-metadata.json",
            "reflect-config.json",
            "jni-config.json",
            "proxy-config.json",
        )
        val metadataPaths = universe
            .listResources("META-INF/native-image/")
            .filter { it.substringAfterLast('/') in metadataFiles }
        for (path in metadataPaths) {
            val filename = path.substringAfterLast('/')
            for (rawBytes in universe.readAllResources(path)) {
                ingestJsonDocument(String(rawBytes, StandardCharsets.UTF_8), path, filename, state)
            }
        }
        return state.build()
    }

    private fun ingestJsonDocument(
        rawJson: String,
        path: String,
        filename: String,
        state: Accumulator,
    ) {
        val rootElement =
            try {
                json.parseToJsonElement(rawJson)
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
            }
        when (filename) {
            "reachability-metadata.json" -> {
                val root = rootElement as? JsonObject ?: return
                parseReflectionArray(root["reflection"] as? JsonArray, state)
                parseProxyArray(root["proxies"] as? JsonArray, state)
                parseJniArray(root["jni"] as? JsonArray, state)
            }
            "reflect-config.json" -> parseReflectionArray(rootElement as? JsonArray, state)
            "jni-config.json" -> parseJniArray(rootElement as? JsonArray, state)
            "proxy-config.json" -> parseProxyArray(rootElement as? JsonArray, state)
        }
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
            val instantiable = unsafe || hasConstructorEntry(obj)
            val methods = extractExplicitMethods(obj)
            val typeElem = obj["type"] ?: obj["name"] ?: continue
            ingestTypeOrProxy(typeElem, condition, unsafe, instantiable, methods, state)
        }
    }

    private fun extractExplicitMethods(obj: JsonObject): List<ReflectiveMethodRef> {
        val methods = obj["methods"] as? JsonArray ?: return emptyList()
        return methods.mapNotNull { item ->
            val methodObj = item as? JsonObject
            val name = (methodObj?.get("name") as? JsonPrimitive)?.contentOrNull?.trim()
            if (name.isNullOrEmpty() || name == "<init>" || name == "<clinit>") {
                null
            } else {
                ReflectiveMethodRef(name, parseParameterDescriptorPrefix(methodObj["parameterTypes"]))
            }
        }
    }

    private fun parseParameterDescriptorPrefix(elem: JsonElement?): String? {
        val array = elem as? JsonArray ?: return null
        val sb = StringBuilder("(")
        var valid = true
        for (param in array) {
            val desc = javaTypeNameToDescriptor((param as? JsonPrimitive)?.contentOrNull)
            if (desc == null) {
                valid = false
                break
            }
            sb.append(desc)
        }
        return if (valid) {
            sb.append(')').toString()
        } else {
            null
        }
    }

    private fun javaTypeNameToDescriptor(rawType: String?): String? {
        val trimmed = rawType?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (trimmed.startsWith('[')) {
            return trimmed.replace('.', '/')
        }
        var dims = 0
        var base = trimmed
        while (base.endsWith("[]")) {
            dims++
            base = base.dropLast(2).trim()
        }
        val elementDesc =
            if (base.isEmpty()) {
                null
            } else {
                primitiveDescriptors[base] ?: "L${base.replace('.', '/')};"
            }
        return elementDesc?.let { "${"[".repeat(dims)}$it" }
    }

    private fun hasConstructorEntry(obj: JsonObject): Boolean {
        val allDeclared = (obj["allDeclaredConstructors"] as? JsonPrimitive)?.booleanOrNull == true
        val allPublic = (obj["allPublicConstructors"] as? JsonPrimitive)?.booleanOrNull == true
        if (allDeclared || allPublic) {
            return true
        }
        val methods = obj["methods"] as? JsonArray ?: return false
        return methods.any { item ->
            ((item as? JsonObject)?.get("name") as? JsonPrimitive)?.contentOrNull == "<init>"
        }
    }

    private fun ingestTypeOrProxy(
        typeElem: JsonElement,
        condition: String?,
        unsafe: Boolean,
        instantiable: Boolean,
        methods: List<ReflectiveMethodRef>,
        state: Accumulator,
    ) {
        when {
            typeElem is JsonPrimitive -> {
                val internal = toInternalName(typeElem.contentOrNull) ?: return
                state.recordReflection(condition, internal, unsafe, instantiable, methods)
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
            val rawName = ((obj["type"] ?: obj["name"]) as? JsonPrimitive)?.contentOrNull
            val name = toInternalName(rawName) ?: continue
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
        var cleaned = dotOrDescriptor?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        while (cleaned.endsWith("[]")) {
            cleaned = cleaned.dropLast(2)
        }
        return cleaned.takeIf { it.isNotEmpty() }?.replace('.', '/')
    }

    private class Accumulator {
        val unconditionalReflection = sortedSetOf<String>()
        val conditionalReflection = linkedMapOf<String, MutableSet<String>>()
        val unconditionalReflectionMethods = linkedMapOf<String, MutableSet<ReflectiveMethodRef>>()
        val conditionalReflectionMethods = linkedMapOf<String, MutableMap<String, MutableSet<ReflectiveMethodRef>>>()
        val allTargets = sortedSetOf<String>()
        val unsafeTypes = sortedSetOf<String>()
        val instantiableTypes = sortedSetOf<String>()
        val conditionalProxies = linkedMapOf<String, MutableList<List<String>>>()
        val unconditionalProxies = mutableListOf<List<String>>()
        val jniTypes = sortedSetOf<String>()

        fun recordReflection(
            condition: String?,
            target: String,
            unsafe: Boolean,
            instantiable: Boolean,
            methods: List<ReflectiveMethodRef> = emptyList(),
        ) {
            allTargets.add(target)
            if (unsafe) {
                unsafeTypes.add(target)
            }
            if (instantiable) {
                instantiableTypes.add(target)
            }
            if (condition == null) {
                unconditionalReflection.add(target)
                if (methods.isNotEmpty()) {
                    unconditionalReflectionMethods.computeIfAbsent(target) { LinkedHashSet() }.addAll(methods)
                }
            } else {
                conditionalReflection.computeIfAbsent(condition) { sortedSetOf() }.add(target)
                if (methods.isNotEmpty()) {
                    conditionalReflectionMethods
                        .computeIfAbsent(condition) { linkedMapOf() }
                        .computeIfAbsent(target) { LinkedHashSet() }
                        .addAll(methods)
                }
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
                instantiableReflectionTypes = instantiableTypes,
                unconditionalReflectionMethods = unconditionalReflectionMethods.mapValues { it.value.toSet() },
                conditionalReflectionMethodsByTrigger =
                    conditionalReflectionMethods.mapValues { (_, byTarget) ->
                        byTarget.mapValues { it.value.toSet() }
                    },
            )
    }
}
