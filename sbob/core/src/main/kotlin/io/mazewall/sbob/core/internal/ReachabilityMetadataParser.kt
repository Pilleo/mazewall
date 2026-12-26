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
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Parses unified GraalVM `reachability-metadata.json` files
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

    data class ReflectiveMethodRef(
        val name: String,
        /** JVM parameter descriptor prefix such as `"()"` or `"(I[Ljava/lang/String;)"`, or `null` when `parameterTypes` is omitted. */
        val parameterDescriptorPrefix: String?,
    )

    enum class MethodWildcard {
        ALL_PUBLIC,
        ALL_DECLARED,
    }

    data class ReflectiveMethodSpec(
        val explicit: Set<ReflectiveMethodRef> = emptySet(),
        val wildcards: Set<MethodWildcard> = emptySet(),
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
        val unconditionalReflectionMethods: Map<String, ReflectiveMethodSpec> = emptyMap(),
        val conditionalReflectionMethodsByTrigger: Map<String, Map<String, ReflectiveMethodSpec>> = emptyMap(),
    ) {
        companion object {
            val EMPTY =
                ParsedMetadata(
                    unconditionalReflection = emptySet(),
                    conditionalReflectionByTrigger = emptyMap(),
                    allRegisteredReflectionTargets = emptySet(),
                    unsafeAllocatedTypes = emptySet(),
                    conditionalProxyByTrigger = emptyMap(),
                    unconditionalProxies = emptyList(),
                    jniTypes = emptySet(),
                )
        }
    }

    private enum class NativeConfigKind {
        UNIFIED,
        REFLECT,
        PROXY,
        JNI,
    }

    private data class ReflectionEntryAttrs(
        val condition: String?,
        val unsafe: Boolean,
        val instantiable: Boolean,
        val methods: List<ReflectiveMethodRef>,
        val wildcards: Set<MethodWildcard>,
    )

    fun parse(
        universe: ClasspathUniverse,
        metadataRepos: List<Path> = emptyList(),
    ): ParsedMetadata {
        val state = Accumulator()
        val seenResources = HashSet<String>()
        val allNativeImageResources = universe.listResources("META-INF/native-image/")
        ingestDirectMetadataResources(universe, allNativeImageResources, seenResources, state)
        ingestNativeImagePropertiesResources(universe, allNativeImageResources, seenResources, state)
        for (doc in OfflineMetadataRepoResolver.resolve(universe, metadataRepos)) {
            val kind = kindForFilename(doc.filename) ?: continue
            ingestJsonDocument(doc.content, doc.sourceLabel, kind, state)
        }
        return state.build()
    }

    private fun ingestDirectMetadataResources(
        universe: ClasspathUniverse,
        allNativeImageResources: List<String>,
        seenResources: MutableSet<String>,
        state: Accumulator,
    ) {
        val metadataFiles = OfflineMetadataRepoResolver.supportedFilenames
        for (path in allNativeImageResources.filter { it.substringAfterLast('/') in metadataFiles }) {
            val kind = kindForFilename(path.substringAfterLast('/')) ?: continue
            ingestResourceIfUnseen(universe, path, kind, seenResources, state)
        }
    }

    private fun ingestNativeImagePropertiesResources(
        universe: ClasspathUniverse,
        allNativeImageResources: List<String>,
        seenResources: MutableSet<String>,
        state: Accumulator,
    ) {
        for (propsPath in allNativeImageResources.filter { it.substringAfterLast('/') == "native-image.properties" }) {
            val baseDir = propsPath.substringBeforeLast('/', "")
            for (rawBytes in universe.readAllResources(propsPath)) {
                for ((resolvedPath, kind) in parseNativeImagePropertiesPointers(rawBytes, baseDir)) {
                    ingestResourceIfUnseen(universe, resolvedPath, kind, seenResources, state)
                }
            }
        }
    }

    private fun ingestResourceIfUnseen(
        universe: ClasspathUniverse,
        path: String,
        kind: NativeConfigKind,
        seenResources: MutableSet<String>,
        state: Accumulator,
    ) {
        if (!seenResources.add("$path|${kind.name}")) {
            return
        }
        for (rawBytes in universe.readAllResources(path)) {
            ingestJsonDocument(String(rawBytes, StandardCharsets.UTF_8), path, kind, state)
        }
    }

    private fun kindForFilename(filename: String): NativeConfigKind? =
        when (filename) {
            "reachability-metadata.json" -> NativeConfigKind.UNIFIED
            "reflect-config.json" -> NativeConfigKind.REFLECT
            "proxy-config.json" -> NativeConfigKind.PROXY
            "jni-config.json" -> NativeConfigKind.JNI
            else -> null
        }

    private fun parseNativeImagePropertiesPointers(
        rawBytes: ByteArray,
        baseDir: String,
    ): List<Pair<String, NativeConfigKind>> {
        val argsRaw = loadPropertiesArgs(rawBytes) ?: return emptyList()
        val out = mutableListOf<Pair<String, NativeConfigKind>>()
        for (token in argsRaw.split(Regex("\\s+"))) {
            out.addAll(parseResourceFlagToken(token, baseDir))
        }
        return out
    }

    private fun loadPropertiesArgs(rawBytes: ByteArray): String? {
        val props = java.util.Properties()
        val loaded =
            try {
                java.io.ByteArrayInputStream(rawBytes).use(props::load)
                true
            } catch (_: java.io.IOException) {
                false
            } catch (_: IllegalArgumentException) {
                false
            }
        return if (loaded) props.getProperty("Args")?.trim()?.takeIf(String::isNotEmpty) else null
    }

    private fun parseResourceFlagToken(
        token: String,
        baseDir: String,
    ): List<Pair<String, NativeConfigKind>> {
        val (prefix, kind) =
            NATIVE_IMAGE_RESOURCE_FLAGS.firstOrNull { (flag, _) -> token.startsWith(flag) }
                ?: return emptyList()
        val rhs = token.removePrefix(prefix).trim()
        if (rhs.isEmpty()) {
            return emptyList()
        }
        return rhs.split(',').mapNotNull { rawRef ->
            resolveResourcePointer(rawRef, baseDir)?.let { resolved -> resolved to kind }
        }
    }

    private fun resolveResourcePointer(
        rawRef: String,
        baseDir: String,
    ): String? {
        val trimmed = rawRef.trim()
        if (trimmed.isEmpty()) {
            return null
        }
        val expanded =
            if (trimmed.contains("\${.}")) {
                trimmed.replace("\${.}", baseDir)
            } else {
                trimmed
            }
        val normalizedSegments = mutableListOf<String>()
        for (segment in expanded.replace('\\', '/').trimStart('/').split('/')) {
            when {
                segment.isEmpty() || segment == "." -> Unit
                segment == ".." -> if (normalizedSegments.isNotEmpty()) normalizedSegments.removeAt(normalizedSegments.lastIndex)
                else -> normalizedSegments.add(segment)
            }
        }
        return normalizedSegments.takeIf { it.isNotEmpty() }?.joinToString("/")
    }

    private fun ingestJsonDocument(
        rawJson: String,
        path: String,
        kind: NativeConfigKind,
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
        if (rootElement is JsonObject) {
            parseReflectionArray(rootElement["reflection"] as? JsonArray, state)
            parseProxyArray(rootElement["proxies"] as? JsonArray, state)
            parseJniArray(rootElement["jni"] as? JsonArray, state)
            return
        }
        val array = rootElement as? JsonArray ?: return
        when (kind) {
            NativeConfigKind.REFLECT -> parseReflectionArray(array, state)
            NativeConfigKind.PROXY -> parseProxyArray(array, state)
            NativeConfigKind.JNI -> parseJniArray(array, state)
            NativeConfigKind.UNIFIED -> Unit
        }
    }

    private val NATIVE_IMAGE_RESOURCE_FLAGS: List<Pair<String, NativeConfigKind>> =
        listOf(
            "-H:ReflectionConfigurationResources=" to NativeConfigKind.REFLECT,
            "-H:DynamicProxyConfigurationResources=" to NativeConfigKind.PROXY,
            "-H:JNIConfigurationResources=" to NativeConfigKind.JNI,
        )

    private fun parseReflectionArray(
        entries: JsonArray?,
        state: Accumulator,
    ) {
        if (entries == null) {
            return
        }
        for (element in entries) {
            val obj = element as? JsonObject ?: continue
            val unsafe = (obj["unsafeAllocated"] as? JsonPrimitive)?.booleanOrNull == true
            val attrs =
                ReflectionEntryAttrs(
                    condition = extractConditionType(obj["condition"]),
                    unsafe = unsafe,
                    instantiable = unsafe || hasConstructorEntry(obj),
                    methods = extractExplicitMethods(obj),
                    wildcards = extractMethodWildcards(obj),
                )
            val typeElem = obj["type"] ?: obj["name"] ?: continue
            ingestTypeOrProxy(typeElem, attrs, state)
        }
    }

    private fun extractMethodWildcards(obj: JsonObject): Set<MethodWildcard> {
        val out = LinkedHashSet<MethodWildcard>()
        if ((obj["allPublicMethods"] as? JsonPrimitive)?.booleanOrNull == true) {
            out.add(MethodWildcard.ALL_PUBLIC)
        }
        if ((obj["allDeclaredMethods"] as? JsonPrimitive)?.booleanOrNull == true) {
            out.add(MethodWildcard.ALL_DECLARED)
        }
        return out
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
        attrs: ReflectionEntryAttrs,
        state: Accumulator,
    ) {
        when (typeElem) {
            is JsonPrimitive -> {
                val internal = toInternalName(typeElem.contentOrNull) ?: return
                state.recordReflection(internal, attrs)
            }
            is JsonObject -> {
                val proxyList = (typeElem["proxy"] as? JsonArray)
                    ?.mapNotNull { item ->
                        toInternalName((item as? JsonPrimitive)?.contentOrNull)
                    }.orEmpty()
                if (proxyList.isNotEmpty()) {
                    state.recordProxy(attrs.condition, proxyList)
                }
            }
            is JsonArray -> Unit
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

    private class MutableMethodSpec {
        val explicit = LinkedHashSet<ReflectiveMethodRef>()
        val wildcards = LinkedHashSet<MethodWildcard>()

        fun isEmpty(): Boolean = explicit.isEmpty() && wildcards.isEmpty()

        fun freeze(): ReflectiveMethodSpec = ReflectiveMethodSpec(explicit.toSet(), wildcards.toSet())
    }

    private class Accumulator {
        val unconditionalReflection = sortedSetOf<String>()
        val conditionalReflection = linkedMapOf<String, MutableSet<String>>()
        val unconditionalReflectionMethods = linkedMapOf<String, MutableMethodSpec>()
        val conditionalReflectionMethods = linkedMapOf<String, MutableMap<String, MutableMethodSpec>>()
        val allTargets = sortedSetOf<String>()
        val unsafeTypes = sortedSetOf<String>()
        val instantiableTypes = sortedSetOf<String>()
        val conditionalProxies = linkedMapOf<String, MutableList<List<String>>>()
        val unconditionalProxies = mutableListOf<List<String>>()
        val jniTypes = sortedSetOf<String>()

        fun recordReflection(
            target: String,
            attrs: ReflectionEntryAttrs,
        ) {
            allTargets.add(target)
            if (attrs.unsafe) {
                unsafeTypes.add(target)
            }
            if (attrs.instantiable) {
                instantiableTypes.add(target)
            }
            val hasMethodSpec = attrs.methods.isNotEmpty() || attrs.wildcards.isNotEmpty()
            val condition = attrs.condition
            if (condition == null) {
                unconditionalReflection.add(target)
                if (hasMethodSpec) {
                    val spec = unconditionalReflectionMethods.computeIfAbsent(target) { MutableMethodSpec() }
                    spec.explicit.addAll(attrs.methods)
                    spec.wildcards.addAll(attrs.wildcards)
                }
            } else {
                conditionalReflection.computeIfAbsent(condition) { sortedSetOf() }.add(target)
                if (hasMethodSpec) {
                    val spec =
                        conditionalReflectionMethods
                            .computeIfAbsent(condition) { linkedMapOf() }
                            .computeIfAbsent(target) { MutableMethodSpec() }
                    spec.explicit.addAll(attrs.methods)
                    spec.wildcards.addAll(attrs.wildcards)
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
                unconditionalReflectionMethods =
                    unconditionalReflectionMethods.filterValues { !it.isEmpty() }.mapValues { it.value.freeze() },
                conditionalReflectionMethodsByTrigger =
                    conditionalReflectionMethods.mapValues { (_, byTarget) ->
                        byTarget.filterValues { !it.isEmpty() }.mapValues { it.value.freeze() }
                    },
            )
    }
}
