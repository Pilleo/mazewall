package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.io.ByteArrayInputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Parses unified GraalVM `reachability-metadata.json` and standalone config files with fail-closed
 * type/name validation, supporting both `condition.typeReached` and legacy `condition.typeReachable`.
 */
internal object ReachabilityMetadataParser {
    private const val CONFIG_FILE_DIRS_FLAG = "-H:ConfigurationFileDirectories="
    private val json = Json { ignoreUnknownKeys = true }
    private val validInternalNameRegex = Regex("^[A-Za-z0-9_$]+(?:/[A-Za-z0-9_$]+)*$")
    private val jvmArrayDescriptorRegex = Regex("^(\\[+)(?:([ZBCSIJFD])|L([^;]+);)$")
    private val jvmPrimitiveArrayRegex = Regex("^\\[+[ZBCSIJFD]$")
    private val sourcePrimitiveArrayRegex = Regex("^(?:boolean|byte|char|short|int|long|float|double)(?:\\[])+$")
    private val sourceArraySuffixRegex = Regex("(?:\\s*\\[])+$")
    private val sourceArrayUnitRegex = Regex("\\[]")

    private val primitiveDescriptors =
        mapOf(
            "boolean" to "Z",
            "byte" to "B",
            "char" to "C",
            "short" to "S",
            "int" to "I",
            "long" to "J",
            "float" to "F",
            "double" to "D",
        )

    private val kindByFilename =
        mapOf(
            "reachability-metadata.json" to NativeConfigKind.UNIFIED,
            "reflect-config.json" to NativeConfigKind.REFLECT,
            "proxy-config.json" to NativeConfigKind.PROXY,
            "jni-config.json" to NativeConfigKind.JNI,
            "serialization-config.json" to NativeConfigKind.SERIALIZATION,
        )

    private val nativeImageResourceFlags: List<Pair<String, NativeConfigKind>> =
        listOf(
            "-H:ReflectionConfigurationResources=" to NativeConfigKind.REFLECT,
            "-H:DynamicProxyConfigurationResources=" to NativeConfigKind.PROXY,
            "-H:JNIConfigurationResources=" to NativeConfigKind.JNI,
            "-H:SerializationConfigurationResources=" to NativeConfigKind.SERIALIZATION,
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
        val conditionalInstantiableByTrigger: Map<String, Set<String>> = emptyMap(),
        val conditionalUnsafeByTrigger: Map<String, Set<String>> = emptyMap(),
        val conditionalJniByTrigger: Map<String, Set<String>> = emptyMap(),
        val serializationTypes: Set<String> = emptySet(),
        val conditionalSerializationByTrigger: Map<String, Set<String>> = emptyMap(),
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
        SERIALIZATION,
    }

    private data class ReflectionEntryAttrs(
        val condition: String?,
        val unsafe: Boolean,
        val hasConstructor: Boolean,
        val serializable: Boolean,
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
        val metadataFiles = OfflineMetadataRepoResolver.supportedFilenames
        for (path in allNativeImageResources.filter { it.substringAfterLast('/') in metadataFiles }) {
            kindByFilename[path.substringAfterLast('/')]?.let { ingestResourceIfUnseen(universe, path, it, seenResources, state) }
        }
        for (propsPath in allNativeImageResources.filter { it.substringAfterLast('/') == "native-image.properties" }) {
            ingestPropertiesFile(universe, propsPath, seenResources, state)
        }
        for (doc in OfflineMetadataRepoResolver.resolve(universe, metadataRepos)) {
            kindByFilename[doc.filename]?.let { ingestJsonDocument(doc.content, doc.sourceLabel, it, state) }
        }
        return state.build()
    }

    private fun ingestPropertiesFile(
        universe: ClasspathUniverse,
        propsPath: String,
        seenResources: MutableSet<String>,
        state: Accumulator,
    ) {
        val baseDir = propsPath.substringBeforeLast('/', "")
        for (rawBytes in universe.readAllResources(propsPath)) {
            val (filePointers, dirPointers) = parseNativeImagePropertiesPointers(rawBytes, baseDir, propsPath)
            filePointers.forEach { (resolvedPath, kind) -> ingestResourceIfUnseen(universe, resolvedPath, kind, seenResources, state) }
            val dirCandidates =
                dirPointers.flatMap { dir ->
                    universe.listResources(if (dir.endsWith("/")) dir else "$dir/")
                }
            dirCandidates.forEach { candidate ->
                kindByFilename[candidate.substringAfterLast('/')]?.let {
                    ingestResourceIfUnseen(universe, candidate, it, seenResources, state)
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
        if (!seenResources.add("$path|${kind.name}")) return
        for (rawBytes in universe.readAllResources(path)) {
            ingestJsonDocument(String(rawBytes, StandardCharsets.UTF_8), path, kind, state)
        }
    }

    private fun parseNativeImagePropertiesPointers(
        rawBytes: ByteArray,
        baseDir: String,
        propsPath: String,
    ): Pair<List<Pair<String, NativeConfigKind>>, List<String>> {
        val props = Properties()
        try {
            ByteArrayInputStream(rawBytes).use(props::load)
        } catch (ex: IOException) {
            failMetadata("Corrupt native-image.properties '$propsPath': ${ex.message.orEmpty()}", ex)
        } catch (ex: IllegalArgumentException) {
            failMetadata("Corrupt native-image.properties '$propsPath': ${ex.message.orEmpty()}", ex)
        }
        val argsRaw = props.getProperty("Args")?.trim()?.takeIf(String::isNotEmpty)
            ?: return emptyList<Pair<String, NativeConfigKind>>() to emptyList()
        val files = mutableListOf<Pair<String, NativeConfigKind>>()
        val dirs = mutableListOf<String>()
        for (token in argsRaw.split(Regex("\\s+"))) {
            if (token.startsWith(CONFIG_FILE_DIRS_FLAG)) {
                token
                    .removePrefix(CONFIG_FILE_DIRS_FLAG)
                    .split(',')
                    .mapNotNull { resolveResourcePointer(it, baseDir) }
                    .forEach(dirs::add)
            } else {
                nativeImageResourceFlags.firstOrNull { (flag, _) -> token.startsWith(flag) }?.let { (prefix, kind) ->
                    token
                        .removePrefix(prefix)
                        .split(',')
                        .mapNotNull { resolveResourcePointer(it, baseDir)?.let { resolved -> resolved to kind } }
                        .forEach(files::add)
                }
            }
        }
        return files to dirs
    }

    private fun resolveResourcePointer(
        rawRef: String,
        baseDir: String,
    ): String? {
        val trimmed = rawRef.trim()
        if (trimmed.isEmpty()) return null
        val expanded = if (trimmed.contains("\${.}")) trimmed.replace("\${.}", baseDir) else trimmed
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
            } catch (ex: SerializationException) {
                failMetadata("Invalid JSON in $path: ${ex.message.orEmpty()}", ex)
            } catch (ex: IllegalArgumentException) {
                failMetadata("Invalid JSON in $path: ${ex.message.orEmpty()}", ex)
            }
        when (kind) {
            NativeConfigKind.UNIFIED -> ingestUnifiedObject(rootElement, path, state)
            NativeConfigKind.REFLECT ->
                parseReflectionArray(rootElement as? JsonArray ?: failMetadata("Expected JSON array root in $path"), path, state)
            NativeConfigKind.PROXY ->
                parseProxyArray(rootElement as? JsonArray ?: failMetadata("Expected JSON array root in $path"), path, state)
            NativeConfigKind.JNI ->
                parseJniArray(rootElement as? JsonArray ?: failMetadata("Expected JSON array root in $path"), path, state)
            NativeConfigKind.SERIALIZATION -> parseSerializationSection(rootElement, path, state)
        }
    }

    private fun ingestUnifiedObject(
        rootElement: JsonElement,
        path: String,
        state: Accumulator,
    ) {
        val obj = rootElement as? JsonObject ?: failMetadata("Expected JSON object root in $path")
        optionalSectionArray(obj, "reflection", path)?.let { parseReflectionArray(it, path, state) }
        optionalSectionArray(obj, "proxies", path)?.let { parseProxyArray(it, path, state) }
        optionalSectionArray(obj, "jni", path)?.let { parseJniArray(it, path, state) }
        obj["serialization"]?.let { parseSerializationSection(it, path, state) }
    }

    private fun optionalSectionArray(
        obj: JsonObject,
        key: String,
        path: String,
    ): JsonArray? {
        val elem = obj[key] ?: return null
        return elem as? JsonArray ?: failMetadata("Section '$key' must be a JSON array in $path")
    }

    private fun parseReflectionArray(
        entries: JsonArray,
        path: String,
        state: Accumulator,
    ) {
        for (element in entries) {
            val obj = element as? JsonObject ?: failMetadata("Reflection entry must be a JSON object in $path")
            val unsafe = optionalBoolean(obj, "unsafeAllocated", path) ?: false
            val methodsArr = optionalSectionArray(obj, "methods", path)
            val hasCtor =
                optionalBoolean(obj, "allDeclaredConstructors", path) == true ||
                    optionalBoolean(obj, "allPublicConstructors", path) == true ||
                    methodsArr?.any { item ->
                        val methodObj = item as? JsonObject ?: failMetadata("Method entry must be a JSON object in $path")
                        strictString(methodObj["name"], "methods.name", path) == "<init>"
                    } == true
            val wildcards =
                buildSet {
                    if (optionalBoolean(obj, "allPublicMethods", path) == true) add(MethodWildcard.ALL_PUBLIC)
                    if (optionalBoolean(obj, "allDeclaredMethods", path) == true) add(MethodWildcard.ALL_DECLARED)
                }
            val attrs =
                ReflectionEntryAttrs(
                    condition = extractConditionType(obj["condition"], path),
                    unsafe = unsafe,
                    hasConstructor = hasCtor,
                    serializable = optionalBoolean(obj, "serializable", path) ?: false,
                    methods = extractExplicitMethods(methodsArr, path),
                    wildcards = wildcards,
                )
            val typeElem = obj["type"] ?: obj["name"] ?: failMetadata("Reflection entry missing 'type'/'name' in $path")
            ingestTypeOrProxy(typeElem, attrs, path, state)
        }
    }

    private fun extractExplicitMethods(
        methods: JsonArray?,
        path: String,
    ): List<ReflectiveMethodRef> {
        if (methods == null) return emptyList()
        return methods.mapNotNull { item ->
            val methodObj = item as? JsonObject ?: failMetadata("Method entry must be a JSON object in $path")
            val name = strictString(methodObj["name"], "methods.name", path).trim()
            if (name.isEmpty() || name == "<init>" || name == "<clinit>") {
                null
            } else {
                ReflectiveMethodRef(name, parseParameterDescriptorPrefix(methodObj["parameterTypes"], path))
            }
        }
    }

    private fun parseParameterDescriptorPrefix(
        elem: JsonElement?,
        path: String,
    ): String? {
        if (elem == null) return null
        val array = elem as? JsonArray ?: failMetadata("Field 'parameterTypes' must be a JSON array in $path")
        val sb = StringBuilder("(")
        for (param in array) {
            val rawType = strictString(param, "parameterTypes", path)
            val desc = javaTypeNameToDescriptor(rawType) ?: failMetadata("Invalid parameterType '$rawType' in $path")
            sb.append(desc)
        }
        return sb.append(')').toString()
    }

    private fun javaTypeNameToDescriptor(rawType: String): String? {
        val trimmed = rawType.trim()
        val arrayMatch = jvmArrayDescriptorRegex.matchEntire(trimmed)
        if (arrayMatch != null) {
            val brackets = arrayMatch.groupValues[1]
            val prim = arrayMatch.groupValues[2]
            val ref = arrayMatch.groupValues[3]
            return if (prim.isNotEmpty()) brackets + prim else toInternalName(ref)?.let { "${brackets}L$it;" }
        }
        val base = trimmed.replace(sourceArraySuffixRegex, "").trim()
        val dims = sourceArrayUnitRegex.findAll(trimmed.substring(base.length)).count()
        val elementDesc = primitiveDescriptors[base] ?: toInternalName(base)?.let { "L$it;" }
        return if (trimmed.startsWith('[') || base.isEmpty()) null else elementDesc?.let { "${"[".repeat(dims)}$it" }
    }

    private fun ingestTypeOrProxy(
        typeElem: JsonElement,
        attrs: ReflectionEntryAttrs,
        path: String,
        state: Accumulator,
    ) {
        when (typeElem) {
            is JsonPrimitive -> {
                val internal = resolveClassTargetOrSkipPrimitive(typeElem, "type", path) ?: return
                state.recordReflection(internal, attrs)
            }
            is JsonObject -> {
                val proxyArray =
                    typeElem["proxy"] as? JsonArray
                        ?: failMetadata("Object reflection 'type' must contain array 'proxy' in $path")
                val proxyList = proxyArray.map { requireInternalName(it, "type.proxy", path) }
                if (proxyList.isEmpty()) failMetadata("Field 'type.proxy' must not be empty in $path")
                state.recordProxy(attrs.condition, proxyList)
            }
            is JsonArray -> failMetadata("Field 'type' must be a string or proxy object in $path")
        }
    }

    private fun parseProxyArray(
        entries: JsonArray,
        path: String,
        state: Accumulator,
    ) {
        for (element in entries) {
            when (element) {
                is JsonArray -> {
                    val interfaces = element.map { requireInternalName(it, "proxies", path) }
                    if (interfaces.isEmpty()) failMetadata("Empty proxy tuple in $path")
                    state.recordProxy(null, interfaces)
                }
                is JsonObject -> {
                    val condition = extractConditionType(element["condition"], path)
                    val ifacesArray =
                        element["interfaces"] as? JsonArray
                            ?: failMetadata("Proxy entry must contain array 'interfaces' in $path")
                    val interfaces = ifacesArray.map { requireInternalName(it, "proxies.interfaces", path) }
                    if (interfaces.isEmpty()) failMetadata("Empty proxy 'interfaces' list in $path")
                    state.recordProxy(condition, interfaces)
                }
                is JsonPrimitive -> failMetadata("Proxy entry must be an array or object in $path")
            }
        }
    }

    private fun parseJniArray(
        entries: JsonArray,
        path: String,
        state: Accumulator,
    ) {
        for (element in entries) {
            val obj = element as? JsonObject ?: failMetadata("JNI entry must be a JSON object in $path")
            val condition = extractConditionType(obj["condition"], path)
            val name = resolveClassTargetOrSkipPrimitive(obj["type"] ?: obj["name"], "jni.type", path) ?: continue
            if (condition == null) {
                state.jniTypes.add(name)
            } else {
                state.conditionalJni.computeIfAbsent(condition) { sortedSetOf() }.add(name)
            }
        }
    }

    private fun parseSerializationSection(
        elem: JsonElement,
        path: String,
        state: Accumulator,
    ) {
        val arrays =
            when (elem) {
                is JsonArray -> listOf(elem)
                is JsonObject ->
                    listOfNotNull(
                        optionalSectionArray(elem, "types", path),
                        optionalSectionArray(elem, "lambdaCapturingTypes", path),
                    )
                is JsonPrimitive -> failMetadata("Serialization config must be a JSON array or object in $path")
            }
        for (entries in arrays) {
            for (element in entries) {
                val obj = element as? JsonObject ?: failMetadata("Serialization entry must be a JSON object in $path")
                val condition = extractConditionType(obj["condition"], path)
                val name = resolveClassTargetOrSkipPrimitive(obj["type"] ?: obj["name"], "serialization.type", path) ?: continue
                state.recordSerialization(name, condition)
            }
        }
    }

    private fun extractConditionType(
        conditionElem: JsonElement?,
        path: String,
    ): String? {
        if (conditionElem == null) return null
        val obj = conditionElem as? JsonObject ?: failMetadata("Field 'condition' must be a JSON object in $path")
        val targetElem = obj["typeReached"] ?: obj["typeReachable"] ?: return null
        return requireInternalName(targetElem, "condition.typeReached", path)
    }

    private fun isPrimitiveOrPrimitiveArrayType(raw: String): Boolean {
        if (raw.any { it == '\r' || it == '\n' || it == '\u0000' }) return false
        val trimmed = raw.trim()
        return trimmed in primitiveDescriptors ||
            jvmPrimitiveArrayRegex.matches(trimmed) ||
            sourcePrimitiveArrayRegex.matches(trimmed)
    }

    private fun resolveClassTargetOrSkipPrimitive(
        elem: JsonElement?,
        field: String,
        path: String,
    ): String? {
        val raw = strictString(elem, field, path)
        if (isPrimitiveOrPrimitiveArrayType(raw)) return null
        return toInternalName(raw) ?: failMetadata("Invalid JVM class name '$raw' in '$field' of $path")
    }

    private fun requireInternalName(
        elem: JsonElement?,
        field: String,
        path: String,
    ): String {
        val raw = strictString(elem, field, path)
        return toInternalName(raw) ?: failMetadata("Invalid JVM class name '$raw' in '$field' of $path")
    }

    internal fun toInternalName(dotOrDescriptor: String?): String? {
        val raw = dotOrDescriptor?.trim().orEmpty()
        val hasBadChars = raw.any { it == '\r' || it == '\n' || it == '\u0000' || it == ',' || it.isWhitespace() }
        val unwrapped =
            when {
                raw.isEmpty() || raw == "[]" || hasBadChars -> null
                raw.startsWith('[') -> {
                    val rem = raw.trimStart('[')
                    if (rem.startsWith('L') && rem.endsWith(';')) rem.substring(1, rem.length - 1) else null
                }
                else -> raw.replace(Regex("(?:\\[])+$"), "")
            }
        val internal = unwrapped?.takeIf(String::isNotEmpty)?.replace('.', '/')
        return internal?.takeIf { it != "void" && validInternalNameRegex.matches(it) }
    }

    private fun strictString(
        elem: JsonElement?,
        field: String,
        path: String,
    ): String {
        val prim = elem as? JsonPrimitive ?: failMetadata("Field '$field' must be a JSON string in $path")
        if (!prim.isString) {
            failMetadata("Field '$field' must be a JSON string primitive in $path")
        }
        return prim.contentOrNull.orEmpty()
    }

    private fun optionalBoolean(
        obj: JsonObject,
        key: String,
        path: String,
    ): Boolean? {
        val elem = obj[key] ?: return null
        val prim = elem as? JsonPrimitive ?: failMetadata("Field '$key' must be a boolean in $path")
        return if (!prim.isString) {
            prim.booleanOrNull ?: failMetadata("Field '$key' must be a boolean in $path")
        } else {
            failMetadata("Field '$key' must be a boolean in $path")
        }
    }

    private fun failMetadata(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private class MutableMethodSpec {
        val explicit = LinkedHashSet<ReflectiveMethodRef>()
        val wildcards = LinkedHashSet<MethodWildcard>()

        fun freeze(): ReflectiveMethodSpec = ReflectiveMethodSpec(explicit.toSet(), wildcards.toSet())
    }

    private class Accumulator {
        val unconditionalReflection = sortedSetOf<String>()
        val conditionalReflection = linkedMapOf<String, MutableSet<String>>()
        val unconditionalReflectionMethods = linkedMapOf<String, MutableMethodSpec>()
        val conditionalReflectionMethods = linkedMapOf<String, MutableMap<String, MutableMethodSpec>>()
        val unconditionalTargets = sortedSetOf<String>()
        val unconditionalUnsafe = sortedSetOf<String>()
        val unconditionalConstructors = sortedSetOf<String>()
        val unconditionalInstantiable = sortedSetOf<String>()
        val conditionalInstantiable = linkedMapOf<String, MutableSet<String>>()
        val conditionalUnsafe = linkedMapOf<String, MutableSet<String>>()
        val conditionalProxies = linkedMapOf<String, MutableList<List<String>>>()
        val unconditionalProxies = mutableListOf<List<String>>()
        val jniTypes = sortedSetOf<String>()
        val conditionalJni = linkedMapOf<String, MutableSet<String>>()
        val serializationTypes = sortedSetOf<String>()
        val conditionalSerialization = linkedMapOf<String, MutableSet<String>>()

        fun recordReflection(
            target: String,
            attrs: ReflectionEntryAttrs,
        ) {
            val condition = attrs.condition
            if (condition == null) {
                recordUnconditional(target, attrs)
            } else {
                recordConditional(condition, target, attrs)
            }
        }

        private fun recordUnconditional(
            target: String,
            attrs: ReflectionEntryAttrs,
        ) {
            unconditionalTargets.add(target)
            unconditionalReflection.add(target)
            if (attrs.unsafe) unconditionalUnsafe.add(target)
            if (attrs.hasConstructor) unconditionalConstructors.add(target)
            if (attrs.unsafe || attrs.hasConstructor) unconditionalInstantiable.add(target)
            if (attrs.serializable) serializationTypes.add(target)
            if (attrs.methods.isNotEmpty() || attrs.wildcards.isNotEmpty()) {
                val spec = unconditionalReflectionMethods.computeIfAbsent(target) { MutableMethodSpec() }
                spec.explicit.addAll(attrs.methods)
                spec.wildcards.addAll(attrs.wildcards)
            }
        }

        private val conditionalConstructors = LinkedHashMap<String, MutableSet<String>>()

        private fun recordConditional(
            condition: String,
            target: String,
            attrs: ReflectionEntryAttrs,
        ) {
            conditionalReflection.computeIfAbsent(condition) { sortedSetOf() }.add(target)
            if (attrs.hasConstructor) {
                conditionalConstructors.computeIfAbsent(condition) { sortedSetOf() }.add(target)
            }
            if (attrs.unsafe || attrs.hasConstructor) {
                conditionalInstantiable.computeIfAbsent(condition) { sortedSetOf() }.add(target)
            }
            if (attrs.unsafe && !attrs.hasConstructor) {
                conditionalUnsafe.computeIfAbsent(condition) { sortedSetOf() }.add(target)
            }
            if (attrs.serializable) conditionalSerialization.computeIfAbsent(condition) { sortedSetOf() }.add(target)
            if (attrs.methods.isNotEmpty() || attrs.wildcards.isNotEmpty()) {
                val spec =
                    conditionalReflectionMethods
                        .computeIfAbsent(condition) { linkedMapOf() }
                        .computeIfAbsent(target) { MutableMethodSpec() }
                spec.explicit.addAll(attrs.methods)
                spec.wildcards.addAll(attrs.wildcards)
            }
        }

        fun recordSerialization(
            target: String,
            condition: String?,
        ) {
            if (condition == null) {
                serializationTypes.add(target)
                unconditionalTargets.add(target)
                unconditionalReflection.add(target)
            } else {
                conditionalSerialization.computeIfAbsent(condition) { sortedSetOf() }.add(target)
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
                allRegisteredReflectionTargets = unconditionalTargets,
                unsafeAllocatedTypes = (unconditionalUnsafe - unconditionalConstructors).toSortedSet(),
                conditionalProxyByTrigger = conditionalProxies.mapValues { it.value.toList() },
                unconditionalProxies = unconditionalProxies,
                jniTypes = jniTypes,
                instantiableReflectionTypes = unconditionalInstantiable,
                unconditionalReflectionMethods =
                    unconditionalReflectionMethods
                        .filterValues { it.explicit.isNotEmpty() || it.wildcards.isNotEmpty() }
                        .mapValues { it.value.freeze() },
                conditionalReflectionMethodsByTrigger =
                    conditionalReflectionMethods.mapValues { (_, byTarget) ->
                        byTarget
                            .filterValues { it.explicit.isNotEmpty() || it.wildcards.isNotEmpty() }
                            .mapValues { it.value.freeze() }
                    },
                conditionalInstantiableByTrigger = conditionalInstantiable.mapValues { it.value.toSet() },
                conditionalUnsafeByTrigger =
                    conditionalUnsafe
                        .mapValues { (cond, unsafeSet) ->
                            (
                                unsafeSet -
                                    conditionalConstructors[cond].orEmpty() -
                                    unconditionalConstructors -
                                    conditionalSerialization[cond].orEmpty() -
                                    serializationTypes
                            ).toSet()
                        }.filterValues { it.isNotEmpty() },
                conditionalJniByTrigger = conditionalJni.mapValues { it.value.toSet() },
                serializationTypes = serializationTypes,
                conditionalSerializationByTrigger = conditionalSerialization.mapValues { it.value.toSet() },
            )
    }
}
