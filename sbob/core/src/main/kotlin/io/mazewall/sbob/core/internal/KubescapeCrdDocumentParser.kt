package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.core.internal.JvmEnricherDocumentParser.invalidConfig
import io.mazewall.sbob.core.internal.JvmEnricherDocumentParser.str
import kotlinx.serialization.json.JsonObject
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Hardened parser for native Kubescape `ContainerProfile` and `ApplicationProfile` CRD documents
 * (YAML or JSON) carrying optional `callStackSymbols` (`"sym:<32-hex>"`) and root-to-leaf
 * `identifiedCallStacks` with optional syscall `context`.
 */
internal object KubescapeCrdDocumentParser {
    private const val API_GROUP_PREFIX = "spdx.softwarecomposition.kubescape.io/"
    private const val MAX_CODE_POINTS = 8 * 1024 * 1024
    private const val MAX_CALL_STACK_DEPTH = 256
    private const val SYM_PREFIX = "sym:"
    private const val WORKLOAD_CONTAINER_LABEL = "kubescape.io/workload-container-name"
    private val supportedKinds = setOf("ContainerProfile", "ApplicationProfile")
    private val jvmFrameTypes = setOf("jvm", "hotspot")
    private val symKeyRegex = Regex("^sym:[0-9a-f]{32}$")
    private val containerSectionKeys = listOf("containers", "initContainers", "ephemeralContainers")

    fun isKubescapeCrdJsonObject(obj: JsonObject): Boolean {
        val apiVersion = obj.str("apiVersion") ?: return false
        val kind = obj.str("kind") ?: return false
        return apiVersion.startsWith(API_GROUP_PREFIX) && kind in supportedKinds
    }

    fun looksLikeYamlCrd(raw: String): Boolean {
        if ("apiVersion:" !in raw || "kind:" !in raw) {
            return false
        }
        val doc = parseYamlDocument(raw)
        return isKubescapeCrdMap(doc)
    }

    fun parse(
        raw: String,
        containerName: String? = null,
    ): List<RuntimeObservation> {
        val doc = parseYamlDocument(raw)
        if (!isKubescapeCrdMap(doc)) {
            val apiVersion = doc["apiVersion"]?.toString().orEmpty()
            val kind = doc["kind"]?.toString().orEmpty()
            invalidConfig(
                "Unsupported Kubescape CRD apiVersion='$apiVersion' kind='$kind'; " +
                    "expected ${API_GROUP_PREFIX}* with kind ContainerProfile or ApplicationProfile",
            )
        }
        val spec =
            doc["spec"] as? Map<*, *>
                ?: invalidConfig("Kubescape CRD 'spec' must be an object/mapping")
        val normalizedTarget = containerName?.trim()?.takeIf(String::isNotEmpty)
        val topLevelSymbols = parseSymbolTable(spec["callStackSymbols"])
        val containers = collectContainerSections(spec)
        return if (containers.isNotEmpty()) {
            val selected =
                JvmEnricherDocumentParser.selectContainers(
                    items = containers,
                    requestedName = normalizedTarget,
                    formatLabel = "Kubescape CRD",
                    primaryNameOf = { it["name"]?.toString() },
                    matchesName = { item, target -> item["name"]?.toString() == target },
                )
            selected.flatMap { section ->
                val mergedSymbols = topLevelSymbols + parseSymbolTable(section["callStackSymbols"])
                parseIdentifiedCallStacks(section["identifiedCallStacks"], mergedSymbols)
            }
        } else {
            validateFlatContainerTarget(doc, normalizedTarget)
            parseIdentifiedCallStacks(spec["identifiedCallStacks"], topLevelSymbols)
        }
    }

    private fun isKubescapeCrdMap(doc: Map<*, *>): Boolean {
        val apiVersion = doc["apiVersion"] as? String ?: return false
        val kind = doc["kind"] as? String ?: return false
        return apiVersion.startsWith(API_GROUP_PREFIX) && kind in supportedKinds
    }

    private fun parseYamlDocument(raw: String): Map<*, *> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            invalidConfig("Kubescape CRD payload is blank")
        }
        val settings =
            LoadSettings
                .builder()
                .setMaxAliasesForCollections(0)
                .setAllowRecursiveKeys(false)
                .setCodePointLimit(MAX_CODE_POINTS)
                .build()
        val loaded =
            try {
                Load(settings).loadFromString(trimmed)
            } catch (ex: YamlEngineException) {
                invalidConfig("Malformed Kubescape CRD YAML: ${ex.message ?: "parse error"}", cause = ex)
            }
        return loaded as? Map<*, *>
            ?: invalidConfig("Expected YAML/JSON object for Kubescape CRD payload")
    }

    private fun collectContainerSections(spec: Map<*, *>): List<Map<*, *>> =
        containerSectionKeys.flatMap { key ->
            val rawList = spec[key] as? List<*> ?: return@flatMap emptyList()
            rawList.mapNotNull { it as? Map<*, *> }
        }

    private fun validateFlatContainerTarget(
        doc: Map<*, *>,
        requestedName: String?,
    ) {
        if (requestedName == null) {
            return
        }
        val metadata = doc["metadata"] as? Map<*, *>
        val labels = metadata?.get("labels") as? Map<*, *>
        val labelName = labels?.get(WORKLOAD_CONTAINER_LABEL)?.toString()
        val metaName = metadata?.get("name")?.toString()
        if (requestedName != labelName && requestedName != metaName) {
            invalidConfig(
                "Flat Kubescape CRD does not match --container '$requestedName' " +
                    "(metadata.name=${metaName ?: "<none>"}, $WORKLOAD_CONTAINER_LABEL=${labelName ?: "<none>"})",
            )
        }
    }

    private fun parseSymbolTable(raw: Any?): Map<String, Map<*, *>> {
        if (raw == null) {
            return emptyMap()
        }
        val table =
            raw as? Map<*, *>
                ?: invalidConfig("Kubescape CRD 'callStackSymbols' must be a mapping")
        val out = LinkedHashMap<String, Map<*, *>>(table.size)
        for ((k, v) in table) {
            val key = k as? String ?: invalidConfig("Kubescape CRD 'callStackSymbols' key must be a string")
            if (!symKeyRegex.matches(key)) {
                invalidConfig("Malformed Kubescape CRD callStackSymbols key '$key'; expected sym:<32-hex>")
            }
            val entry =
                v as? Map<*, *>
                    ?: invalidConfig("Kubescape CRD callStackSymbols entry '$key' must be a mapping")
            out[key] = entry
        }
        return out
    }

    private fun parseIdentifiedCallStacks(
        raw: Any?,
        symbols: Map<String, Map<*, *>>,
    ): List<RuntimeObservation> {
        if (raw == null) {
            return emptyList()
        }
        val list =
            raw as? List<*>
                ?: invalidConfig("Kubescape CRD 'identifiedCallStacks' must be a list")
        val out = mutableListOf<RuntimeObservation>()
        for (item in list) {
            val entry = item as? Map<*, *> ?: continue
            val ctx = entry["context"] as? Map<*, *> ?: continue
            val syscall =
                ctx["syscall"]
                    ?.toString()
                    ?.trim()
                    ?.lowercase(Locale.ROOT)
                    ?.takeIf(String::isNotEmpty)
                    ?: invalidConfig("Kubescape CRD identifiedCallStack context is missing 'syscall'")
            val openFlags = extractOpenFlags(ctx["openFlags"])
            val openEffects = if (openFlags.isEmpty()) null else SyscallEffectMapper.openEffectsFromFlagNames(openFlags)
            val netProto = ctx["netProto"]
                ?.toString()
                ?.trim()
                ?.lowercase(Locale.ROOT)
                ?.takeIf(String::isNotEmpty)
            val effects = SyscallEffectMapper.deriveEffects(syscall, openEffects, netProto)
            val resources = buildList {
                ctx["path"]?.toString()?.takeIf(String::isNotBlank)?.let(::add)
                ctx["endpoint"]?.toString()?.takeIf(String::isNotBlank)?.let(::add)
            }
            val root =
                (entry["callStack"] as? Map<*, *>)?.get("root") as? Map<*, *>
                    ?: invalidConfig("Kubescape CRD identifiedCallStack is missing 'callStack.root'")
            val paths = mutableListOf<List<RuntimeStackFrame>>()
            collectRootToLeafPaths(root, symbols, mutableListOf(), paths, depth = 1)
            for (rootToLeaf in paths) {
                // Reverse Kubescape root-to-leaf path into Mazewall leaf-first order.
                out.add(
                    RuntimeObservation(
                        syscall = syscall,
                        effects = effects,
                        resources = resources,
                        stackTrace = rootToLeaf.asReversed(),
                    ),
                )
            }
        }
        return out
    }

    private fun extractOpenFlags(raw: Any?): List<String> {
        val list = raw as? List<*> ?: return emptyList()
        return list.mapNotNull { it?.toString()?.takeIf(String::isNotBlank) }
    }

    private fun collectRootToLeafPaths(
        node: Map<*, *>,
        symbols: Map<String, Map<*, *>>,
        current: MutableList<RuntimeStackFrame>,
        out: MutableList<List<RuntimeStackFrame>>,
        depth: Int,
    ) {
        if (depth > MAX_CALL_STACK_DEPTH) {
            invalidConfig("Kubescape CRD callStack depth exceeds maximum limit of $MAX_CALL_STACK_DEPTH")
        }
        val frameMap = node["frame"] as? Map<*, *>
        val decoded = frameMap?.let { decodeNodeFrame(it, symbols) }
        val pushed = decoded != null
        if (decoded != null) {
            current.add(decoded)
        }
        val children = (node["children"] as? List<*>)?.mapNotNull { it as? Map<*, *> }.orEmpty()
        if (children.isEmpty()) {
            out.add(current.toList())
        } else {
            for (child in children) {
                collectRootToLeafPaths(child, symbols, current, out, depth + 1)
            }
        }
        if (pushed) {
            current.removeAt(current.lastIndex)
        }
    }

    private fun decodeNodeFrame(
        frame: Map<*, *>,
        symbols: Map<String, Map<*, *>>,
    ): RuntimeStackFrame? {
        val fileId = frame["fileID"]?.toString()?.trim().orEmpty()
        val lineno = frame["lineno"]?.toString()?.trim()?.toIntOrNull() ?: -1
        if (fileId.isEmpty()) {
            return null
        }
        if (!fileId.startsWith(SYM_PREFIX)) {
            return JvmEnricherDocumentParser.decodeJavaSymbol(fileId)?.copy(lineNumber = lineno)
        }
        if (!symKeyRegex.matches(fileId)) {
            invalidConfig("Malformed Kubescape CRD frame fileID '$fileId'; expected sym:<32-hex>")
        }
        val sym =
            symbols[fileId]
                ?: invalidConfig("Missing Kubescape CRD callStackSymbols entry for '$fileId'")
        return decodeSymbolEntry(sym, fallbackLine = lineno)
    }

    private fun decodeSymbolEntry(
        sym: Map<*, *>,
        fallbackLine: Int,
    ): RuntimeStackFrame? {
        val frameType = sym["frameType"]
            ?.toString()
            ?.trim()
            ?.lowercase(Locale.ROOT)
            ?.takeIf(String::isNotEmpty)
        if (frameType != null && frameType !in jvmFrameTypes) {
            return null
        }
        val fileName = sym["sourceFile"]?.toString()?.takeIf(String::isNotBlank)
        val line =
            (sym["line"] as? Number)?.toInt()?.takeIf { it > 0 }
                ?: fallbackLine
        val className = sym["className"]
            ?.toString()
            ?.trim()
            ?.replace('/', '.')
            ?.takeIf(String::isNotEmpty)
        val methodName = sym["methodName"]?.toString()?.trim()?.takeIf(String::isNotEmpty)
        return if (className != null && methodName != null) {
            RuntimeStackFrame(
                className = className,
                methodName = methodName,
                fileName = fileName,
                lineNumber = line,
            )
        } else {
            sym["functionName"]
                ?.toString()
                ?.let(JvmEnricherDocumentParser::decodeJavaSymbol)
                ?.copy(fileName = fileName, lineNumber = line)
        }
    }
}
