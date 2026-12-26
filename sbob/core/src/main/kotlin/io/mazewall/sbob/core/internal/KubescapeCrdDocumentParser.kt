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
    private const val MAX_YAML_FLOW_DEPTH = 600
    private const val MAX_YAML_BLOCK_INDENT = 1024
    private const val MAX_CALL_STACK_DEPTH = 256
    private const val MAX_PATHS_PER_ENTRY = 10_000
    private const val MAX_TOTAL_OBSERVATIONS = 100_000
    private const val SYM_PREFIX = "sym:"
    private const val WORKLOAD_CONTAINER_LABEL = "kubescape.io/workload-container-name"
    private val supportedKinds = setOf("ContainerProfile", "ApplicationProfile")
    private val jvmFrameTypes = setOf("jvm", "hotspot")
    private val symKeyRegex = Regex("^sym:[0-9a-f]{32}$")
    private val apiVersionKeyRegex = Regex("""(?:^|[\s{,])["']?apiVersion["']?\s*:""")
    private val kindKeyRegex = Regex("""(?:^|[\s{,])["']?kind["']?\s*:""")
    private val containerSectionKeys = listOf("containers", "initContainers", "ephemeralContainers")

    fun isKubescapeCrdJsonObject(obj: JsonObject): Boolean {
        val apiVersion = obj.str("apiVersion") ?: return false
        val kind = obj.str("kind") ?: return false
        return apiVersion.startsWith(API_GROUP_PREFIX) && kind in supportedKinds
    }

    fun looksLikeYamlCrd(raw: String): Boolean {
        val hasHeaders = apiVersionKeyRegex.containsMatchIn(raw) && kindKeyRegex.containsMatchIn(raw)
        if (!hasHeaders) {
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
            val apiVersion = scalarString(doc["apiVersion"], "apiVersion").orEmpty()
            val kind = scalarString(doc["kind"], "kind").orEmpty()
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
                    primaryNameOf = { scalarString(it["name"], "container.name") },
                    matchesName = { item, target -> scalarString(item["name"], "container.name") == target },
                )
            val totalCounter = IntArray(1)
            selected.flatMap { section ->
                val mergedSymbols = topLevelSymbols + parseSymbolTable(section["callStackSymbols"])
                parseIdentifiedCallStacks(section["identifiedCallStacks"], mergedSymbols, totalCounter)
            }
        } else {
            validateFlatContainerTarget(doc, normalizedTarget)
            parseIdentifiedCallStacks(spec["identifiedCallStacks"], topLevelSymbols, IntArray(1))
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
        if (trimmed.length > MAX_CODE_POINTS) {
            invalidConfig("Kubescape CRD YAML exceeds maximum size of $MAX_CODE_POINTS characters")
        }
        enforceYamlNestingLimit(trimmed)
        val settings =
            LoadSettings
                .builder()
                .setMaxAliasesForCollections(0)
                .setAllowDuplicateKeys(false)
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

    private fun enforceYamlNestingLimit(yaml: String) {
        var state = initialYamlState(flowDepth = 0)
        for (ch in yaml) {
            state =
                when {
                    ch == '\n' || ch == '\r' -> initialYamlState(flowDepth = state.flowDepth)
                    !state.inComment -> stepYamlChar(ch, state)
                    else -> state
                }
        }
    }

    private fun initialYamlState(flowDepth: Int): YamlScanState =
        YamlScanState(
            quote = null,
            escaped = false,
            lineStart = true,
            prevWasSpace = true,
            indent = 0,
            inComment = false,
            flowDepth = flowDepth,
        )

    private data class YamlScanState(
        val quote: Char?,
        val escaped: Boolean,
        val lineStart: Boolean,
        val prevWasSpace: Boolean,
        val indent: Int,
        val inComment: Boolean,
        val flowDepth: Int,
    )

    private fun stepYamlChar(
        ch: Char,
        cur: YamlScanState,
    ): YamlScanState =
        if (cur.escaped || cur.quote != null) {
            stepYamlQuoted(ch, cur)
        } else {
            stepYamlUnquoted(ch, cur)
        }

    private fun stepYamlQuoted(
        ch: Char,
        cur: YamlScanState,
    ): YamlScanState {
        val nextEscaped = !cur.escaped && cur.quote == '"' && ch == '\\'
        val nextQuote = if (!cur.escaped && ch == cur.quote) null else cur.quote
        return cur.copy(quote = nextQuote, escaped = nextEscaped, prevWasSpace = false)
    }

    private fun stepYamlUnquoted(
        ch: Char,
        cur: YamlScanState,
    ): YamlScanState {
        val prevSpace = ch == ' ' || ch == '\t'
        return when {
            ch == '#' && (cur.lineStart || cur.prevWasSpace) -> cur.copy(inComment = true, prevWasSpace = prevSpace)
            ch == '"' || ch == '\'' -> cur.copy(quote = ch, lineStart = false, prevWasSpace = false)
            else -> stepYamlFlowOrIndent(ch, cur, prevSpace)
        }
    }

    private fun stepYamlFlowOrIndent(
        ch: Char,
        cur: YamlScanState,
        prevSpace: Boolean,
    ): YamlScanState =
        when {
            ch == '{' || ch == '[' -> {
                val depth = cur.flowDepth + 1
                if (depth > MAX_YAML_FLOW_DEPTH) {
                    invalidConfig("Kubescape CRD YAML nesting depth exceeds maximum limit of $MAX_YAML_FLOW_DEPTH")
                }
                cur.copy(flowDepth = depth, lineStart = false, prevWasSpace = false)
            }
            ch == '}' || ch == ']' ->
                cur.copy(flowDepth = (cur.flowDepth - 1).coerceAtLeast(0), lineStart = false, prevWasSpace = false)
            cur.lineStart && ch == ' ' -> {
                val nextIndent = cur.indent + 1
                if (nextIndent > MAX_YAML_BLOCK_INDENT) {
                    invalidConfig("Kubescape CRD YAML indentation exceeds maximum limit of $MAX_YAML_BLOCK_INDENT")
                }
                cur.copy(indent = nextIndent, prevWasSpace = true)
            }
            else -> cur.copy(lineStart = false, prevWasSpace = prevSpace)
        }

    private fun collectContainerSections(spec: Map<*, *>): List<Map<*, *>> =
        containerSectionKeys.flatMap { key ->
            val raw = spec[key] ?: return@flatMap emptyList()
            val rawList = raw as? List<*> ?: invalidConfig("Kubescape CRD 'spec.$key' must be a list")
            rawList.mapIndexed { idx, item ->
                item as? Map<*, *> ?: invalidConfig("Kubescape CRD 'spec.$key[$idx]' must be a mapping")
            }
        }

    private fun validateFlatContainerTarget(
        doc: Map<*, *>,
        requestedName: String?,
    ) {
        if (requestedName == null) {
            return
        }
        val metadata = doc["metadata"]?.let { it as? Map<*, *> ?: invalidConfig("Kubescape CRD 'metadata' must be a mapping") }
        val labels = metadata?.get("labels")?.let { it as? Map<*, *> ?: invalidConfig("Kubescape CRD 'metadata.labels' must be a mapping") }
        val labelName = scalarString(labels?.get(WORKLOAD_CONTAINER_LABEL), WORKLOAD_CONTAINER_LABEL)
        val metaName = scalarString(metadata?.get("name"), "metadata.name")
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
        totalCounter: IntArray,
    ): List<RuntimeObservation> {
        if (raw == null) {
            return emptyList()
        }
        val list =
            raw as? List<*>
                ?: invalidConfig("Kubescape CRD 'identifiedCallStacks' must be a list")
        val out = mutableListOf<RuntimeObservation>()
        for ((idx, item) in list.withIndex()) {
            val entry = item as? Map<*, *> ?: invalidConfig("Kubescape CRD identifiedCallStacks[$idx] must be a mapping")
            val rawCtx = entry["context"] ?: continue
            val ctx = rawCtx as? Map<*, *> ?: invalidConfig("Kubescape CRD identifiedCallStacks[$idx].context must be a mapping")
            out.addAll(parseIdentifiedCallStackEntry(entry, ctx, symbols, totalCounter))
        }
        return out
    }

    private fun parseIdentifiedCallStackEntry(
        entry: Map<*, *>,
        ctx: Map<*, *>,
        symbols: Map<String, Map<*, *>>,
        totalCounter: IntArray,
    ): List<RuntimeObservation> {
        val syscall =
            scalarString(ctx["syscall"], "context.syscall")
                ?.trim()
                ?.lowercase(Locale.ROOT)
                ?.takeIf(String::isNotEmpty)
                ?: invalidConfig("Kubescape CRD identifiedCallStack context is missing 'syscall'")
        val openFlags = extractOpenFlags(ctx["openFlags"])
        val openEffects = if (openFlags.isEmpty()) null else SyscallEffectMapper.openEffectsFromFlagNames(openFlags)
        val netProto =
            scalarString(ctx["netProto"], "context.netProto")
                ?.trim()
                ?.lowercase(Locale.ROOT)
                ?.takeIf(String::isNotEmpty)
        val effects = SyscallEffectMapper.deriveEffects(syscall, openEffects, netProto)
        val resources = buildList {
            scalarString(ctx["path"], "context.path")?.takeIf(String::isNotBlank)?.let(::add)
            scalarString(ctx["endpoint"], "context.endpoint")?.takeIf(String::isNotBlank)?.let(::add)
        }
        val callStack =
            entry["callStack"]?.let { it as? Map<*, *> ?: invalidConfig("Kubescape CRD 'callStack' must be a mapping") }
        val root =
            callStack?.get("root") as? Map<*, *>
                ?: invalidConfig("Kubescape CRD identifiedCallStack is missing 'callStack.root'")
        val paths = mutableListOf<List<RuntimeStackFrame>>()
        collectRootToLeafPaths(root, symbols, mutableListOf(), paths, depth = 1)
        totalCounter[0] += paths.size
        if (totalCounter[0] > MAX_TOTAL_OBSERVATIONS) {
            invalidConfig("Kubescape CRD observations exceed maximum limit of $MAX_TOTAL_OBSERVATIONS")
        }
        // Reverse Kubescape root-to-leaf path into Mazewall leaf-first order.
        return paths.map { rootToLeaf ->
            RuntimeObservation(
                syscall = syscall,
                effects = effects,
                resources = resources,
                stackTrace = rootToLeaf.asReversed(),
            )
        }
    }

    private fun extractOpenFlags(raw: Any?): List<String> {
        if (raw == null) return emptyList()
        val list = raw as? List<*> ?: invalidConfig("Kubescape CRD context.openFlags must be a list")
        return list.mapNotNull { scalarString(it, "context.openFlags")?.takeIf(String::isNotBlank) }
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
        val frameMap = node["frame"]?.let { it as? Map<*, *> ?: invalidConfig("Kubescape CRD callStack node 'frame' must be a mapping") }
        val decoded = frameMap?.let { decodeNodeFrame(it, symbols) }
        val pushed = decoded != null
        if (decoded != null) {
            current.add(decoded)
        }
        val rawChildren = node["children"]
        val children =
            if (rawChildren == null) {
                emptyList()
            } else {
                val list = rawChildren as? List<*> ?: invalidConfig("Kubescape CRD callStack node 'children' must be a list")
                list.map { it as? Map<*, *> ?: invalidConfig("Kubescape CRD callStack child node must be a mapping") }
            }
        if (children.isEmpty()) {
            if (out.size >= MAX_PATHS_PER_ENTRY) {
                invalidConfig("Kubescape CRD callStack paths exceed maximum limit of $MAX_PATHS_PER_ENTRY per entry")
            }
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
        val fileId = scalarString(frame["fileID"], "frame.fileID")?.trim().orEmpty()
        val lineno = scalarString(frame["lineno"], "frame.lineno")?.trim()?.toIntOrNull() ?: -1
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
        val frameType =
            scalarString(sym["frameType"], "symbol.frameType")
                ?.trim()
                ?.lowercase(Locale.ROOT)
                ?.takeIf(String::isNotEmpty)
        if (frameType != null && frameType !in jvmFrameTypes) {
            return null
        }
        val fileName = scalarString(sym["sourceFile"], "symbol.sourceFile")?.takeIf(String::isNotBlank)
        val line =
            (sym["line"] as? Number)?.toInt()?.takeIf { it > 0 }
                ?: fallbackLine
        val className =
            scalarString(sym["className"], "symbol.className")
                ?.trim()
                ?.replace('/', '.')
                ?.takeIf(String::isNotEmpty)
        val methodName = scalarString(sym["methodName"], "symbol.methodName")?.trim()?.takeIf(String::isNotEmpty)
        return if (className != null && methodName != null) {
            RuntimeStackFrame(
                className = className,
                methodName = methodName,
                fileName = fileName,
                lineNumber = line,
            )
        } else {
            scalarString(sym["functionName"], "symbol.functionName")
                ?.let(JvmEnricherDocumentParser::decodeJavaSymbol)
                ?.copy(fileName = fileName, lineNumber = line)
        }
    }

    private fun scalarString(
        value: Any?,
        field: String,
    ): String? =
        when (value) {
            null -> null
            is String -> value
            is Number, is Boolean -> value.toString()
            else -> invalidConfig("Kubescape CRD field '$field' must be a scalar value")
        }
}
