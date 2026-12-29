package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.events.AliasEvent
import org.snakeyaml.engine.v2.events.MappingEndEvent
import org.snakeyaml.engine.v2.events.MappingStartEvent
import org.snakeyaml.engine.v2.events.SequenceEndEvent
import org.snakeyaml.engine.v2.events.SequenceStartEvent
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import org.snakeyaml.engine.v2.parser.ParserImpl
import org.snakeyaml.engine.v2.scanner.StreamReader
import java.util.IdentityHashMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Shared bounded `snakeyaml-engine` loader for framework logging configuration files.
 *
 * Enforces code-point, event-count, nesting-depth, alias-count (including scalar aliases),
 * cycle, and expanded-node budgets, and expands YAML `<<` merge keys deterministically.
 */
public object BoundedYamlConfigLoader {
    public const val MAX_CONFIG_CODE_POINTS: Int = 4 * 1024 * 1024
    public const val MAX_WALK_DEPTH: Int = 32
    public const val MAX_YAML_EVENTS: Int = 250_000
    public const val MAX_YAML_ALIASES: Int = 50
    public const val MAX_EXPANDED_NODES: Int = 25_000
    private const val UTF8_BOM: Char = '\uFEFF'

    /** Parses a multi-document YAML string under strict resource and alias-expansion budgets. */
    public fun parseDocuments(
        rawYaml: String,
        sourcePath: String,
        label: String,
        maxDepth: Int = MAX_WALK_DEPTH,
        maxAliases: Int = MAX_YAML_ALIASES,
        maxExpandedNodes: Int = MAX_EXPANDED_NODES,
    ): List<Any?> {
        val text = if (rawYaml.startsWith(UTF8_BOM)) rawYaml.substring(1) else rawYaml
        val settings =
            LoadSettings
                .builder()
                .setAllowDuplicateKeys(false)
                .setAllowRecursiveKeys(false)
                .setSchema(
                    org.snakeyaml.engine.v2.schema
                    .CoreSchema(),
                ).setCodePointLimit(MAX_CONFIG_CODE_POINTS)
                .setMaxAliasesForCollections(maxAliases)
                .build()
        verifyEventLimits(text, settings, sourcePath, label, maxDepth, maxAliases)
        val rawDocs =
            try {
                Load(settings).loadAllFromString(text).toList()
            } catch (ex: YamlEngineException) {
                failYaml(label, sourcePath, ex.message.orEmpty(), ex)
            } catch (ex: IllegalArgumentException) {
                failYaml(label, sourcePath, ex.message.orEmpty(), ex)
            }
        val state = NormalizeState(sourcePath, label, maxDepth, maxExpandedNodes)
        return rawDocs.map { doc -> normalizeNode(doc, depth = 0, state = state) }
    }

    /** Flattens parsed YAML documents into dotted `(key, value)` pairs for non-null scalars. */
    public fun flattenScalarEntries(
        documents: List<Any?>,
        sourcePath: String,
        label: String,
        maxDepth: Int = MAX_WALK_DEPTH,
        maxExpandedNodes: Int = MAX_EXPANDED_NODES,
    ): List<Pair<String, String>> {
        val out = mutableListOf<Pair<String, String>>()
        val visited = IntArray(1)
        val active = IdentityHashMap<Any, Boolean>()
        for (doc in documents) {
            flattenNode(doc, prefix = "", depth = 0, sourcePath, label, maxDepth, maxExpandedNodes, visited, active, out)
        }
        return out
    }

    private fun verifyEventLimits(
        yaml: String,
        settings: LoadSettings,
        sourcePath: String,
        label: String,
        maxDepth: Int,
        maxAliases: Int,
    ) {
        var depth = 0
        var eventCount = 0
        var aliasCount = 0
        try {
            val parser = ParserImpl(settings, StreamReader(settings, yaml))
            while (parser.hasNext()) {
                val event = parser.next()
                eventCount++
                if (eventCount > MAX_YAML_EVENTS) {
                    failYaml(label, sourcePath, "event count exceeds $MAX_YAML_EVENTS")
                }
                when (event) {
                    is AliasEvent -> {
                        aliasCount++
                        if (aliasCount > maxAliases) {
                            failYaml(label, sourcePath, "alias count exceeds $maxAliases")
                        }
                    }
                    is MappingStartEvent, is SequenceStartEvent -> {
                        depth++
                        if (depth > maxDepth) {
                            failYaml(label, sourcePath, "nesting depth exceeds $maxDepth")
                        }
                    }
                    is MappingEndEvent, is SequenceEndEvent -> depth = (depth - 1).coerceAtLeast(0)
                    else -> Unit
                }
            }
        } catch (ex: YamlEngineException) {
            failYaml(label, sourcePath, ex.message.orEmpty(), ex)
        } catch (ex: IllegalArgumentException) {
            failYaml(label, sourcePath, ex.message.orEmpty(), ex)
        }
    }

    private class NormalizeState(
        val sourcePath: String,
        val label: String,
        val maxDepth: Int,
        val maxExpandedNodes: Int,
    ) {
        var visitedNodes: Int = 0
        val activeStack: IdentityHashMap<Any, Boolean> = IdentityHashMap()

        fun enterNode(
            node: Any,
            depth: Int,
        ) {
            if (depth > maxDepth) {
                failYaml(label, sourcePath, "nesting depth exceeds $maxDepth")
            }
            visitedNodes++
            if (visitedNodes > maxExpandedNodes) {
                failYaml(label, sourcePath, "expanded node count exceeds $maxExpandedNodes")
            }
            if (activeStack.put(node, java.lang.Boolean.TRUE) != null) {
                failYaml(label, sourcePath, "recursive alias cycle")
            }
        }

        fun exitNode(node: Any) {
            activeStack.remove(node)
        }
    }

    private fun normalizeNode(
        node: Any?,
        depth: Int,
        state: NormalizeState,
    ): Any? =
        when (node) {
            is Map<*, *> -> normalizeMap(node, depth, state)
            is List<*> -> normalizeList(node, depth, state)
            else -> {
                state.visitedNodes++
                if (state.visitedNodes > state.maxExpandedNodes) {
                    failYaml(state.label, state.sourcePath, "expanded node count exceeds ${state.maxExpandedNodes}")
                }
                node
            }
        }

    private fun normalizeMap(
        map: Map<*, *>,
        depth: Int,
        state: NormalizeState,
    ): Map<Any?, Any?> {
        state.enterNode(map, depth)
        return try {
            val out = LinkedHashMap<Any?, Any?>(map.size)
            var mergeRaw: Any? = null
            var hasMerge = false
            for ((rawKey, rawValue) in map) {
                if (rawKey == "<<") {
                    mergeRaw = rawValue
                    hasMerge = true
                } else {
                    out[rawKey] = normalizeNode(rawValue, depth + 1, state)
                }
            }
            if (hasMerge) {
                applyMergeKey(out, mergeRaw, depth + 1, state)
            }
            out
        } finally {
            state.exitNode(map)
        }
    }

    private fun normalizeList(
        list: List<*>,
        depth: Int,
        state: NormalizeState,
    ): List<Any?> {
        state.enterNode(list, depth)
        return try {
            ArrayList<Any?>(list.size).apply {
                for (item in list) {
                    add(normalizeNode(item, depth + 1, state))
                }
            }
        } finally {
            state.exitNode(list)
        }
    }

    private fun applyMergeKey(
        target: MutableMap<Any?, Any?>,
        mergeRaw: Any?,
        depth: Int,
        state: NormalizeState,
    ) {
        val sources =
            when (val normalized = normalizeNode(mergeRaw, depth, state)) {
                is Map<*, *> -> listOf(normalized)
                is List<*> ->
                    normalized.map { item ->
                        item as? Map<*, *>
                            ?: failYaml(state.label, state.sourcePath, "YAML merge key '<<' must reference mappings")
                    }
                else -> failYaml(state.label, state.sourcePath, "YAML merge key '<<' must reference a mapping or sequence of mappings")
            }
        for (source in sources) {
            for ((k, v) in source) {
                target.putIfAbsent(k, v)
            }
        }
    }

    private fun flattenNode(
        node: Any?,
        prefix: String,
        depth: Int,
        sourcePath: String,
        label: String,
        maxDepth: Int,
        maxExpandedNodes: Int,
        visited: IntArray,
        active: IdentityHashMap<Any, Boolean>,
        out: MutableList<Pair<String, String>>,
    ) {
        if (node == null) return
        if (depth > maxDepth) {
            failYaml(label, sourcePath, "nesting depth exceeds $maxDepth")
        }
        visited[0]++
        if (visited[0] > maxExpandedNodes) {
            failYaml(label, sourcePath, "expanded node count exceeds $maxExpandedNodes")
        }
        when (node) {
            is Map<*, *> ->
                withActiveNode(active, node, label, sourcePath) {
                    flattenMap(node, prefix, depth, sourcePath, label, maxDepth, maxExpandedNodes, visited, active, out)
                }
            is List<*> ->
                withActiveNode(active, node, label, sourcePath) {
                    for (item in node) {
                        flattenNode(item, prefix, depth + 1, sourcePath, label, maxDepth, maxExpandedNodes, visited, active, out)
                    }
                }
        }
    }

    private fun withActiveNode(
        active: IdentityHashMap<Any, Boolean>,
        node: Any,
        label: String,
        sourcePath: String,
        block: () -> Unit,
    ) {
        if (active.put(node, java.lang.Boolean.TRUE) != null) {
            failYaml(label, sourcePath, "recursive alias cycle")
        }
        try {
            block()
        } finally {
            active.remove(node)
        }
    }

    private fun flattenMap(
        node: Map<*, *>,
        prefix: String,
        depth: Int,
        sourcePath: String,
        label: String,
        maxDepth: Int,
        maxExpandedNodes: Int,
        visited: IntArray,
        active: IdentityHashMap<Any, Boolean>,
        out: MutableList<Pair<String, String>>,
    ) {
        for ((rawKey, rawValue) in node) {
            val key = rawKey?.toString().orEmpty()
            val fullKey = if (prefix.isEmpty()) key else "$prefix.$key"
            if (rawValue is Map<*, *> || rawValue is List<*>) {
                flattenNode(rawValue, fullKey, depth + 1, sourcePath, label, maxDepth, maxExpandedNodes, visited, active, out)
            } else if (rawValue != null) {
                out.add(fullKey to rawValue.toString())
            }
        }
    }

    private fun failYaml(
        label: String,
        sourcePath: String,
        detail: String,
        cause: Throwable? = null,
    ): Nothing =
        throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "Malformed $label '$sourcePath': $detail",
            cause = cause,
        )
}
