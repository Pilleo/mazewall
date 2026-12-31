package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.common.Anchor
import org.snakeyaml.engine.v2.composer.Composer
import org.snakeyaml.engine.v2.events.AliasEvent
import org.snakeyaml.engine.v2.events.DocumentEndEvent
import org.snakeyaml.engine.v2.events.Event
import org.snakeyaml.engine.v2.events.MappingEndEvent
import org.snakeyaml.engine.v2.events.MappingStartEvent
import org.snakeyaml.engine.v2.events.ScalarEvent
import org.snakeyaml.engine.v2.events.SequenceEndEvent
import org.snakeyaml.engine.v2.events.SequenceStartEvent
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import org.snakeyaml.engine.v2.nodes.MappingNode
import org.snakeyaml.engine.v2.nodes.Node
import org.snakeyaml.engine.v2.nodes.ScalarNode
import org.snakeyaml.engine.v2.nodes.SequenceNode
import org.snakeyaml.engine.v2.nodes.Tag
import org.snakeyaml.engine.v2.parser.ParserImpl
import org.snakeyaml.engine.v2.resolver.CoreScalarResolver
import org.snakeyaml.engine.v2.resolver.ScalarResolver
import org.snakeyaml.engine.v2.scanner.StreamReader
import org.snakeyaml.engine.v2.schema.CoreSchema
import java.util.IdentityHashMap
import java.util.Optional

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Shared bounded `snakeyaml-engine` loader for framework logging configuration files.
 *
 * Enforces code-point, event-count, nesting-depth, alias-count (including scalar aliases),
 * explicit-tag allowlist, cycle, duplicate-key, and expanded-node budgets, and expands YAML
 * plain `<<` merge keys deterministically without invoking SnakeYAML's `MergeUtils.flatten()`.
 */
public object BoundedYamlConfigLoader {
    public const val MAX_CONFIG_CODE_POINTS: Int = 4 * 1024 * 1024
    public const val MAX_WALK_DEPTH: Int = 32
    public const val MAX_YAML_EVENTS: Int = 250_000
    public const val MAX_YAML_ALIASES: Int = 50
    public const val MAX_EXPANDED_NODES: Int = 25_000
    private const val UTF8_BOM: Char = '\uFEFF'
    private val coreTagConstructors = CoreSchema().schemaTagConstructors
    private val allowedExplicitTags =
        setOf(
            Tag.STR.value,
            Tag.BOOL.value,
            Tag.INT.value,
            Tag.FLOAT.value,
            Tag.NULL.value,
            Tag.SEQ.value,
            Tag.MAP.value,
        )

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
                .setSchema(NoMergeCoreSchema())
                .setCodePointLimit(MAX_CONFIG_CODE_POINTS)
                .setMaxAliasesForCollections(maxAliases)
                .build()
        verifyYamlEvents(text, settings, maxDepth, maxAliases = maxAliases) { detail, cause ->
            failYaml(label, sourcePath, detail, cause)
        }
        val composedDocs =
            try {
                val composer = Composer(settings, ParserImpl(settings, StreamReader(settings, text)))
                buildList<Node> {
                    while (composer.hasNext()) {
                        add(composer.next())
                    }
                }
            } catch (ex: YamlEngineException) {
                failYaml(label, sourcePath, ex.message.orEmpty(), ex)
            } catch (ex: IllegalArgumentException) {
                failYaml(label, sourcePath, ex.message.orEmpty(), ex)
            }
        val state = MaterializeState(sourcePath, label, maxDepth, maxExpandedNodes)
        return composedDocs.map { doc -> materializeNode(doc, depth = 0, state = state) }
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

    /**
     * Validates YAML parser events for event-count, alias-count, nesting-depth, explicit-tag
     * allowlist, and open-anchor cycle constraints before constructing nodes.
     */
    internal fun verifyYamlEvents(
        yaml: String,
        settings: LoadSettings,
        maxDepth: Int,
        maxEvents: Int = MAX_YAML_EVENTS,
        maxAliases: Int = MAX_YAML_ALIASES,
        onFailure: (String, Throwable?) -> Nothing,
    ) {
        val state = EventVerifyState(maxDepth, maxEvents, maxAliases, onFailure)
        try {
            val parser = ParserImpl(settings, StreamReader(settings, yaml))
            while (parser.hasNext()) {
                state.process(parser.next())
            }
        } catch (ex: YamlEngineException) {
            onFailure("Malformed YAML: ${ex.message ?: "parse error"}", ex)
        } catch (ex: IllegalArgumentException) {
            onFailure("Malformed YAML: ${ex.message ?: "parse error"}", ex)
        }
    }

    /** Disables implicit `<<` -> `Tag.MERGE` resolution so `Composer` never calls `MergeUtils.flatten()`. */
    private class NoMergeCoreSchema : CoreSchema() {
        override fun getScalarResolver(): ScalarResolver = CoreScalarResolver(false)
    }

    private class EventVerifyState(
        private val maxDepth: Int,
        private val maxEvents: Int,
        private val maxAliases: Int,
        private val onFailure: (String, Throwable?) -> Nothing,
    ) {
        private var depth: Int = 0
        private var eventCount: Int = 0
        private var aliasCount: Int = 0
        private var nextNodeId: Long = 0L
        private val openNodeStack = ArrayDeque<Long>()
        private val openNodeSet = HashSet<Long>()
        private val anchorToNodeId = HashMap<String, Long>()

        fun process(event: Event) {
            eventCount++
            if (eventCount > maxEvents) {
                onFailure("event count exceeds $maxEvents", null)
            }
            when (event) {
                is AliasEvent -> handleAlias(event)
                is MappingStartEvent -> handleCollectionStart(event.tag, event.anchor)
                is SequenceStartEvent -> handleCollectionStart(event.tag, event.anchor)
                is MappingEndEvent, is SequenceEndEvent -> handleCollectionEnd()
                is ScalarEvent -> handleScalar(event)
                is DocumentEndEvent -> anchorToNodeId.clear()
                else -> Unit
            }
        }

        private fun handleAlias(event: AliasEvent) {
            aliasCount++
            if (aliasCount > maxAliases) {
                onFailure("alias count exceeds $maxAliases", null)
            }
            val aliasName = event.alias.value
            val targetId = anchorToNodeId[aliasName]
            if (targetId != null && targetId in openNodeSet) {
                onFailure("recursive alias cycle on '*$aliasName'", null)
            }
        }

        private fun handleCollectionStart(
            tag: Optional<String>,
            anchor: Optional<Anchor>,
        ) {
            verifyExplicitTag(tag)
            depth++
            if (depth > maxDepth) {
                onFailure("nesting depth exceeds $maxDepth", null)
            }
            val nodeId = ++nextNodeId
            openNodeStack.addLast(nodeId)
            openNodeSet.add(nodeId)
            anchor.orElse(null)?.let { anchorToNodeId[it.value] = nodeId }
        }

        private fun handleCollectionEnd() {
            depth = (depth - 1).coerceAtLeast(0)
            if (openNodeStack.isNotEmpty()) {
                openNodeSet.remove(openNodeStack.removeLast())
            }
        }

        private fun handleScalar(event: ScalarEvent) {
            verifyExplicitTag(event.tag)
            // Scalar anchors are not pushed onto openNodeStack so they shadow enclosing collection anchors properly.
            event.anchor.orElse(null)?.let { anchorToNodeId[it.value] = ++nextNodeId }
        }

        private fun verifyExplicitTag(tag: Optional<String>) {
            val tagValue = tag.orElse(null) ?: return
            if (tagValue !in allowedExplicitTags) {
                onFailure("unsupported YAML tag '$tagValue'", null)
            }
        }
    }

    private class MaterializeState(
        val sourcePath: String,
        val label: String,
        val maxDepth: Int,
        val maxExpandedNodes: Int,
    ) {
        var visitedNodes: Int = 0
        val activeStack: IdentityHashMap<Node, Boolean> = IdentityHashMap()

        fun countNode(depth: Int) {
            if (depth > maxDepth) {
                failYaml(label, sourcePath, "nesting depth exceeds $maxDepth")
            }
            visitedNodes++
            if (visitedNodes > maxExpandedNodes) {
                failYaml(label, sourcePath, "expanded node count exceeds $maxExpandedNodes")
            }
        }

        fun enterContainer(
            node: Node,
            depth: Int,
        ) {
            countNode(depth)
            if (activeStack.put(node, java.lang.Boolean.TRUE) != null) {
                failYaml(label, sourcePath, "recursive alias cycle")
            }
        }

        fun exitContainer(node: Node) {
            activeStack.remove(node)
        }
    }

    private fun materializeNode(
        node: Node,
        depth: Int,
        state: MaterializeState,
    ): Any? =
        when (node) {
            is MappingNode -> materializeMapping(node, depth, state)
            is SequenceNode -> materializeSequence(node, depth, state)
            is ScalarNode -> materializeScalar(node, depth, state)
            else -> failYaml(state.label, state.sourcePath, "unsupported YAML node type '${node.nodeType}'")
        }

    private fun materializeMapping(
        node: MappingNode,
        depth: Int,
        state: MaterializeState,
    ): Map<Any?, Any?> {
        if (node.tag != Tag.MAP) {
            failYaml(state.label, state.sourcePath, "unsupported YAML mapping tag '${node.tag.value}'")
        }
        state.enterContainer(node, depth)
        return try {
            val out = LinkedHashMap<Any?, Any?>(node.value.size)
            var mergeNode: Node? = null
            for (tuple in node.value) {
                val keyNode = tuple.keyNode
                if (isPlainMergeKey(keyNode)) {
                    requireSingleMergeKey(mergeNode, state)
                    mergeNode = tuple.valueNode
                    continue
                }
                val key = materializeNode(keyNode, depth + 1, state)
                if (out.containsKey(key)) {
                    failYaml(state.label, state.sourcePath, "duplicate key '${key ?: "null"}'")
                }
                out[key] = materializeNode(tuple.valueNode, depth + 1, state)
            }
            if (mergeNode != null) {
                applyMergeNode(out, mergeNode, depth, state)
            }
            out
        } finally {
            state.exitContainer(node)
        }
    }

    private fun requireSingleMergeKey(
        existing: Node?,
        state: MaterializeState,
    ) {
        if (existing != null) {
            failYaml(state.label, state.sourcePath, "duplicate YAML merge key '<<'")
        }
    }

    private fun isPlainMergeKey(keyNode: Node): Boolean =
        keyNode is ScalarNode &&
            keyNode.isPlain &&
            keyNode.isResolved &&
            keyNode.tag == Tag.STR &&
            keyNode.value == "<<"

    private fun materializeSequence(
        node: SequenceNode,
        depth: Int,
        state: MaterializeState,
    ): List<Any?> {
        if (node.tag != Tag.SEQ) {
            failYaml(state.label, state.sourcePath, "unsupported YAML sequence tag '${node.tag.value}'")
        }
        state.enterContainer(node, depth)
        return try {
            ArrayList<Any?>(node.value.size).apply {
                for (item in node.value) {
                    add(materializeNode(item, depth + 1, state))
                }
            }
        } finally {
            state.exitContainer(node)
        }
    }

    private fun materializeScalar(
        node: ScalarNode,
        depth: Int,
        state: MaterializeState,
    ): Any? {
        state.countNode(depth)
        if (node.tag == Tag.NULL || (node.isPlain && node.isResolved && node.value == "~")) {
            return null
        }
        return when (node.tag) {
            Tag.STR, Tag.ENV_TAG -> node.value
            Tag.BOOL, Tag.INT, Tag.FLOAT -> constructCoreScalar(node, state)
            else -> failYaml(state.label, state.sourcePath, "unsupported YAML scalar tag '${node.tag.value}'")
        }
    }

    private fun constructCoreScalar(
        node: ScalarNode,
        state: MaterializeState,
    ): Any? {
        val constructor =
            coreTagConstructors[node.tag]
                ?: failYaml(state.label, state.sourcePath, "unsupported YAML scalar tag '${node.tag.value}'")
        return try {
            constructor.construct(node)
        } catch (ex: YamlEngineException) {
            failYaml(state.label, state.sourcePath, ex.message.orEmpty(), ex)
        } catch (ex: IllegalArgumentException) {
            failYaml(state.label, state.sourcePath, ex.message.orEmpty(), ex)
        }
    }

    private fun applyMergeNode(
        target: MutableMap<Any?, Any?>,
        mergeNode: Node,
        depth: Int,
        state: MaterializeState,
    ) {
        when (mergeNode) {
            is MappingNode -> mergeIntoTarget(target, mergeNode, depth, state)
            is SequenceNode -> applyMergeSequence(target, mergeNode, depth, state)
            else -> failYaml(state.label, state.sourcePath, "YAML merge key '<<' must reference a mapping or sequence of mappings")
        }
    }

    private fun applyMergeSequence(
        target: MutableMap<Any?, Any?>,
        mergeNode: SequenceNode,
        depth: Int,
        state: MaterializeState,
    ) {
        if (mergeNode.tag != Tag.SEQ) {
            failYaml(state.label, state.sourcePath, "unsupported YAML sequence tag '${mergeNode.tag.value}'")
        }
        state.enterContainer(mergeNode, depth)
        try {
            for (item in mergeNode.value) {
                val mapNode =
                    item as? MappingNode
                        ?: failYaml(state.label, state.sourcePath, "YAML merge key '<<' must reference mappings")
                mergeIntoTarget(target, mapNode, depth, state)
            }
        } finally {
            state.exitContainer(mergeNode)
        }
    }

    private fun mergeIntoTarget(
        target: MutableMap<Any?, Any?>,
        source: MappingNode,
        depth: Int,
        state: MaterializeState,
    ) {
        for ((k, v) in materializeMapping(source, depth, state)) {
            target.putIfAbsent(k, v)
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
