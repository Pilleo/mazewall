package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.ClassFile
import java.lang.classfile.MethodModel
import java.lang.classfile.Opcode

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * X-Ray-only classifier distinguishing provably local `java.net.URL` reads from concrete network
 * evidence, dynamic/forwarded URLs, missing bytecode, and caller-supplied external URL plumbing.
 *
 * Intentionally NOT used by `SbobGenerator` or `jdk-sink-catalog.tsv` so static RTA ceilings
 * and GraalVM Path B remain sound over-approximations.
 */
internal object XrayUrlSinkClassifier {
    internal const val MAX_CONDY_DEPTH = 16
    internal const val URL_TYPE_DESC = "Ljava/net/URL;"
    internal const val URI_TYPE_DESC = "Ljava/net/URI;"
    internal const val HTTP_CONN_OWNER = "java/net/HttpURLConnection"
    internal const val HTTPS_CONN_OWNER = "javax/net/ssl/HttpsURLConnection"
    internal const val STRING_CONCAT_FACTORY = "java/lang/invoke/StringConcatFactory"
    private const val JAR_PREFIX = "jar:"
    private const val FILE_PREFIX = "file:"
    internal val concatPlaceholderRegex = Regex("[\u0001\u0002]+")

    val ambiguousUrlReadSinks: Set<MethodSignature> =
        setOf(
            MethodSignature("java/net/URL", "openConnection", "()Ljava/net/URLConnection;"),
            MethodSignature("java/net/URL", "openStream", "()Ljava/io/InputStream;"),
            MethodSignature("java/net/URL", "getContent", "()Ljava/lang/Object;"),
            MethodSignature("java/net/URL", "getContent", "([Ljava/lang/Class;)Ljava/lang/Object;"),
        )

    internal val networkUrlPrefixes =
        listOf("http://", "https://", "ftp://", "ws://", "wss://", "jar:http://", "jar:https://", "jar:ftp://")
    internal val exactNetworkSchemes = setOf("http", "https", "ftp", "ws", "wss")
    private val localNonFilePrefixes = listOf("jrt:", "classpath:")
    internal val httpUrlConnTypes = setOf(HTTP_CONN_OWNER, HTTPS_CONN_OWNER)
    internal val setRequestMethodKeys =
        setOf("$HTTP_CONN_OWNER#setRequestMethod", "$HTTPS_CONN_OWNER#setRequestMethod")
    internal val urlConnectionWriteKeys =
        setOf(
            "java/net/URLConnection#getOutputStream",
            "java/net/URLConnection#setDoOutput",
            "$HTTP_CONN_OWNER#getOutputStream",
            "$HTTP_CONN_OWNER#setDoOutput",
            "$HTTPS_CONN_OWNER#getOutputStream",
            "$HTTPS_CONN_OWNER#setDoOutput",
        )
    internal val uriCtorOrCreateKeys = setOf("java/net/URI#<init>", "java/net/URI#create")
    internal val condyNetworkTargetKeys =
        setOf("java/net/URL#<init>", "java/net/URL#of", "java/net/URI#resolve") +
            uriCtorOrCreateKeys +
            setRequestMethodKeys +
            urlConnectionWriteKeys
    internal val localResourceEnumKeys =
        setOf(
            "java/lang/ClassLoader#getResources",
            "java/lang/ClassLoader#findResources",
            "java/lang/ClassLoader#getSystemResources",
        )
    internal val localUrlProducerMethods =
        setOf(
            "java/lang/ClassLoader#getResource",
            "java/lang/ClassLoader#findResource",
            "java/lang/ClassLoader#getSystemResource",
            "java/lang/Class#getResource",
            "java/security/CodeSource#getLocation",
            "java/io/File#toURI",
            "java/io/File#toURL",
            "java/nio/file/Path#toUri",
        ) + localResourceEnumKeys
    internal val urlArrayDescs = setOf("[Ljava/net/URL;", "[Ljava/net/URI;")
    internal val containerOrObjectDescs =
        setOf(
            "Ljava/lang/Object;",
            "[Ljava/net/URL;",
            "[Ljava/net/URI;",
            "[Ljava/lang/Object;",
            "Ljava/util/List;",
            "Ljava/util/ArrayList;",
            "Ljava/util/LinkedList;",
            "Ljava/util/Vector;",
            "Ljava/util/concurrent/CopyOnWriteArrayList;",
            "Ljava/util/Set;",
            "Ljava/util/HashSet;",
            "Ljava/util/LinkedHashSet;",
            "Ljava/util/TreeSet;",
            "Ljava/util/SortedSet;",
            "Ljava/util/NavigableSet;",
            "Ljava/util/Collection;",
            "Ljava/util/Queue;",
            "Ljava/util/Deque;",
            "Ljava/util/ArrayDeque;",
            "Ljava/util/Map;",
            "Ljava/util/HashMap;",
            "Ljava/util/LinkedHashMap;",
            "Ljava/util/TreeMap;",
            "Ljava/util/SortedMap;",
            "Ljava/util/NavigableMap;",
            "Ljava/util/concurrent/ConcurrentMap;",
            "Ljava/util/concurrent/ConcurrentHashMap;",
            "Ljava/util/Map\$Entry;",
            "Ljava/util/AbstractMap\$SimpleEntry;",
            "Ljava/util/AbstractMap\$SimpleImmutableEntry;",
            "Ljava/lang/Iterable;",
            "Ljava/util/Iterator;",
            "Ljava/util/Enumeration;",
            "Ljava/util/stream/BaseStream;",
            "Ljava/util/stream/Stream;",
            "Ljava/util/Optional;",
            "Ljava/util/concurrent/atomic/AtomicReference;",
            "Ljava/util/concurrent/CompletableFuture;",
            "Ljava/util/concurrent/Future;",
            "Ljava/util/concurrent/Callable;",
            "Ljava/util/concurrent/CompletionStage;",
            "Ljava/util/function/Supplier;",
        )
    private val containerSupertypeNames =
        setOf(
            "java/util/Collection",
            "java/util/Map",
            "java/util/Map\$Entry",
            "java/lang/Iterable",
            "java/util/Iterator",
            "java/util/Enumeration",
            "java/util/stream/BaseStream",
            "java/util/concurrent/atomic/AtomicReference",
            "java/util/concurrent/Future",
            "java/util/concurrent/CompletionStage",
            "java/util/function/Supplier",
        )
    internal val aloadOpcodes = setOf(Opcode.ALOAD, Opcode.ALOAD_0, Opcode.ALOAD_1, Opcode.ALOAD_2, Opcode.ALOAD_3)

    private val EMPTY_SUMMARY =
        MethodUrlSummary(
            hasDirectNetworkEvidence = false,
            hasLocalUrlSource = false,
            hasUnmodeledUrlSource = false,
            hasUrlOrUriEvidence = false,
            readsUrlField = false,
            writtenUrlFields = emptySet(),
            readUrlFields = emptySet(),
            writtenContainerFields = emptySet(),
            readContainerFields = emptySet(),
        )
    private val MISSING_BYTECODE_SUMMARY = EMPTY_SUMMARY.copy(hasDirectNetworkEvidence = true)

    enum class UrlSinkVerdict {
        KEEP_NET_CONNECT,
        SUPPRESS_PROVABLY_LOCAL,
        SUPPRESS_EXTERNAL_URL_PARAM,
    }

    data class FilterResult(
        val effects: Set<JvmEffect>,
        val verdict: UrlSinkVerdict,
    )

    class SliceUrlContext(
        private val hierarchy: HierarchyIndex,
        private val directSummaries: Map<MethodSignature, MethodUrlSummary>,
        private val nonLocalUrlMethods: Set<MethodSignature>,
    ) {
        fun classifyCaller(
            caller: MethodSignature,
            isCondy: Boolean,
        ): UrlSinkVerdict {
            if (isCondy) {
                val directNetwork = directSummaries[caller]?.hasDirectNetworkEvidence == true
                return if (caller in nonLocalUrlMethods || directNetwork) {
                    UrlSinkVerdict.KEEP_NET_CONNECT
                } else {
                    UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM
                }
            }
            if (caller in nonLocalUrlMethods) {
                return UrlSinkVerdict.KEEP_NET_CONNECT
            }
            val summary = directSummaries[caller] ?: summarizeMethod(caller, hierarchy)
            return when {
                summary.hasDirectNetworkEvidence -> UrlSinkVerdict.KEEP_NET_CONNECT
                isProvablyLocal(caller, summary) -> UrlSinkVerdict.SUPPRESS_PROVABLY_LOCAL
                else -> UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM
            }
        }
    }

    internal data class MethodUrlSummary(
        val hasDirectNetworkEvidence: Boolean,
        val hasLocalUrlSource: Boolean,
        val hasUnmodeledUrlSource: Boolean,
        val hasUrlOrUriEvidence: Boolean,
        val readsUrlField: Boolean,
        val writtenUrlFields: Set<String>,
        val readUrlFields: Set<String>,
        val writtenContainerFields: Set<String>,
        val readContainerFields: Set<String>,
    )

    private class PropagationState(
        val hierarchy: HierarchyIndex,
        val summaries: Map<MethodSignature, MethodUrlSummary>,
        val callEdges: Map<MethodSignature, Set<MethodSignature>>,
        val reverseCallEdges: Map<MethodSignature, Set<MethodSignature>>,
        val fieldReaders: Map<String, Set<MethodSignature>>,
        val containerFieldReaders: Map<String, Set<MethodSignature>>,
        val nonLocalMethods: MutableSet<MethodSignature>,
        val nonLocalFields: MutableSet<String> = HashSet(),
        val nonLocalContainerFields: MutableSet<String> = HashSet(),
        val queue: ArrayDeque<MethodSignature>,
    )

    internal fun createUrlPropagationEdgeFilter(hierarchy: HierarchyIndex): (MethodSignature) -> Boolean {
        val descriptorCache = HashMap<String, Boolean>()
        return { callee ->
            descriptorCache.getOrPut(callee.descriptor) {
                acceptsUrlOrUriParam(callee.descriptor) ||
                    returnsUrlOrUri(callee.descriptor) ||
                    isContainerOrObjectReturn(callee.descriptor, hierarchy)
            }
        }
    }

    fun buildSliceContext(
        methods: Set<MethodSignature>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        hierarchy: HierarchyIndex,
    ): SliceUrlContext {
        val summaries = HashMap<MethodSignature, MethodUrlSummary>(methods.size)
        val nonLocalMethods = HashSet<MethodSignature>()
        val fieldReaders = HashMap<String, MutableSet<MethodSignature>>()
        val containerFieldReaders = HashMap<String, MutableSet<MethodSignature>>()
        val queue = ArrayDeque<MethodSignature>()
        val methodsByOwner = HashMap<String, MutableList<MethodSignature>>()
        for (method in methods) {
            methodsByOwner.computeIfAbsent(method.owner) { mutableListOf() }.add(method)
        }
        for ((owner, ownerMethods) in methodsByOwner) {
            indexOwnerMethods(owner, ownerMethods, hierarchy, summaries, fieldReaders, containerFieldReaders, nonLocalMethods, queue)
        }
        if (queue.isEmpty()) {
            return SliceUrlContext(hierarchy, summaries, nonLocalMethods)
        }
        val reverseCallEdges = buildFilteredReverseCallEdges(callEdges, summaries, hierarchy)
        val state =
            PropagationState(
                hierarchy,
                summaries,
                callEdges,
                reverseCallEdges,
                fieldReaders,
                containerFieldReaders,
                nonLocalMethods,
                queue = queue,
            )
        propagateNonLocalUrls(state)
        return SliceUrlContext(hierarchy, summaries, nonLocalMethods)
    }

    private fun indexOwnerMethods(
        owner: String,
        ownerMethods: List<MethodSignature>,
        hierarchy: HierarchyIndex,
        summaries: MutableMap<MethodSignature, MethodUrlSummary>,
        fieldReaders: MutableMap<String, MutableSet<MethodSignature>>,
        containerFieldReaders: MutableMap<String, MutableSet<MethodSignature>>,
        nonLocalMethods: MutableSet<MethodSignature>,
        queue: ArrayDeque<MethodSignature>,
    ) {
        val classModel = hierarchy.modelOf(owner)
        val modelsByKey =
            if (classModel != null) {
                val classMethods = classModel.methods()
                HashMap<String, MethodModel>(classMethods.size).apply {
                    for (m in classMethods) {
                        this["${m.methodName().stringValue()}${m.methodType().stringValue()}"] = m
                    }
                }
            } else {
                emptyMap()
            }
        for (method in ownerMethods) {
            val summary = summarizeMethodModel(method, modelsByKey["${method.name}${method.descriptor}"], hierarchy)
            summaries[method] = summary
            summary.readUrlFields.forEach { field -> fieldReaders.computeIfAbsent(field) { HashSet() }.add(method) }
            summary.readContainerFields.forEach { field -> containerFieldReaders.computeIfAbsent(field) { HashSet() }.add(method) }
            if (summary.hasDirectNetworkEvidence && nonLocalMethods.add(method)) {
                queue.addLast(method)
            }
        }
    }

    private fun buildFilteredReverseCallEdges(
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        summaries: Map<MethodSignature, MethodUrlSummary>,
        hierarchy: HierarchyIndex,
    ): Map<MethodSignature, MutableSet<MethodSignature>> {
        val containerReturnCache = HashMap<String, Boolean>()
        val isContainerReturn: (String) -> Boolean = { desc ->
            val ret = desc.substringAfter(')')
            containerReturnCache.getOrPut(ret) { isContainerOrObjectReturn(desc, hierarchy) }
        }
        val reverseCallEdges = HashMap<MethodSignature, MutableSet<MethodSignature>>()
        for ((caller, callees) in callEdges) {
            val callerSummary = summaries[caller]
            val callerReturnsDirectOrContainer =
                returnsUrlOrUri(caller.descriptor) || isContainerReturn(caller.descriptor)
            val callerHasFallbackSignal =
                callerSummary != null && (callerSummary.hasUnmodeledUrlSource || callerSummary.readsUrlField)
            val callerAcceptsContainerBackedge = callerReturnsDirectOrContainer || callerHasFallbackSignal
            for (callee in callees) {
                val calleeReturnsDirect = returnsUrlOrUri(callee.descriptor)
                val keep =
                    calleeReturnsDirect ||
                        (callerAcceptsContainerBackedge && isContainerReturn(callee.descriptor))
                if (keep) {
                    reverseCallEdges.computeIfAbsent(callee) { HashSet() }.add(caller)
                }
            }
        }
        return reverseCallEdges
    }

    private fun propagateNonLocalUrls(state: PropagationState) {
        while (state.queue.isNotEmpty()) {
            val source = state.queue.removeFirst()
            state.callEdges[source]
                .orEmpty()
                .filter { acceptsUrlOrUriParam(it.descriptor) && state.nonLocalMethods.add(it) }
                .forEach(state.queue::addLast)
            val returnsDirect = returnsUrlOrUri(source.descriptor)
            val returnsContainer = !returnsDirect && isContainerOrObjectReturn(source.descriptor, state.hierarchy)
            if (returnsDirect || returnsContainer) {
                state.reverseCallEdges[source]
                    .orEmpty()
                    .filter { caller ->
                        isRelevantBackwardCaller(returnsDirect, caller, state.summaries[caller], state.hierarchy) &&
                            state.nonLocalMethods.add(caller)
                    }.forEach(state.queue::addLast)
            }
            val summary = state.summaries[source] ?: continue
            state.enqueueFields(summary, source)
        }
    }

    private fun isRelevantBackwardCaller(
        returnsDirect: Boolean,
        caller: MethodSignature,
        summary: MethodUrlSummary?,
        hierarchy: HierarchyIndex,
    ): Boolean {
        val callerReturnsContainerOrUrl =
            returnsUrlOrUri(caller.descriptor) || isContainerOrObjectReturn(caller.descriptor, hierarchy)
        return returnsDirect ||
            callerReturnsContainerOrUrl ||
            (summary != null && (summary.hasUnmodeledUrlSource || summary.readsUrlField))
    }

    private fun PropagationState.enqueueFields(
        summary: MethodUrlSummary,
        source: MethodSignature,
    ) {
        summary.writtenUrlFields
            .filter(nonLocalFields::add)
            .flatMap { field -> fieldReaders[field].orEmpty() }
            .filter(nonLocalMethods::add)
            .forEach(queue::addLast)
        val mayCarryContainer =
            summary.hasUrlOrUriEvidence ||
                acceptsUrlOrUriParam(source.descriptor) ||
                callEdges[source].orEmpty().any { callee ->
                    callee in nonLocalMethods &&
                        (returnsUrlOrUri(callee.descriptor) || isContainerOrObjectReturn(callee.descriptor, hierarchy))
                }
        if (mayCarryContainer) {
            summary.writtenContainerFields
                .filter(nonLocalContainerFields::add)
                .flatMap { field -> containerFieldReaders[field].orEmpty() }
                .filter { reader -> summaries[reader]?.hasUnmodeledUrlSource == true && nonLocalMethods.add(reader) }
                .forEach(queue::addLast)
        }
    }

    fun filterXrayEffects(
        caller: MethodSignature,
        sinkCallee: MethodSignature,
        rawEffects: Set<JvmEffect>,
        hierarchy: HierarchyIndex,
        sliceContext: SliceUrlContext? = null,
        isCondy: Boolean = false,
        sliceContextProvider: (() -> SliceUrlContext)? = null,
    ): FilterResult {
        if (sinkCallee !in ambiguousUrlReadSinks || JvmEffect.JVM_EFFECT_NET_CONNECT_TCP !in rawEffects) {
            return FilterResult(rawEffects, UrlSinkVerdict.KEEP_NET_CONNECT)
        }
        val resolvedContext = sliceContext ?: sliceContextProvider?.invoke()
        val verdict =
            resolvedContext?.classifyCaller(caller, isCondy)
                ?: classifyStandalone(caller, hierarchy, isCondy)
        val effects =
            if (verdict == UrlSinkVerdict.KEEP_NET_CONNECT) {
                rawEffects
            } else {
                rawEffects - JvmEffect.JVM_EFFECT_NET_CONNECT_TCP
            }
        return FilterResult(effects, verdict)
    }

    private fun classifyStandalone(
        caller: MethodSignature,
        hierarchy: HierarchyIndex,
        isCondy: Boolean,
    ): UrlSinkVerdict {
        val summary = summarizeMethod(caller, hierarchy)
        return when {
            summary.hasDirectNetworkEvidence -> UrlSinkVerdict.KEEP_NET_CONNECT
            isCondy -> UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM
            isProvablyLocal(caller, summary) -> UrlSinkVerdict.SUPPRESS_PROVABLY_LOCAL
            else -> UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM
        }
    }

    private fun isProvablyLocal(
        caller: MethodSignature,
        summary: MethodUrlSummary,
    ): Boolean =
        !acceptsUrlOrUriParam(caller.descriptor) &&
            !summary.readsUrlField &&
            !summary.hasUnmodeledUrlSource &&
            summary.hasLocalUrlSource

    internal fun acceptsUrlOrUriParam(descriptor: String): Boolean {
        val params = descriptor.substringBefore(')')
        return URL_TYPE_DESC in params || URI_TYPE_DESC in params
    }

    internal fun returnsUrlOrUri(descriptor: String): Boolean {
        val ret = descriptor.substringAfter(')')
        return URL_TYPE_DESC in ret || URI_TYPE_DESC in ret
    }

    internal fun isContainerOrObjectReturn(
        descriptor: String,
        hierarchy: HierarchyIndex,
    ): Boolean {
        val ret = descriptor.substringAfter(')')
        return when {
            ret in containerOrObjectDescs -> true
            !ret.startsWith('L') || !ret.endsWith(';') -> false
            else -> {
                val internalName = ret.substring(1, ret.length - 1)
                !internalName.startsWith("java/lang/") &&
                    hierarchy.supertypesPlusSelf(internalName).any { it in containerSupertypeNames }
            }
        }
    }

    internal fun isLocalUrlLiteral(str: String): Boolean =
        localNonFilePrefixes.any { str.startsWith(it, ignoreCase = true) } ||
            if (str.startsWith(JAR_PREFIX, ignoreCase = true)) {
                isLocalFileUrl(str.substring(JAR_PREFIX.length))
            } else {
                isLocalFileUrl(str)
            }

    private fun isLocalFileUrl(str: String): Boolean {
        if (!str.startsWith(FILE_PREFIX, ignoreCase = true) || '\\' in str) {
            return false
        }
        val rest = str.substring(FILE_PREFIX.length)
        val isEmptyAuthority = rest.startsWith("///") && !rest.startsWith("////")
        val isLocalhost = rest.startsWith("//localhost/", ignoreCase = true) && !rest.startsWith("//localhost//", ignoreCase = true)
        val isPathOnly = rest.startsWith("/") && !rest.startsWith("//")
        return isEmptyAuthority || isLocalhost || isPathOnly
    }

    internal fun summarizeMethod(
        caller: MethodSignature,
        hierarchy: HierarchyIndex,
    ): MethodUrlSummary = summarizeMethodModel(caller, hierarchy.findMethod(caller), hierarchy)

    private fun summarizeMethodModel(
        caller: MethodSignature,
        model: MethodModel?,
        hierarchy: HierarchyIndex,
    ): MethodUrlSummary =
        when {
            model == null -> MISSING_BYTECODE_SUMMARY
            (model.flags().flagsMask() and ClassFile.ACC_ABSTRACT) != 0 -> EMPTY_SUMMARY
            else -> {
                val isStatic = (model.flags().flagsMask() and ClassFile.ACC_STATIC) != 0
                model
                    .code()
                    .orElse(null)
                    ?.let { XrayUrlEvidenceScan(it, hierarchy, caller.descriptor, isStatic).run() }
                    ?: MISSING_BYTECODE_SUMMARY
            }
        }
}
