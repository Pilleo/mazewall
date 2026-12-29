package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeElement
import java.lang.classfile.CodeModel
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LoadInstruction
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc
import java.util.Locale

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
    private val localNonFilePrefixes = listOf("jar:file:", "jrt:", "classpath:")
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
    internal val localUrlProducerMethods =
        setOf(
            "java/lang/ClassLoader#getResource",
            "java/lang/ClassLoader#getResources",
            "java/lang/ClassLoader#findResource",
            "java/lang/ClassLoader#findResources",
            "java/lang/ClassLoader#getSystemResource",
            "java/lang/ClassLoader#getSystemResources",
            "java/lang/Class#getResource",
            "java/security/CodeSource#getLocation",
            "java/io/File#toURI",
            "java/io/File#toURL",
            "java/nio/file/Path#toUri",
        )
    internal val resourceEnumMethods = setOf("getResources", "findResources", "getSystemResources")
    internal val urlArrayDescs = setOf("[Ljava/net/URL;", "[Ljava/net/URI;")
    internal val containerOrObjectDescs =
        setOf(
            "Ljava/lang/Object;",
            "[Ljava/net/URL;",
            "[Ljava/net/URI;",
            "Ljava/util/List;",
            "Ljava/util/Set;",
            "Ljava/util/Collection;",
            "Ljava/util/Map;",
            "Ljava/util/Optional;",
            "Ljava/util/concurrent/atomic/AtomicReference;",
            "Ljava/util/function/Supplier;",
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

    fun buildSliceContext(
        methods: Set<MethodSignature>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        hierarchy: HierarchyIndex,
    ): SliceUrlContext {
        val summaries = HashMap<MethodSignature, MethodUrlSummary>(methods.size)
        val nonLocalMethods = HashSet<MethodSignature>()
        val fieldReaders = HashMap<String, MutableSet<MethodSignature>>()
        val containerFieldReaders = HashMap<String, MutableSet<MethodSignature>>()
        val reverseCallEdges = HashMap<MethodSignature, MutableSet<MethodSignature>>()
        val queue = ArrayDeque<MethodSignature>()

        for ((caller, callees) in callEdges) {
            for (callee in callees) {
                reverseCallEdges.computeIfAbsent(callee) { HashSet() }.add(caller)
            }
        }
        for (method in methods) {
            val summary = summarizeMethod(method, hierarchy)
            summaries[method] = summary
            summary.readUrlFields.forEach { field -> fieldReaders.computeIfAbsent(field) { HashSet() }.add(method) }
            summary.readContainerFields.forEach { field -> containerFieldReaders.computeIfAbsent(field) { HashSet() }.add(method) }
            if (summary.hasDirectNetworkEvidence && nonLocalMethods.add(method)) {
                queue.addLast(method)
            }
        }
        val state = PropagationState(summaries, callEdges, reverseCallEdges, fieldReaders, containerFieldReaders, nonLocalMethods, queue = queue)
        propagateNonLocalUrls(state)
        return SliceUrlContext(hierarchy, summaries, nonLocalMethods)
    }

    private fun propagateNonLocalUrls(state: PropagationState) {
        while (state.queue.isNotEmpty()) {
            val source = state.queue.removeFirst()
            state.callEdges[source]
                .orEmpty()
                .filter { acceptsUrlOrUriParam(it.descriptor) && state.nonLocalMethods.add(it) }
                .forEach(state.queue::addLast)
            val returnsDirect = returnsUrlOrUri(source.descriptor)
            val returnsContainer = !returnsDirect && source.descriptor.substringAfter(')') in containerOrObjectDescs
            if (returnsDirect || returnsContainer) {
                state.reverseCallEdges[source]
                    .orEmpty()
                    .filter { caller ->
                        val cs = state.summaries[caller]
                        val relevant = returnsDirect || (cs != null && (cs.hasUnmodeledUrlSource || cs.readsUrlField))
                        relevant && state.nonLocalMethods.add(caller)
                    }.forEach(state.queue::addLast)
            }
            val summary = state.summaries[source] ?: continue
            state.enqueueFields(summary, source)
        }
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
        if (!summary.hasUrlOrUriEvidence && !acceptsUrlOrUriParam(source.descriptor)) {
            return
        }
        summary.writtenContainerFields
            .filter(nonLocalContainerFields::add)
            .flatMap { field -> containerFieldReaders[field].orEmpty() }
            .filter { reader -> summaries[reader]?.hasUnmodeledUrlSource == true && nonLocalMethods.add(reader) }
            .forEach(queue::addLast)
    }

    fun filterXrayEffects(
        caller: MethodSignature,
        sinkCallee: MethodSignature,
        rawEffects: Set<JvmEffect>,
        hierarchy: HierarchyIndex,
        sliceContext: SliceUrlContext? = null,
        isCondy: Boolean = false,
    ): FilterResult {
        if (sinkCallee !in ambiguousUrlReadSinks || JvmEffect.JVM_EFFECT_NET_CONNECT_TCP !in rawEffects) {
            return FilterResult(rawEffects, UrlSinkVerdict.KEEP_NET_CONNECT)
        }
        val verdict =
            sliceContext?.classifyCaller(caller, isCondy)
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

    internal fun isLocalUrlLiteral(str: String): Boolean =
        localNonFilePrefixes.any { str.startsWith(it, ignoreCase = true) } ||
            str.startsWith("file:///", ignoreCase = true) ||
            str.startsWith("file://localhost/", ignoreCase = true) ||
            (str.startsWith("file:/", ignoreCase = true) && !str.startsWith("file://", ignoreCase = true))

    internal fun summarizeMethod(
        caller: MethodSignature,
        hierarchy: HierarchyIndex,
    ): MethodUrlSummary {
        val model = hierarchy.findMethod(caller)
        return when {
            model == null -> MISSING_BYTECODE_SUMMARY
            (model.flags().flagsMask() and ClassFile.ACC_ABSTRACT) != 0 -> EMPTY_SUMMARY
            else -> model.code().orElse(null)?.let { XrayUrlEvidenceScan(it, hierarchy).run() } ?: MISSING_BYTECODE_SUMMARY
        }
    }
}

private class UrlGuardEntry(
    val typeInternal: String,
    val endLabel: Label?,
    val openedUnderEnds: Set<Label> = emptySet(),
)

private class PendingEarlyExitGuard(
    val slot: Int,
    val typeInternal: String,
    val openedUnderEnds: Set<Label>,
)

private class XrayUrlEvidenceScan(
    code: CodeModel,
    private val hierarchy: HierarchyIndex,
) {
    private val elements: List<CodeElement> = code.elementList()
    private val incomingBranchCounts = HashMap<Label, Int>()
    private val handlerTargets: Set<Label> = code.exceptionHandlers().mapTo(HashSet()) { it.handler() }
    private val jumpTargets: Set<Label>

    private var hasNetworkPrefix = false
    private var hasExactScheme = false
    private var hasUrlCtor = false
    private var hasDynamicOrNonLocalUrlCtor = false
    private var hasUnguardedHttpCheckcast = false
    private var hasUrlWriteCall = false
    private var hasLocalUrlSource = false
    private var hasLocalResourceEnumCall = false
    private var hasUnmodeledUrlSource = false
    private val writtenUrlFields = HashSet<String>()
    private val readUrlFields = HashSet<String>()
    private val writtenContainerFields = HashSet<String>()
    private val readContainerFields = HashSet<String>()
    private val activeSlotGuards = HashMap<Int, MutableList<UrlGuardEntry>>()
    private val pendingEarlyExitGuards = HashMap<Label, MutableList<PendingEarlyExitGuard>>()
    private val guardedDupCheckcastIndices = HashMap<Int, String>()
    private val knownGuardEndLabels = HashSet<Label>()
    private val activeEndLabels = HashSet<Label>()

    init {
        for (el in elements) {
            when (el) {
                is BranchInstruction -> incomingBranchCounts.merge(el.target(), 1, Int::plus)
                is LookupSwitchInstruction -> {
                    incomingBranchCounts.merge(el.defaultTarget(), 1, Int::plus)
                    el.cases().forEach { sc -> incomingBranchCounts.merge(sc.target(), 1, Int::plus) }
                }
                is TableSwitchInstruction -> {
                    incomingBranchCounts.merge(el.defaultTarget(), 1, Int::plus)
                    el.cases().forEach { sc -> incomingBranchCounts.merge(sc.target(), 1, Int::plus) }
                }
                else -> Unit
            }
        }
        jumpTargets = incomingBranchCounts.keys + handlerTargets
    }

    fun run(): XrayUrlSinkClassifier.MethodUrlSummary {
        for (index in elements.indices) {
            inspectAt(index)
        }
        val directNetwork =
            hasNetworkPrefix ||
                (hasExactScheme && hasUrlCtor) ||
                hasDynamicOrNonLocalUrlCtor ||
                hasUnguardedHttpCheckcast ||
                hasUrlWriteCall
        val hasUrlOrUriEvidence =
            directNetwork ||
                hasLocalUrlSource ||
                hasUnmodeledUrlSource ||
                readUrlFields.isNotEmpty()
        return XrayUrlSinkClassifier.MethodUrlSummary(
            hasDirectNetworkEvidence = directNetwork,
            hasLocalUrlSource = hasLocalUrlSource,
            hasUnmodeledUrlSource = hasUnmodeledUrlSource,
            hasUrlOrUriEvidence = hasUrlOrUriEvidence,
            readsUrlField = readUrlFields.isNotEmpty(),
            writtenUrlFields = writtenUrlFields,
            readUrlFields = readUrlFields,
            writtenContainerFields = writtenContainerFields,
            readContainerFields = readContainerFields,
        )
    }

    private fun inspectAt(index: Int) {
        when (val el = elements[index]) {
            is LabelTarget -> onLabel(el.label())
            is ConstantInstruction -> inspectConstantDesc(el.constantValue(), depth = 0, visited = HashSet())
            is InvokeDynamicInstruction -> inspectInvokeDynamic(el)
            is TypeCheckInstruction -> inspectTypeCheck(index, el)
            is InvokeInstruction -> inspectInvoke(index, el)
            is FieldInstruction -> inspectField(el)
            is StoreInstruction -> activeSlotGuards.remove(el.slot())
            is ReturnInstruction, is ThrowInstruction -> {
                activeSlotGuards.clear()
                activeEndLabels.clear()
            }
            is BranchInstruction -> {
                if (el.opcode() == Opcode.GOTO || el.opcode() == Opcode.GOTO_W) {
                    activeSlotGuards.clear()
                    activeEndLabels.clear()
                }
            }
            else -> Unit
        }
    }

    private fun onLabel(label: Label) {
        if (label !in jumpTargets) return
        val wasEarlyExitEntry = label in pendingEarlyExitGuards
        if (wasEarlyExitEntry) {
            val entries = pendingEarlyExitGuards.remove(label).orEmpty()
            for (entry in entries) {
                activeSlotGuards
                    .computeIfAbsent(entry.slot) { mutableListOf() }
                    .add(UrlGuardEntry(entry.typeInternal, endLabel = null, openedUnderEnds = entry.openedUnderEnds))
                entry.openedUnderEnds.filterTo(activeEndLabels) { it in knownGuardEndLabels }
            }
        }
        val wasGuardEnd = knownGuardEndLabels.remove(label)
        if (wasGuardEnd) {
            activeEndLabels.remove(label)
            activeSlotGuards.values.forEach { guards ->
                guards.removeAll { it.endLabel == label || label in it.openedUnderEnds }
            }
            activeSlotGuards.entries.removeAll { it.value.isEmpty() }
        } else if (!wasEarlyExitEntry) {
            // Unknown control-flow merge clears active slot guards conservatively.
            activeSlotGuards.clear()
            activeEndLabels.clear()
        }
    }

    private fun inspectConstantDesc(
        value: Any?,
        depth: Int,
        visited: MutableSet<DynamicConstantDesc<*>>,
    ) {
        if (value == null) return
        if (depth > XrayUrlSinkClassifier.MAX_CONDY_DEPTH) {
            hasDynamicOrNonLocalUrlCtor = true
            return
        }
        when (value) {
            is String -> inspectStringLiteral(value)
            is DirectMethodHandleDesc -> {
                val mhOwner = BytecodeLookupHelpers.descriptorToInternal(value.owner().descriptorString())
                val mhName = value.methodName()
                val mhKey = "$mhOwner#$mhName"
                if (mhKey in XrayUrlSinkClassifier.condyNetworkTargetKeys) {
                    hasDynamicOrNonLocalUrlCtor = true
                } else if (MethodSignature(mhOwner, mhName, value.lookupDescriptor()) in XrayUrlSinkClassifier.ambiguousUrlReadSinks) {
                    hasUnmodeledUrlSource = true
                }
            }
            is DynamicConstantDesc<*> -> {
                if (visited.add(value)) {
                    inspectConstantDesc(value.bootstrapMethod(), depth, visited)
                    for (arg in value.bootstrapArgsList()) {
                        inspectConstantDesc(arg, depth + 1, visited)
                    }
                }
            }
            else -> Unit
        }
    }

    private fun inspectStringLiteral(str: String) {
        if (XrayUrlSinkClassifier.networkUrlPrefixes.any { str.startsWith(it, ignoreCase = true) }) {
            hasNetworkPrefix = true
        } else if (str.lowercase(Locale.ROOT) in XrayUrlSinkClassifier.exactNetworkSchemes) {
            hasExactScheme = true
        }
    }

    private fun inspectInvokeDynamic(el: InvokeDynamicInstruction) {
        val bsmOwner = BytecodeLookupHelpers.descriptorToInternal(el.bootstrapMethod().owner().descriptorString())
        val args = el.bootstrapArgs()
        if (bsmOwner == XrayUrlSinkClassifier.STRING_CONCAT_FACTORY && args.isNotEmpty()) {
            val firstArg: Any? = args.first()
            val recipe = firstArg as? String
            if (recipe != null) {
                inspectStringLiteral(recipe)
                recipe.split(XrayUrlSinkClassifier.concatPlaceholderRegex).forEach { segment ->
                    if (segment.isNotEmpty()) inspectStringLiteral(segment)
                }
            }
        }
        for (arg in args) {
            inspectConstantDesc(arg, depth = 0, visited = HashSet())
        }
    }

    private fun inspectTypeCheck(
        index: Int,
        el: TypeCheckInstruction,
    ) {
        val targetType = el.type().asInternalName()
        if (el.opcode() == Opcode.CHECKCAST && (targetType == "java/net/URL" || targetType == "java/net/URI")) {
            val prev = prevRealInstructionIndex(index - 1)?.let { elements[it] as? InvokeInstruction }
            val isLocalEnumNext =
                hasLocalResourceEnumCall &&
                    prev != null &&
                    prev.owner().asInternalName() == "java/util/Enumeration" &&
                    prev.name().stringValue() == "nextElement"
            if (!isLocalEnumNext) {
                hasUnmodeledUrlSource = true
            }
            return
        }
        if (targetType !in XrayUrlSinkClassifier.httpUrlConnTypes) return
        when (el.opcode()) {
            Opcode.INSTANCEOF -> recordInstanceofGuard(index, targetType)
            Opcode.CHECKCAST -> {
                if (!isGuardedCheckcast(index, targetType)) {
                    hasUnguardedHttpCheckcast = true
                }
            }
            else -> Unit
        }
    }

    private fun recordInstanceofGuard(
        index: Int,
        guardType: String,
    ) {
        val nextRealIdx = nextRealInstructionIndex(index + 1) ?: return
        val branch = elements[nextRealIdx] as? BranchInstruction ?: return
        val prevRealIdx = prevRealInstructionIndex(index - 1) ?: return
        val slots = extractGuardedSlots(prevRealIdx)
        val isDupStackGuard = slots.isEmpty() && (elements[prevRealIdx] as? StackInstruction)?.opcode() == Opcode.DUP
        when (branch.opcode()) {
            Opcode.IFEQ -> recordIfeqGuard(branch.target(), nextRealIdx, slots, isDupStackGuard, guardType)
            Opcode.IFNE -> {
                val target = branch.target()
                val singlePredecessor = target !in handlerTargets && incomingBranchCounts[target] == 1
                if (singlePredecessor && isEarlyExitBeforeLabel(nextRealIdx + 1, target)) {
                    val openedEnds = activeEndLabels.toSet()
                    val list = pendingEarlyExitGuards.computeIfAbsent(target) { mutableListOf() }
                    slots.forEach { slot -> list.add(PendingEarlyExitGuard(slot, guardType, openedEnds)) }
                }
            }
            else -> Unit
        }
    }

    private fun recordIfeqGuard(
        endLabel: Label,
        branchIdx: Int,
        slots: List<Int>,
        isDupStackGuard: Boolean,
        guardType: String,
    ) {
        if (slots.isNotEmpty()) {
            knownGuardEndLabels.add(endLabel)
            activeEndLabels.add(endLabel)
            slots.forEach { slot ->
                activeSlotGuards.computeIfAbsent(slot) { mutableListOf() }.add(UrlGuardEntry(guardType, endLabel))
            }
        }
        if (isDupStackGuard) {
            val afterBranch = nextRealInstructionIndex(branchIdx + 1)
            val checkcast = afterBranch?.let { elements[it] as? TypeCheckInstruction }
            if (checkcast != null && checkcast.opcode() == Opcode.CHECKCAST) {
                guardedDupCheckcastIndices[afterBranch] = guardType
            }
        }
    }

    private fun extractGuardedSlots(prevRealIdx: Int): List<Int> =
        when (val prev = elements[prevRealIdx]) {
            is LoadInstruction ->
                if (prev.opcode() in XrayUrlSinkClassifier.aloadOpcodes) listOf(prev.slot()) else emptyList()
            is StoreInstruction -> extractPatternMatchSlots(prevRealIdx, prev.slot())
            else -> emptyList()
        }

    private fun extractPatternMatchSlots(
        storeIdx: Int,
        storedSlot: Int,
    ): List<Int> {
        // Java 16+ pattern-matching: ALOAD s; DUP; ASTORE s2; INSTANCEOF G
        val dupIdx = prevRealInstructionIndex(storeIdx - 1) ?: return emptyList()
        val dupEl = elements[dupIdx] as? StackInstruction
        if (dupEl == null || dupEl.opcode() != Opcode.DUP) return emptyList()
        val loadIdx = prevRealInstructionIndex(dupIdx - 1)
        val loadEl = loadIdx?.let { elements[it] as? LoadInstruction }
        return if (loadEl != null) listOf(loadEl.slot(), storedSlot) else listOf(storedSlot)
    }

    private fun isEarlyExitBeforeLabel(
        startIdx: Int,
        targetLabel: Label,
    ): Boolean {
        var endedUnconditionally = false
        var outcome: Boolean? = null
        var idx = startIdx
        while (idx < elements.size && outcome == null) {
            when (val el = elements[idx]) {
                is LabelTarget ->
                    when (el.label()) {
                        targetLabel -> outcome = endedUnconditionally
                        in jumpTargets -> outcome = false
                        else -> Unit
                    }
                is ReturnInstruction, is ThrowInstruction -> endedUnconditionally = true
                is BranchInstruction ->
                    if (el.opcode() == Opcode.GOTO || el.opcode() == Opcode.GOTO_W) {
                        endedUnconditionally = true
                    } else {
                        outcome = false
                    }
                else -> Unit
            }
            idx++
        }
        return outcome == true
    }

    private fun isGuardedCheckcast(
        index: Int,
        targetType: String,
    ): Boolean {
        val dupGuard = guardedDupCheckcastIndices[index]
        val dupMatches =
            dupGuard == targetType ||
                (dupGuard == XrayUrlSinkClassifier.HTTPS_CONN_OWNER && targetType == XrayUrlSinkClassifier.HTTP_CONN_OWNER)
        if (dupMatches) {
            return true
        }
        val load = prevRealInstructionIndex(index - 1)?.let { elements[it] as? LoadInstruction } ?: return false
        return activeSlotGuards[load.slot()].orEmpty().any { guard ->
            guard.typeInternal == targetType ||
                (guard.typeInternal == XrayUrlSinkClassifier.HTTPS_CONN_OWNER && targetType == XrayUrlSinkClassifier.HTTP_CONN_OWNER)
        }
    }

    private fun inspectInvoke(
        index: Int,
        el: InvokeInstruction,
    ) {
        val owner = el.owner().asInternalName()
        val name = el.name().stringValue()
        val desc = el.typeSymbol().descriptorString()
        val key = "$owner#$name"
        when {
            key in XrayUrlSinkClassifier.localUrlProducerMethods -> {
                hasLocalUrlSource = true
                if (name in XrayUrlSinkClassifier.resourceEnumMethods) {
                    hasLocalResourceEnumCall = true
                }
            }
            key == "java/net/URL#<init>" -> {
                hasUrlCtor = true
                inspectUrlOrUriFactory(index, isSingleString = desc == "(Ljava/lang/String;)V")
            }
            key == "java/net/URL#of" -> hasDynamicOrNonLocalUrlCtor = true
            key in XrayUrlSinkClassifier.uriCtorOrCreateKeys ->
                inspectUrlOrUriFactory(index, isSingleString = desc == "(Ljava/lang/String;)V" || desc == "(Ljava/lang/String;)Ljava/net/URI;")
            key == "java/net/URI#resolve" ->
                inspectUrlOrUriFactory(index, isSingleString = desc == "(Ljava/lang/String;)Ljava/net/URI;", isResolve = true)
            key in XrayUrlSinkClassifier.setRequestMethodKeys ->
                if (BytecodeLookupHelpers.findImmediateConstantString(elements, index) != "HEAD") {
                    hasUrlWriteCall = true
                }
            key in XrayUrlSinkClassifier.urlConnectionWriteKeys -> hasUrlWriteCall = true
            key != "java/net/URI#toURL" && XrayUrlSinkClassifier.returnsUrlOrUri(desc) -> hasUnmodeledUrlSource = true
        }
    }

    private fun inspectUrlOrUriFactory(
        index: Int,
        isSingleString: Boolean,
        isResolve: Boolean = false,
    ) {
        val arg = if (isSingleString) BytecodeLookupHelpers.findImmediateConstantString(elements, index) else null
        if (isResolve) {
            if (arg == null || ":" in arg || arg.startsWith("//")) {
                hasDynamicOrNonLocalUrlCtor = true
            }
            return
        }
        if (arg != null && XrayUrlSinkClassifier.isLocalUrlLiteral(arg)) {
            hasLocalUrlSource = true
        } else {
            hasDynamicOrNonLocalUrlCtor = true
        }
        if (arg != null) {
            inspectStringLiteral(arg)
        }
    }

    private fun inspectField(el: FieldInstruction) {
        val desc = el.type().stringValue()
        val isUrlArray = desc in XrayUrlSinkClassifier.urlArrayDescs
        val isUrlField = isUrlArray || desc == XrayUrlSinkClassifier.URL_TYPE_DESC || desc == XrayUrlSinkClassifier.URI_TYPE_DESC
        if (!isUrlField && desc !in XrayUrlSinkClassifier.containerOrObjectDescs) return
        val isWrite =
            when (el.opcode()) {
                Opcode.PUTFIELD, Opcode.PUTSTATIC -> true
                Opcode.GETFIELD, Opcode.GETSTATIC -> false
                else -> return
            }
        val fieldName = el.name().stringValue()
        val declaringOwner = hierarchy.resolveDeclaringFieldOwner(el.owner().asInternalName(), fieldName, desc)
        val fieldKey = "$declaringOwner#$fieldName"
        if (isUrlField) {
            if (isWrite) writtenUrlFields.add(fieldKey) else readUrlFields.add(fieldKey)
            if (!isWrite && isUrlArray) hasUnmodeledUrlSource = true
        } else {
            if (isWrite) writtenContainerFields.add(fieldKey) else readContainerFields.add(fieldKey)
        }
    }

    private fun nextRealInstructionIndex(from: Int): Int? {
        for (idx in from until elements.size) {
            val el = elements[idx]
            if (el is LabelTarget && el.label() in jumpTargets) return null
            if (el !is PseudoInstruction) return idx
        }
        return null
    }

    private fun prevRealInstructionIndex(from: Int): Int? {
        for (idx in from downTo 0) {
            val el = elements[idx]
            if (el is LabelTarget && el.label() in jumpTargets) return null
            if (el !is PseudoInstruction) return idx
        }
        return null
    }
}
