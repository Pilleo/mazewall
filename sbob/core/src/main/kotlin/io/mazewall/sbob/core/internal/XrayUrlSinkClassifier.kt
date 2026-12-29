package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LoadInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.ThrowInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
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
    private const val MAX_CONDY_DEPTH = 16
    private const val URL_TYPE_DESC = "Ljava/net/URL;"
    private const val URI_TYPE_DESC = "Ljava/net/URI;"
    private const val HTTP_CONN_OWNER = "java/net/HttpURLConnection"
    private const val HTTPS_CONN_OWNER = "javax/net/ssl/HttpsURLConnection"
    private const val STRING_CONCAT_FACTORY = "java/lang/invoke/StringConcatFactory"
    private val concatPlaceholderRegex = Regex("[\u0001\u0002]+")

    val ambiguousUrlReadSinks: Set<MethodSignature> =
        setOf(
            MethodSignature("java/net/URL", "openConnection", "()Ljava/net/URLConnection;"),
            MethodSignature("java/net/URL", "openStream", "()Ljava/io/InputStream;"),
            MethodSignature("java/net/URL", "getContent", "()Ljava/lang/Object;"),
            MethodSignature("java/net/URL", "getContent", "([Ljava/lang/Class;)Ljava/lang/Object;"),
        )

    private val networkUrlPrefixes =
        listOf("http://", "https://", "ftp://", "ws://", "wss://", "jar:http://", "jar:https://", "jar:ftp://")
    private val exactNetworkSchemes = setOf("http", "https", "ftp", "ws", "wss")
    private val localUrlPrefixes = listOf("file:", "jar:file:", "jrt:", "classpath:")
    private val httpUrlConnTypes = setOf(HTTP_CONN_OWNER, HTTPS_CONN_OWNER)
    private val urlConnectionWriteOwners = setOf("java/net/URLConnection", HTTP_CONN_OWNER, HTTPS_CONN_OWNER)
    private val urlConnectionWriteMethods = setOf("getOutputStream", "setDoOutput")
    private val localUrlProducerMethods =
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
                return if (caller in nonLocalUrlMethods) {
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
        val readsUrlField: Boolean,
        val writtenUrlFields: Set<String>,
        val readUrlFields: Set<String>,
    )

    fun buildSliceContext(
        methods: Set<MethodSignature>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        hierarchy: HierarchyIndex,
    ): SliceUrlContext {
        val summaries = HashMap<MethodSignature, MethodUrlSummary>(methods.size)
        val nonLocalMethods = HashSet<MethodSignature>()
        val nonLocalFields = HashSet<String>()
        val fieldReaders = HashMap<String, MutableSet<MethodSignature>>()
        val queue = ArrayDeque<MethodSignature>()

        for (method in methods) {
            val summary = summarizeMethod(method, hierarchy)
            summaries[method] = summary
            for (field in summary.readUrlFields) {
                fieldReaders.computeIfAbsent(field) { HashSet() }.add(method)
            }
            if (summary.hasDirectNetworkEvidence && nonLocalMethods.add(method)) {
                queue.addLast(method)
            }
        }
        propagateNonLocalUrls(queue, summaries, callEdges, fieldReaders, nonLocalMethods, nonLocalFields)
        return SliceUrlContext(hierarchy, summaries, nonLocalMethods)
    }

    private fun propagateNonLocalUrls(
        queue: ArrayDeque<MethodSignature>,
        summaries: Map<MethodSignature, MethodUrlSummary>,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        fieldReaders: Map<String, Set<MethodSignature>>,
        nonLocalMethods: MutableSet<MethodSignature>,
        nonLocalFields: MutableSet<String>,
    ) {
        while (queue.isNotEmpty()) {
            val source = queue.removeFirst()
            enqueueUrlCallees(source, callEdges, nonLocalMethods, queue)
            val summary = summaries[source] ?: continue
            enqueueFieldReaders(summary.writtenUrlFields, fieldReaders, nonLocalFields, nonLocalMethods, queue)
        }
    }

    private fun enqueueUrlCallees(
        source: MethodSignature,
        callEdges: Map<MethodSignature, Set<MethodSignature>>,
        nonLocalMethods: MutableSet<MethodSignature>,
        queue: ArrayDeque<MethodSignature>,
    ) {
        callEdges[source]
            .orEmpty()
            .filter { acceptsUrlOrUri(it.descriptor) && nonLocalMethods.add(it) }
            .forEach(queue::addLast)
    }

    private fun enqueueFieldReaders(
        writtenFields: Set<String>,
        fieldReaders: Map<String, Set<MethodSignature>>,
        nonLocalFields: MutableSet<String>,
        nonLocalMethods: MutableSet<MethodSignature>,
        queue: ArrayDeque<MethodSignature>,
    ) {
        writtenFields
            .filter(nonLocalFields::add)
            .flatMap { field -> fieldReaders[field].orEmpty() }
            .filter(nonLocalMethods::add)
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
        !acceptsUrlOrUri(caller.descriptor) &&
            !summary.readsUrlField &&
            summary.hasLocalUrlSource

    private fun acceptsUrlOrUri(descriptor: String): Boolean = URL_TYPE_DESC in descriptor || URI_TYPE_DESC in descriptor

    internal fun summarizeMethod(
        caller: MethodSignature,
        hierarchy: HierarchyIndex,
    ): MethodUrlSummary {
        val elements =
            hierarchy
                .findMethod(caller)
                ?.code()
                ?.orElse(null)
                ?.elementList()
                ?: return MethodUrlSummary(
                    hasDirectNetworkEvidence = true,
                    hasLocalUrlSource = false,
                    readsUrlField = false,
                    writtenUrlFields = emptySet(),
                    readUrlFields = emptySet(),
                )
        val scan = EvidenceScan(elements)
        scan.run()
        return scan.toSummary()
    }

    private class GuardEntry(
        val typeInternal: String,
        val endLabel: Label?,
    )

    private class EvidenceScan(
        private val elements: List<CodeElement>,
    ) {
        private var hasNetworkPrefix = false
        private var hasExactScheme = false
        private var hasUrlCtor = false
        private var hasDynamicOrNonLocalUrlCtor = false
        private var hasUnguardedHttpCheckcast = false
        private var hasUrlWriteCall = false
        private var hasLocalUrlSource = false
        private val writtenUrlFields = HashSet<String>()
        private val readUrlFields = HashSet<String>()
        private val activeSlotGuards = HashMap<Int, MutableList<GuardEntry>>()
        private val pendingEarlyExitGuards = HashMap<Label, MutableList<Pair<Int, String>>>()
        private var pendingDupGuard: GuardEntry? = null
        private val knownGuardEndLabels = HashSet<Label>()

        fun run() {
            for (index in elements.indices) {
                inspectAt(index)
            }
        }

        fun toSummary(): MethodUrlSummary {
            val directNetwork =
                hasNetworkPrefix ||
                    (hasExactScheme && hasUrlCtor) ||
                    hasDynamicOrNonLocalUrlCtor ||
                    hasUnguardedHttpCheckcast ||
                    hasUrlWriteCall
            return MethodUrlSummary(
                hasDirectNetworkEvidence = directNetwork,
                hasLocalUrlSource = hasLocalUrlSource,
                readsUrlField = readUrlFields.isNotEmpty(),
                writtenUrlFields = writtenUrlFields,
                readUrlFields = readUrlFields,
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
                is StoreInstruction -> {
                    activeSlotGuards.remove(el.slot())
                    pendingDupGuard = null
                }
                is ReturnInstruction, is ThrowInstruction -> {
                    activeSlotGuards.clear()
                    pendingDupGuard = null
                }
                is BranchInstruction -> {
                    if (el.opcode() == Opcode.GOTO || el.opcode() == Opcode.GOTO_W) {
                        activeSlotGuards.clear()
                        pendingDupGuard = null
                    }
                }
                else -> Unit
            }
        }

        private fun onLabel(label: Label) {
            val wasEarlyExitEntry = label in pendingEarlyExitGuards
            if (wasEarlyExitEntry) {
                val entries = pendingEarlyExitGuards.remove(label).orEmpty()
                for ((slot, typeName) in entries) {
                    activeSlotGuards.computeIfAbsent(slot) { mutableListOf() }.add(GuardEntry(typeName, endLabel = null))
                }
            }
            if (pendingDupGuard?.endLabel == label) {
                pendingDupGuard = null
            }
            val wasGuardEnd = knownGuardEndLabels.remove(label)
            if (wasGuardEnd) {
                activeSlotGuards.values.forEach { guards -> guards.removeAll { it.endLabel == label } }
                activeSlotGuards.entries.removeAll { it.value.isEmpty() }
            } else if (!wasEarlyExitEntry && pendingEarlyExitGuards.isEmpty()) {
                // Unknown control-flow merge clears active slot guards conservatively.
                activeSlotGuards.clear()
            }
        }

        private fun inspectConstantDesc(
            value: Any?,
            depth: Int,
            visited: MutableSet<DynamicConstantDesc<*>>,
        ) {
            if (value == null || depth > MAX_CONDY_DEPTH) return
            when (value) {
                is String -> inspectStringLiteral(value)
                is DynamicConstantDesc<*> -> {
                    if (visited.add(value)) {
                        for (arg in value.bootstrapArgsList()) {
                            inspectConstantDesc(arg, depth + 1, visited)
                        }
                    }
                }
                else -> Unit
            }
        }

        private fun inspectStringLiteral(str: String) {
            if (networkUrlPrefixes.any { str.startsWith(it, ignoreCase = true) }) {
                hasNetworkPrefix = true
            } else if (str.lowercase(Locale.ROOT) in exactNetworkSchemes) {
                hasExactScheme = true
            }
        }

        private fun inspectInvokeDynamic(el: InvokeDynamicInstruction) {
            val bsmOwner = BytecodeLookupHelpers.descriptorToInternal(el.bootstrapMethod().owner().descriptorString())
            val args = el.bootstrapArgs()
            if (bsmOwner == STRING_CONCAT_FACTORY && args.isNotEmpty()) {
                val firstArg: Any? = args.first()
                val recipe = firstArg as? String
                if (recipe != null) {
                    inspectStringLiteral(recipe)
                    recipe.split(concatPlaceholderRegex).forEach { segment ->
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
            if (targetType !in httpUrlConnTypes) return
            when (el.opcode()) {
                Opcode.INSTANCEOF -> recordInstanceofGuard(index, targetType)
                Opcode.CHECKCAST -> {
                    if (!isGuardedCheckcast(index, targetType)) {
                        hasUnguardedHttpCheckcast = true
                    }
                    pendingDupGuard = null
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
            val isDupStackGuard = slots.isEmpty() && isDupLoad(prevRealIdx)
            if (branch.opcode() == Opcode.IFEQ) {
                val endLabel = branch.target()
                knownGuardEndLabels.add(endLabel)
                slots.forEach { slot ->
                    activeSlotGuards.computeIfAbsent(slot) { mutableListOf() }.add(GuardEntry(guardType, endLabel))
                }
                if (isDupStackGuard) {
                    pendingDupGuard = GuardEntry(guardType, endLabel)
                }
            } else if (branch.opcode() == Opcode.IFNE && isEarlyExitBeforeLabel(nextRealIdx + 1, branch.target())) {
                val list = pendingEarlyExitGuards.computeIfAbsent(branch.target()) { mutableListOf() }
                slots.forEach { slot -> list.add(slot to guardType) }
            }
        }

        private fun extractGuardedSlots(prevRealIdx: Int): List<Int> =
            when (val prev = elements[prevRealIdx]) {
                is LoadInstruction ->
                    if (prev.opcode() in setOf(Opcode.ALOAD, Opcode.ALOAD_0, Opcode.ALOAD_1, Opcode.ALOAD_2, Opcode.ALOAD_3)) {
                        listOf(prev.slot())
                    } else {
                        emptyList()
                    }
                is StoreInstruction -> extractPatternMatchSlots(prevRealIdx, prev.slot())
                else -> emptyList()
            }

        private fun extractPatternMatchSlots(
            storeIdx: Int,
            storedSlot: Int,
        ): List<Int> {
            // Java 16+ pattern-matching: ALOAD s; DUP; ASTORE s2; INSTANCEOF G
            val dupIdx = prevRealInstructionIndex(storeIdx - 1) ?: return emptyList()
            val dupEl = elements[dupIdx] as? java.lang.classfile.instruction.StackInstruction
            if (dupEl == null || dupEl.opcode() != Opcode.DUP) return emptyList()
            val loadIdx = prevRealInstructionIndex(dupIdx - 1)
            val loadEl = loadIdx?.let { elements[it] as? LoadInstruction }
            return if (loadEl != null) listOf(loadEl.slot(), storedSlot) else listOf(storedSlot)
        }

        private fun isDupLoad(prevRealIdx: Int): Boolean {
            val prev = elements[prevRealIdx] as? java.lang.classfile.instruction.StackInstruction ?: return false
            return prev.opcode() == Opcode.DUP
        }

        private fun isEarlyExitBeforeLabel(
            startIdx: Int,
            targetLabel: Label,
        ): Boolean {
            var endedUnconditionally = false
            for (idx in startIdx until elements.size) {
                when (val el = elements[idx]) {
                    is LabelTarget -> return el.label() == targetLabel && endedUnconditionally
                    is ReturnInstruction, is ThrowInstruction -> endedUnconditionally = true
                    is BranchInstruction -> {
                        if (el.opcode() == Opcode.GOTO || el.opcode() == Opcode.GOTO_W) {
                            endedUnconditionally = true
                        } else {
                            return false
                        }
                    }
                    else -> Unit
                }
            }
            return false
        }

        private fun isGuardedCheckcast(
            index: Int,
            targetType: String,
        ): Boolean {
            if (pendingDupGuard?.let { guardCoversTarget(it.typeInternal, targetType) } == true) {
                return true
            }
            val load = prevRealInstructionIndex(index - 1)?.let { elements[it] as? LoadInstruction } ?: return false
            return activeSlotGuards[load.slot()].orEmpty().any { guardCoversTarget(it.typeInternal, targetType) }
        }

        private fun guardCoversTarget(
            guardType: String,
            targetType: String,
        ): Boolean = guardType == targetType || (guardType == HTTPS_CONN_OWNER && targetType == HTTP_CONN_OWNER)

        private fun inspectInvoke(
            index: Int,
            el: InvokeInstruction,
        ) {
            val owner = el.owner().asInternalName()
            val name = el.name().stringValue()
            val desc = el.typeSymbol().descriptorString()
            val key = "$owner#$name"
            when {
                key in localUrlProducerMethods -> hasLocalUrlSource = true
                owner == "java/net/URL" && name == "<init>" -> {
                    hasUrlCtor = true
                    inspectUrlOrUriFactory(index, desc, isSingleString = desc == "(Ljava/lang/String;)V")
                }
                owner == "java/net/URL" && name == "of" -> hasDynamicOrNonLocalUrlCtor = true
                owner == "java/net/URI" && (name == "<init>" || name == "create") ->
                    inspectUrlOrUriFactory(index, desc, isSingleString = desc == "(Ljava/lang/String;)V" || desc == "(Ljava/lang/String;)Ljava/net/URI;")
                owner in httpUrlConnTypes && name == "setRequestMethod" -> {
                    val methodArg = BytecodeLookupHelpers.findImmediateConstantString(elements, index)
                    if (methodArg != "HEAD") {
                        hasUrlWriteCall = true
                    }
                }
                owner in urlConnectionWriteOwners && name in urlConnectionWriteMethods -> hasUrlWriteCall = true
            }
        }

        private fun inspectUrlOrUriFactory(
            index: Int,
            desc: String,
            isSingleString: Boolean,
        ) {
            val arg = if (isSingleString) BytecodeLookupHelpers.findImmediateConstantString(elements, index) else null
            if (arg != null && localUrlPrefixes.any { arg.startsWith(it, ignoreCase = true) }) {
                hasLocalUrlSource = true
            } else {
                hasDynamicOrNonLocalUrlCtor = true
            }
            if (arg != null) {
                inspectStringLiteral(arg)
            }
            val _ = desc
        }

        private fun inspectField(el: FieldInstruction) {
            val desc = el.type().stringValue()
            if (desc != URL_TYPE_DESC && desc != URI_TYPE_DESC) return
            val fieldKey = "${el.owner().asInternalName()}#${el.name().stringValue()}"
            when (el.opcode()) {
                Opcode.PUTFIELD, Opcode.PUTSTATIC -> writtenUrlFields.add(fieldKey)
                Opcode.GETFIELD, Opcode.GETSTATIC -> readUrlFields.add(fieldKey)
                else -> Unit
            }
        }

        private fun nextRealInstructionIndex(from: Int): Int? {
            for (idx in from until elements.size) {
                val el = elements[idx]
                if (el !is java.lang.classfile.PseudoInstruction) return idx
            }
            return null
        }

        private fun prevRealInstructionIndex(from: Int): Int? {
            for (idx in from downTo 0) {
                val el = elements[idx]
                if (el !is java.lang.classfile.PseudoInstruction) return idx
            }
            return null
        }
    }
}
