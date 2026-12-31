package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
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

private const val WIDE_SLOT_SIZE = 2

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

/**
 * Single-method bytecode evidence scan for [XrayUrlSinkClassifier], tracking URL literals,
 * local resource `Enumeration` provenance, `HttpURLConnection` guards, `condy` constants,
 * and URL/container field reads and writes.
 */
internal class XrayUrlEvidenceScan(
    code: CodeModel,
    private val hierarchy: HierarchyIndex,
    callerDescriptor: String,
    isStatic: Boolean,
) {
    private val elements: List<CodeElement> = code.elementList()
    private val incomingBranchCounts = HashMap<Label, Int>()
    private val handlerTargets: Set<Label> = code.exceptionHandlers().mapTo(HashSet()) { it.handler() }
    private val jumpTargets: Set<Label>
    private val safeLocalEnumSlots: Set<Int>

    private var hasNetworkPrefix = false
    private var hasExactScheme = false
    private var hasUrlCtor = false
    private var hasDynamicOrNonLocalUrlCtor = false
    private var hasUnguardedHttpCheckcast = false
    private var hasUrlWriteCall = false
    private var hasLocalUrlSource = false
    private var hasUnmodeledUrlSource = false
    private val writtenUrlFields = HashSet<String>()
    private val readUrlFields = HashSet<String>()
    private val writtenContainerFields = HashSet<String>()
    private val readContainerFields = HashSet<String>()
    private val activeSlotGuards = HashMap<Int, MutableList<UrlGuardEntry>>()
    private val pendingEarlyExitGuards = HashMap<Label, MutableList<PendingEarlyExitGuard>>()
    private val guardedDupCheckcastIndices = HashMap<Int, String>()
    private val guardEndBranchCounts = HashMap<Label, Int>()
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
        val firstLocalSlot = computeFirstLocalSlot(callerDescriptor, isStatic)
        safeLocalEnumSlots = computeSafeLocalEnumSlots(firstLocalSlot)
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

    private fun computeFirstLocalSlot(
        descriptor: String,
        isStatic: Boolean,
    ): Int {
        var slot = if (isStatic) 0 else 1
        var idx = descriptor.indexOf('(') + 1
        val end = descriptor.indexOf(')')
        while (idx in 1 until end) {
            val ch = descriptor[idx]
            slot += if (ch == 'D' || ch == 'J') WIDE_SLOT_SIZE else 1
            idx = advanceParamDescriptor(descriptor, idx, end)
        }
        return slot
    }

    private fun advanceParamDescriptor(
        descriptor: String,
        start: Int,
        end: Int,
    ): Int {
        var idx = start
        while (idx < end && descriptor[idx] == '[') {
            idx++
        }
        if (idx < end && descriptor[idx] == 'L') {
            val semi = descriptor.indexOf(';', idx)
            return if (semi < 0) end else semi + 1
        }
        return idx + 1
    }

    private fun computeSafeLocalEnumSlots(firstLocalSlot: Int): Set<Int> {
        val safeSlots = HashSet<Int>()
        val unsafeSlots = HashSet<Int>()
        for (idx in elements.indices) {
            val el = elements[idx] as? StoreInstruction ?: continue
            val slot = el.slot()
            val prevInsn =
                if (slot >= firstLocalSlot) {
                    prevRealInstructionIndex(idx - 1)?.let { elements[it] as? InvokeInstruction }
                } else {
                    null
                }
            if (prevInsn != null && isLocalResourceEnumInvoke(prevInsn)) {
                safeSlots.add(slot)
            } else {
                unsafeSlots.add(slot)
            }
        }
        safeSlots.removeAll(unsafeSlots)
        return safeSlots
    }

    private fun isLocalResourceEnumInvoke(insn: InvokeInstruction): Boolean = "${insn.owner().asInternalName()}#${insn.name().stringValue()}" in XrayUrlSinkClassifier.localResourceEnumKeys

    private fun isLocalEnumNextElement(index: Int): Boolean {
        val prevIdx = prevRealInstructionIndex(index - 1)
        val prev = prevIdx?.let { elements[it] as? InvokeInstruction }
        val recvIdx =
            if (prevIdx != null && prev != null &&
                prev.owner().asInternalName() == "java/util/Enumeration" &&
                prev.name().stringValue() == "nextElement"
            ) {
                prevRealInstructionIndex(prevIdx - 1)
            } else {
                null
            }
        return when (val recv = recvIdx?.let { elements[it] }) {
            is LoadInstruction ->
                recv.opcode() in XrayUrlSinkClassifier.aloadOpcodes && recv.slot() in safeLocalEnumSlots
            is InvokeInstruction -> isLocalResourceEnumInvoke(recv)
            else -> false
        }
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
            is ReturnInstruction, is ThrowInstruction -> clearAllGuards()
            is BranchInstruction -> {
                if (el.opcode() == Opcode.GOTO || el.opcode() == Opcode.GOTO_W) {
                    clearAllGuards()
                }
            }
            else -> Unit
        }
    }

    private fun clearAllGuards() {
        activeSlotGuards.clear()
        activeEndLabels.clear()
        guardEndBranchCounts.clear()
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
                entry.openedUnderEnds.filterTo(activeEndLabels) { it in guardEndBranchCounts }
            }
        }
        val guardBranchesToLabel = guardEndBranchCounts.remove(label) ?: 0
        val isPureGuardEnd =
            guardBranchesToLabel > 0 &&
                label !in handlerTargets &&
                incomingBranchCounts[label] == guardBranchesToLabel
        if (isPureGuardEnd) {
            activeEndLabels.remove(label)
            activeSlotGuards.values.forEach { guards ->
                guards.removeAll { entry ->
                    val expired = entry.endLabel == label || label in entry.openedUnderEnds
                    if (expired && entry.endLabel != null && entry.endLabel != label) {
                        activeEndLabels.remove(entry.endLabel)
                        guardEndBranchCounts.remove(entry.endLabel)
                    }
                    expired
                }
            }
            activeSlotGuards.entries.removeAll { it.value.isEmpty() }
        } else if (!wasEarlyExitEntry) {
            // Unknown control-flow merge clears active slot guards conservatively.
            clearAllGuards()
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
            is DirectMethodHandleDesc -> inspectDirectMethodHandle(value)
            is DynamicConstantDesc<*> -> inspectDynamicConstant(value, depth, visited)
            else -> Unit
        }
    }

    private fun inspectDirectMethodHandle(value: DirectMethodHandleDesc) {
        if (value.kind() in XrayArtifactAnalyzer.fieldHandleKinds) return
        val mhOwner = BytecodeLookupHelpers.descriptorToInternal(value.owner().descriptorString())
        val mhName = value.methodName()
        val mhKey = "$mhOwner#$mhName"
        if (mhKey in XrayUrlSinkClassifier.condyNetworkTargetKeys) {
            hasDynamicOrNonLocalUrlCtor = true
        } else if (MethodSignature(mhOwner, mhName, value.lookupDescriptor()) in XrayUrlSinkClassifier.ambiguousUrlReadSinks) {
            hasUnmodeledUrlSource = true
        }
    }

    private fun inspectDynamicConstant(
        value: DynamicConstantDesc<*>,
        depth: Int,
        visited: MutableSet<DynamicConstantDesc<*>>,
    ) {
        val constType = value.constantType().descriptorString()
        if (constType == XrayUrlSinkClassifier.URL_TYPE_DESC ||
            constType == XrayUrlSinkClassifier.URI_TYPE_DESC ||
            constType in XrayUrlSinkClassifier.containerOrObjectDescs
        ) {
            hasUnmodeledUrlSource = true
        }
        if (visited.add(value)) {
            inspectConstantDesc(value.bootstrapMethod(), depth, visited)
            for (arg in value.bootstrapArgsList()) {
                inspectConstantDesc(arg, depth + 1, visited)
            }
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
        val opcode = el.opcode()
        when {
            opcode == Opcode.CHECKCAST && targetType == "java/net/URI" -> hasUnmodeledUrlSource = true
            opcode == Opcode.CHECKCAST && targetType == "java/net/URL" ->
                if (!isLocalEnumNextElement(index)) {
                    hasUnmodeledUrlSource = true
                }
            targetType !in XrayUrlSinkClassifier.httpUrlConnTypes -> Unit
            opcode == Opcode.INSTANCEOF -> recordInstanceofGuard(index, targetType)
            opcode == Opcode.CHECKCAST && !isGuardedCheckcast(index, targetType) -> hasUnguardedHttpCheckcast = true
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
            val openedEnds = activeEndLabels.toSet()
            guardEndBranchCounts[endLabel] = (guardEndBranchCounts[endLabel] ?: 0) + 1
            activeEndLabels.add(endLabel)
            slots.forEach { slot ->
                activeSlotGuards
                    .computeIfAbsent(slot) { mutableListOf() }
                    .add(UrlGuardEntry(guardType, endLabel, openedUnderEnds = openedEnds))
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
            key in XrayUrlSinkClassifier.localUrlProducerMethods -> hasLocalUrlSource = true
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
