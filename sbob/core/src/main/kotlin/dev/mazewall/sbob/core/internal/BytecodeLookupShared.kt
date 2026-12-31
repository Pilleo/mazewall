package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.ArrayLoadInstruction
import java.lang.classfile.instruction.ArrayStoreInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ConvertInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LoadInstruction
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.NewMultiArrayInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.NewPrimitiveArrayInstruction
import java.lang.classfile.instruction.NewReferenceArrayInstruction
import java.lang.classfile.instruction.OperatorInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction
import java.lang.classfile.instruction.TypeCheckInstruction

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bytecode inspection helpers shared between `:sbob:core` and `:sbob:graalvm-feature`.
 */
public object BytecodeLookupShared {
    private const val ARG_TRACE_LIMIT: Int = 24
    private const val MAX_PROVEN_OPTIONS: Int = 16
    private const val MAX_SET_LOOKBACK: Int = 32
    private const val VARARGS_STORE_STRIDE: Int = 4
    private const val VARARGS_MAX_STEP_FACTOR: Int = 5
    private const val SLOT_INDEX_OFFSET: Int = 1
    private const val OPTION_OFFSET: Int = 2
    private const val STORE_OFFSET: Int = 3
    private const val OPEN_OPTION_OWNER: String = "java/nio/file/StandardOpenOption"
    private const val OPEN_OPTION_IFACE: String = "java/nio/file/OpenOption"
    private const val FILE_ATTRIBUTE_IFACE: String = "java/nio/file/attribute/FileAttribute"
    private const val READ_AND_WRITE_SIZE: Int = 2
    private val readOnlyEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ)
    private val readWriteEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
    private val safeSetFactoryOwners = setOf("java/util/Set", "java/util/EnumSet", "java/util/Collections")
    private val safeSetFactoryMethods = setOf("of", "singleton", "emptySet")
    private val unaryOperators = setOf(Opcode.INEG, Opcode.LNEG, Opcode.FNEG, Opcode.DNEG, Opcode.ARRAYLENGTH)

    public fun prevRealInstruction(
        elements: List<CodeElement>,
        beforeIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
    ): CodeElement? {
        for (idx in (beforeIndex - 1) downTo 0) {
            val el = elements[idx]
            if (el is LabelTarget && el.label() in jumpTargets) {
                return null
            }
            if (el !is PseudoInstruction) {
                return el
            }
        }
        return null
    }

    /** `RandomAccessFile(path, mode)`: a constant `"r"` mode is read-only; anything else may write. */
    public fun classifyRandomAccessFileMode(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
    ): Set<JvmEffect> {
        val modeArg = prevRealInstruction(elements, callIndex, jumpTargets)
        val mode: Any? = (modeArg as? ConstantInstruction)?.constantValue()
        return if (mode == "r") readOnlyEffects else readWriteEffects
    }

    public fun classifyChannelOpenEffects(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Set<JvmEffect> {
        val invoke = elements.getOrNull(callIndex) as? InvokeInstruction ?: return readWriteEffects
        val desc = invoke.typeSymbol().descriptorString()
        val provenReadOnly =
            when {
                desc.contains("[L$OPEN_OPTION_IFACE;") ->
                    isProvenReadOnlyVarargs(elements, callIndex, jumpTargets, isStatementBoundary, isConfigurableChannelInvoke)
                desc.contains("Ljava/util/Set;") ->
                    isProvenReadOnlySet(invoke, elements, callIndex, jumpTargets, isStatementBoundary, isConfigurableChannelInvoke)
                else -> false
            }
        return if (provenReadOnly) readOnlyEffects else readWriteEffects
    }

    public fun collectJumpTargets(elements: List<CodeElement>): Set<Label> {
        val targets = HashSet<Label>()
        elements.forEach { el -> addJumpTargets(el, targets) }
        return targets
    }

    public fun isBaseStatementBoundary(el: CodeElement): Boolean =
        el is BranchInstruction ||
            el is TableSwitchInstruction ||
            el is LookupSwitchInstruction ||
            el is ThrowInstruction ||
            el is ReturnInstruction ||
            el is StoreInstruction ||
            (el is StackInstruction && (el.opcode() == Opcode.POP || el.opcode() == Opcode.POP2)) ||
            (el is FieldInstruction && el.opcode().name.startsWith("PUT")) ||
            (el is InvokeInstruction && el.typeSymbol().returnType().descriptorString() == "V")

    public fun descriptorToInternal(desc: String): String = if (desc.startsWith('L') && desc.endsWith(';')) desc.substring(1, desc.length - 1) else desc

    internal data class StackEffect(
        val pops: Int,
        val pushes: Int,
    )

    internal fun findArgProducerIndex(
        elements: List<CodeElement>,
        callIndex: Int,
        paramIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
    ): Int? {
        val invoke = elements.getOrNull(callIndex) as? InvokeInstruction
        val paramCount = invoke?.typeSymbol()?.parameterCount() ?: return null
        if (paramIndex !in 0 until paramCount) return null
        return traceArgProducerIndex(elements, callIndex - 1, paramCount - 1 - paramIndex, jumpTargets)
    }

    internal fun findArgConstantValue(
        elements: List<CodeElement>,
        callIndex: Int,
        paramIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
    ): Any? = (findArgProducerIndex(elements, callIndex, paramIndex, jumpTargets)?.let(elements::get) as? ConstantInstruction)?.constantValue()

    private fun traceArgProducerIndex(
        elements: List<CodeElement>,
        startIdx: Int,
        initialNeeded: Int,
        jumpTargets: Set<Label>,
    ): Int? {
        var needed = initialNeeded
        var inspected = 0
        var idx = startIdx
        var result: Int? = null
        var stopped = false
        while (idx >= 0 && inspected < ARG_TRACE_LIMIT && !stopped) {
            val curIdx = idx--
            val el = elements[curIdx]
            val isJump = el is LabelTarget && el.label() in jumpTargets
            when {
                isJump -> stopped = true
                el is PseudoInstruction -> Unit
                else -> {
                    val step = stackEffectOf(el)
                    when {
                        step == null -> stopped = true
                        needed < step.pushes -> {
                            result = curIdx.takeIf { step.pushes == 1 }
                            stopped = true
                        }
                        else -> {
                            inspected++
                            needed = needed - step.pushes + step.pops
                        }
                    }
                }
            }
        }
        return result
    }

    internal fun stackEffectOf(el: CodeElement): StackEffect? =
        when (el) {
            is ConstantInstruction, is LoadInstruction, is NewObjectInstruction -> StackEffect(0, 1)
            is FieldInstruction ->
                when (el.opcode()) {
                    Opcode.GETSTATIC -> StackEffect(0, 1)
                    Opcode.GETFIELD -> StackEffect(1, 1)
                    else -> null
                }
            is InvokeInstruction -> {
                val mtd = el.typeSymbol()
                if (mtd.returnType().descriptorString() == "V") {
                    null
                } else {
                    StackEffect(mtd.parameterCount() + (if (el.opcode() == Opcode.INVOKESTATIC) 0 else 1), 1)
                }
            }
            is ArrayLoadInstruction -> StackEffect(2, 1)
            is NewReferenceArrayInstruction, is NewPrimitiveArrayInstruction, is ConvertInstruction, is TypeCheckInstruction ->
                StackEffect(1, 1)
            is NewMultiArrayInstruction -> StackEffect(el.dimensions(), 1)
            is OperatorInstruction -> StackEffect(if (el.opcode() in unaryOperators) 1 else 2, 1)
            else -> null
        }

    private fun isProvenReadOnlyVarargs(
        elements: List<CodeElement>,
        endExclusive: Int,
        jumpTargets: Set<Label>,
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Boolean {
        val arrayIdx = findVarargsArrayAlloc(elements, endExclusive, jumpTargets, isStatementBoundary, isConfigurableChannelInvoke)
        val sizeIdx = arrayIdx?.let { prevRealIndex(elements, it, jumpTargets) }
        val len = sizeIdx?.let { extractIntConstant(elements[it]) }
        return arrayIdx != null &&
            len != null &&
            len in 0..MAX_PROVEN_OPTIONS &&
            verifyReadOnlyArrayStores(elements, arrayIdx + 1, endExclusive, len, jumpTargets)
    }

    private fun findVarargsArrayAlloc(
        elements: List<CodeElement>,
        endExclusive: Int,
        jumpTargets: Set<Label>,
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Int? {
        var idx = endExclusive - 1
        var steps = 0
        var found: Int? = null
        var stopped = false
        val limit = MAX_PROVEN_OPTIONS * VARARGS_MAX_STEP_FACTOR + READ_AND_WRITE_SIZE
        while (idx >= 0 && steps < limit && !stopped) {
            val el = elements[idx]
            if (el is LabelTarget && el.label() in jumpTargets) {
                stopped = true
            } else if (el !is PseudoInstruction) {
                if (el is NewReferenceArrayInstruction && el.componentType().asInternalName() == OPEN_OPTION_IFACE) {
                    found = idx
                    stopped = true
                } else if (isStatementBoundary(el) || isConfigurableChannelInvoke(el) || el is InvokeInstruction) {
                    stopped = true
                }
                steps++
            }
            idx--
        }
        return found
    }

    private fun verifyReadOnlyArrayStores(
        elements: List<CodeElement>,
        startInclusive: Int,
        endExclusive: Int,
        expectedLen: Int,
        jumpTargets: Set<Label>,
    ): Boolean {
        val real = ArrayList<CodeElement>()
        var hitJump = false
        for (i in startInclusive until endExclusive) {
            val el = elements[i]
            if (el is LabelTarget && el.label() in jumpTargets) {
                hitJump = true
                break
            }
            if (el !is PseudoInstruction) real.add(el)
        }
        val storedSlots = HashSet<Int>(expectedLen)
        var pos = 0
        val expectedSize = expectedLen * VARARGS_STORE_STRIDE
        while (!hitJump && real.size == expectedSize && pos < real.size) {
            if (!isValidReadOnlyStoreTuple(real, pos, expectedLen, storedSlots)) break
            pos += VARARGS_STORE_STRIDE
        }
        return !hitJump && real.size == expectedSize && pos == real.size && storedSlots.size == expectedLen
    }

    private fun isValidReadOnlyStoreTuple(
        real: List<CodeElement>,
        pos: Int,
        expectedLen: Int,
        storedSlots: MutableSet<Int>,
    ): Boolean {
        val dup = real[pos] as? StackInstruction
        val slot = extractIntConstant(real[pos + SLOT_INDEX_OFFSET])
        val opt = real[pos + OPTION_OFFSET]
        val store = real[pos + STORE_OFFSET] as? ArrayStoreInstruction
        return dup?.opcode() == Opcode.DUP &&
            slot != null &&
            slot in 0 until expectedLen &&
            isReadOpenOption(opt) &&
            store?.opcode() == Opcode.AASTORE &&
            storedSlots.add(slot)
    }

    private fun isProvenReadOnlySet(
        invoke: InvokeInstruction,
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Boolean {
        val producerIdx = findSetProducerIndex(invoke, elements, callIndex, jumpTargets, isStatementBoundary, isConfigurableChannelInvoke)
        val producer = producerIdx?.let { elements[it] as? InvokeInstruction }
        return producerIdx != null &&
            producer != null &&
            !isConfigurableChannelInvoke(producer) &&
            isSafeReadOnlySetFactory(producer, elements, producerIdx, jumpTargets, isStatementBoundary, isConfigurableChannelInvoke)
    }

    private fun findSetProducerIndex(
        invoke: InvokeInstruction,
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Int? {
        val params = invoke.typeSymbol().parameterList()
        val setParamPos = params.indexOfFirst { it.descriptorString() == "Ljava/util/Set;" }
        var cursor: Int? = if (setParamPos >= 0) callIndex else null
        var pos = params.size - 1
        while (cursor != null && pos > setParamPos) {
            val desc = params[pos].descriptorString()
            cursor = skipTrailingSetCallArg(desc, elements, cursor, jumpTargets, isStatementBoundary, isConfigurableChannelInvoke)
            pos--
        }
        return cursor?.let { prevRealIndex(elements, it, jumpTargets) }
    }

    private fun isSafeReadOnlySetFactory(
        producer: InvokeInstruction,
        elements: List<CodeElement>,
        producerIdx: Int,
        jumpTargets: Set<Label>,
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Boolean {
        val pOwner = producer.owner().asInternalName()
        val pName = producer.name().stringValue()
        val pParams = producer.typeSymbol().parameterList()
        return when {
            pOwner !in safeSetFactoryOwners || pName !in safeSetFactoryMethods -> false
            pName == "emptySet" -> pOwner == "java/util/Collections" && pParams.isEmpty()
            pName == "of" && pParams.isEmpty() -> true
            pName == "of" && pParams.size == 1 && pParams[0].descriptorString() == "[Ljava/lang/Object;" ->
                isProvenReadOnlyVarargs(elements, producerIdx, jumpTargets, isStatementBoundary, isConfigurableChannelInvoke)
            pName == "of" || (pName == "singleton" && pOwner == "java/util/Collections" && pParams.size == 1) ->
                allPrecedingArgsAreReadOption(elements, producerIdx, pParams.size, jumpTargets)
            else -> false
        }
    }

    private fun skipTrailingSetCallArg(
        paramDesc: String,
        elements: List<CodeElement>,
        beforeIndex: Int,
        jumpTargets: Set<Label>,
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Int? {
        val idx = prevRealIndex(elements, beforeIndex, jumpTargets)
        val el = idx?.let { elements[it] }
        return when {
            idx == null || el == null || isStatementBoundary(el) || isConfigurableChannelInvoke(el) -> null
            paramDesc == "[L$FILE_ATTRIBUTE_IFACE;" &&
                el is NewReferenceArrayInstruction &&
                el.componentType().asInternalName() == FILE_ATTRIBUTE_IFACE ->
                prevRealIndex(elements, idx, jumpTargets)?.takeIf { extractIntConstant(elements[it]) == 0 }
            (el is ConstantInstruction && el.constantValue() == null) || el is LoadInstruction -> idx
            else -> null
        }
    }

    private fun allPrecedingArgsAreReadOption(
        elements: List<CodeElement>,
        producerIdx: Int,
        argCount: Int,
        jumpTargets: Set<Label>,
    ): Boolean {
        var valid = argCount in 1..MAX_SET_LOOKBACK
        var cursor = producerIdx
        var remaining = argCount
        while (valid && remaining > 0) {
            val idx = prevRealIndex(elements, cursor, jumpTargets)
            valid = idx != null && isReadOpenOption(elements[idx])
            if (idx != null) cursor = idx
            remaining--
        }
        return valid
    }

    private fun prevRealIndex(
        elements: List<CodeElement>,
        beforeIndex: Int,
        jumpTargets: Set<Label>,
    ): Int? {
        for (idx in (beforeIndex - 1) downTo 0) {
            val el = elements[idx]
            if (el is LabelTarget && el.label() in jumpTargets) return null
            if (el !is PseudoInstruction) return idx
        }
        return null
    }

    private fun extractIntConstant(el: CodeElement): Int? {
        val value: Any? = (el as? ConstantInstruction)?.constantValue()
        return value as? Int
    }

    private fun isReadOpenOption(el: CodeElement): Boolean =
        el is FieldInstruction &&
            el.opcode() == Opcode.GETSTATIC &&
            el.owner().asInternalName() == OPEN_OPTION_OWNER &&
            el.name().stringValue() == "READ"

    private fun addJumpTargets(
        el: CodeElement,
        targets: MutableSet<Label>,
    ) {
        if (el is BranchInstruction) targets.add(el.target())
        if (el is ExceptionCatch) targets.add(el.handler())
        if (el is TableSwitchInstruction) {
            targets.add(el.defaultTarget())
            el.cases().forEach { targets.add(it.target()) }
        }
        if (el is LookupSwitchInstruction) {
            targets.add(el.defaultTarget())
            el.cases().forEach { targets.add(it.target()) }
        }
    }
}
