package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.ArrayStoreInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bytecode inspection helpers shared between `:sbob:core` and `:sbob:graalvm-feature`.
 */
public object BytecodeLookupShared {
    private const val OPEN_OPTION_LOOKBACK: Int = 20
    private const val OPEN_OPTION_OWNER: String = "java/nio/file/StandardOpenOption"

    private enum class OpenOptionStep { STOP, SKIP, IGNORE, READ, WRITE }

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
        return if (mode == "r") {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    public fun classifyChannelOpenEffects(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): Set<JvmEffect> {
        val invoke = elements[callIndex] as? InvokeInstruction
        val isVarargsOpenOption = invoke?.typeSymbol()?.descriptorString()?.contains("[Ljava/nio/file/OpenOption;") == true
        var sawWriteOption = false
        var sawReadOption = false
        var inspected = 0
        var i = callIndex - 1
        while (i >= 0 && inspected < OPEN_OPTION_LOOKBACK) {
            val step =
                classifyOpenOptionStep(
                    elements = elements,
                    index = i,
                    jumpTargets = jumpTargets,
                    isVarargsOpenOption = isVarargsOpenOption,
                    isStatementBoundary = isStatementBoundary,
                    isConfigurableChannelInvoke = isConfigurableChannelInvoke,
                )
            if (step == OpenOptionStep.STOP) break
            if (step != OpenOptionStep.SKIP) {
                inspected++
                if (step == OpenOptionStep.READ) sawReadOption = true
                if (step == OpenOptionStep.WRITE) sawWriteOption = true
            }
            i--
        }
        return if (sawReadOption && !sawWriteOption) {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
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

    private fun classifyOpenOptionStep(
        elements: List<CodeElement>,
        index: Int,
        jumpTargets: Set<Label>,
        isVarargsOpenOption: Boolean,
        isStatementBoundary: (CodeElement) -> Boolean,
        isConfigurableChannelInvoke: (CodeElement) -> Boolean,
    ): OpenOptionStep {
        val el = elements[index]
        return when {
            el is LabelTarget -> if (el.label() in jumpTargets) OpenOptionStep.STOP else OpenOptionStep.SKIP
            el is PseudoInstruction -> OpenOptionStep.SKIP
            isStatementBoundary(el) || isConfigurableChannelInvoke(el) -> OpenOptionStep.STOP
            isVarargsOpenOption && el is ArrayStoreInstruction ->
                if (isPrecededByReadOpenOption(elements, index, jumpTargets)) OpenOptionStep.IGNORE else OpenOptionStep.WRITE
            el is FieldInstruction && el.owner().asInternalName() == OPEN_OPTION_OWNER ->
                if (el.name().stringValue() == "READ") OpenOptionStep.READ else OpenOptionStep.WRITE
            else -> OpenOptionStep.IGNORE
        }
    }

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

    private fun isPrecededByReadOpenOption(
        elements: List<CodeElement>,
        arrayStoreIndex: Int,
        jumpTargets: Set<Label>,
    ): Boolean {
        val prev = prevRealInstruction(elements, arrayStoreIndex, jumpTargets)
        return prev is FieldInstruction &&
            prev.owner().asInternalName() == OPEN_OPTION_OWNER &&
            prev.name().stringValue() == "READ"
    }
}
