package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.StaticHoleArgument
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.NewReferenceArrayInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bounded, jump-target-safe intra-method literal extractor classifying sink callsites
 * as [StaticHoleArgument.StaticLiteral] or [StaticHoleArgument.Unresolved].
 */
internal object SinkLiteralExtractor {
    private const val MAX_LOOKBACK = 16
    private const val MAX_PORT = 65_535
    private const val PATH_OF_LOOKBACK_COUNT = 3
    private const val PATH_OF_VARARGS_DESC = "(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;"
    private const val INET_ADDR_CTOR_DESC = "(Ljava/lang/String;I)V"
    private const val STRING_CTOR_DESC = "(Ljava/lang/String;)V"
    private const val FILE_OUTPUT_APPEND_CTOR_DESC = "(Ljava/lang/String;Z)V"
    private const val RUNTIME_EXEC_STRING_DESC = "(Ljava/lang/String;)Ljava/lang/Process;"

    private val rafModes = setOf("r", "rw", "rws", "rwd")
    private val directPathConstructors =
        setOf(
            "java/io/FileInputStream",
            "java/io/FileOutputStream",
            "java/io/File",
        )
    private val fsOwners =
        setOf(
            "java/nio/file/Files",
            "java/io/FileInputStream",
            "java/io/FileOutputStream",
            "java/io/RandomAccessFile",
            "java/nio/channels/FileChannel",
            "java/nio/channels/AsynchronousFileChannel",
            "java/io/File",
        )

    fun extract(
        callee: MethodSignature,
        elements: List<CodeElement>,
        callIndex: Int,
    ): StaticHoleArgument {
        val literal =
            when {
                isNetworkSink(callee) -> extractNetworkLiteral(callee, elements, callIndex)
                callee.owner in fsOwners -> extractFsLiteral(callee, elements, callIndex)
                callee.owner == "java/lang/Runtime" && callee.name == "exec" && callee.descriptor == RUNTIME_EXEC_STRING_DESC ->
                    extractImmediateString(elements, callIndex)
                else -> null
            }
        return if (literal != null) StaticHoleArgument.StaticLiteral(literal) else StaticHoleArgument.Unresolved
    }

    private fun isNetworkSink(callee: MethodSignature): Boolean =
        (callee.owner == "java/net/Socket" && (callee.name == "connect" || callee.name == "<init>")) ||
            (callee.owner == "java/net/ServerSocket" && callee.name == "<init>") ||
            (callee.owner == "java/net/InetSocketAddress" && callee.name == "<init>")

    private fun extractNetworkLiteral(
        callee: MethodSignature,
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? =
        when {
            callee.owner == "java/net/Socket" && callee.name == "connect" ->
                extractSocketConnectLiteral(elements, callIndex)
            callee.owner == "java/net/ServerSocket" && callee.descriptor == "(I)V" ->
                extractImmediateInt(elements, callIndex)?.takeIf { it in 0..MAX_PORT }?.let { ":$it" }
            callee.descriptor == INET_ADDR_CTOR_DESC ->
                extractHostPortBefore(elements, callIndex)
            else -> null
        }

    private fun extractSocketConnectLiteral(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val jumpTargets = BytecodeLookupHelpers.collectJumpTargets(elements)
        var inspected = 0
        var idx = callIndex - 1
        var result: String? = null
        while (idx >= 0 && inspected < MAX_LOOKBACK) {
            val el = elements[idx]
            if (isInetSocketAddressCtor(el)) {
                result = extractHostPortBefore(elements, idx)
                break
            }
            if (shouldStopBackward(el, jumpTargets, stopOnInvoke = true) || isSocketConnectInvoke(el)) break
            if (el !is PseudoInstruction) inspected++
            idx--
        }
        return result
    }

    private fun isSocketConnectInvoke(el: CodeElement): Boolean =
        el is InvokeInstruction &&
            el.owner().asInternalName() == "java/net/Socket" &&
            el.name().stringValue() == "connect"

    private fun isInetSocketAddressCtor(el: CodeElement): Boolean =
        el is InvokeInstruction &&
            el.owner().asInternalName() == "java/net/InetSocketAddress" &&
            el.name().stringValue() == "<init>" &&
            el.typeSymbol().descriptorString() == INET_ADDR_CTOR_DESC

    private fun extractFsLiteral(
        callee: MethodSignature,
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? =
        when {
            callee.owner == "java/io/RandomAccessFile" && callee.name == "<init>" && callee.descriptor == "(Ljava/lang/String;Ljava/lang/String;)V" ->
                extractRafPath(elements, callIndex)
            callee.owner == "java/io/FileOutputStream" && callee.name == "<init>" && callee.descriptor == FILE_OUTPUT_APPEND_CTOR_DESC ->
                extractFileOutputStreamAppendPath(elements, callIndex)
            callee.owner in directPathConstructors && callee.name == "<init>" && callee.descriptor == STRING_CTOR_DESC ->
                extractImmediateString(elements, callIndex)
            callee.owner in directPathConstructors && callee.name == "<init>" -> null
            else -> extractPathOfLiteral(elements, callIndex)
        }

    private fun extractFileOutputStreamAppendPath(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val prev = prevRealInstructions(elements, callIndex, 2)
        val appendFlag = prev.getOrNull(0)?.let(::constInt)
        return if (prev.size >= 2 && (appendFlag == 0 || appendFlag == 1)) constString(prev[1]) else null
    }

    private fun extractRafPath(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val prev = prevRealInstructions(elements, callIndex, 2)
        val mode = prev.getOrNull(0)?.let(::constString)
        return if (prev.size >= 2 && mode in rafModes) constString(prev[1]) else null
    }

    private fun extractPathOfLiteral(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val jumpTargets = BytecodeLookupHelpers.collectJumpTargets(elements)
        var inspected = 0
        var idx = callIndex - 1
        while (idx >= 0 && inspected < MAX_LOOKBACK) {
            val el = elements[idx]
            if (isPathOfOrPathsGet(el)) {
                return extractSinglePathVarargsArg(elements, idx)
            }
            if (shouldStopBackward(el, jumpTargets, stopOnInvoke = true)) return null
            if (el !is PseudoInstruction) inspected++
            idx--
        }
        return null
    }

    private fun isPathOfOrPathsGet(el: CodeElement): Boolean {
        val invoke = el as? InvokeInstruction ?: return false
        val owner = invoke.owner().asInternalName()
        val name = invoke.name().stringValue()
        val desc = invoke.typeSymbol().descriptorString()
        return desc == PATH_OF_VARARGS_DESC &&
            ((owner == "java/nio/file/Path" && name == "of") || (owner == "java/nio/file/Paths" && name == "get"))
    }

    private fun extractSinglePathVarargsArg(
        elements: List<CodeElement>,
        pathCallIndex: Int,
    ): String? {
        val prev = prevRealInstructions(elements, pathCallIndex, PATH_OF_LOOKBACK_COUNT)
        val newArray = prev.getOrNull(0) as? NewReferenceArrayInstruction
        val sizeConst: Any? = (prev.getOrNull(1) as? ConstantInstruction)?.constantValue()
        val isEmptyStringArray =
            prev.size >= PATH_OF_LOOKBACK_COUNT &&
                newArray?.componentType()?.asInternalName() == "java/lang/String" &&
                sizeConst == 0
        return if (isEmptyStringArray) constString(prev[2]) else null
    }

    private fun extractHostPortBefore(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val prev = prevRealInstructions(elements, callIndex, 2)
        val port = prev.getOrNull(0)?.let(::constInt)
        val host = prev.getOrNull(1)?.let(::constString)
        return if (prev.size >= 2 && port != null && port in 0..MAX_PORT && !host.isNullOrBlank()) {
            "$host:$port"
        } else {
            null
        }
    }

    private fun extractImmediateString(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? = prevRealInstructions(elements, callIndex, 1).firstOrNull()?.let(::constString)

    private fun extractImmediateInt(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Int? = prevRealInstructions(elements, callIndex, 1).firstOrNull()?.let(::constInt)

    private fun constString(el: CodeElement): String? {
        val raw: Any? = (el as? ConstantInstruction)?.constantValue()
        return raw as? String
    }

    private fun constInt(el: CodeElement): Int? {
        val raw: Any? = (el as? ConstantInstruction)?.constantValue()
        return raw as? Int
    }

    private fun prevRealInstructions(
        elements: List<CodeElement>,
        callIndex: Int,
        count: Int,
    ): List<CodeElement> {
        val jumpTargets = BytecodeLookupHelpers.collectJumpTargets(elements)
        val result = ArrayList<CodeElement>(count)
        var idx = callIndex - 1
        while (idx >= 0 && result.size < count) {
            val el = elements[idx]
            if (shouldStopBackward(el, jumpTargets, stopOnInvoke = true)) break
            if (el !is PseudoInstruction) result.add(el)
            idx--
        }
        return result
    }

    private fun shouldStopBackward(
        el: CodeElement,
        jumpTargets: Set<Label>,
        stopOnInvoke: Boolean = true,
    ): Boolean =
        (el is LabelTarget && el.label() in jumpTargets) ||
            el is BranchInstruction ||
            el is TableSwitchInstruction ||
            el is LookupSwitchInstruction ||
            el is StoreInstruction ||
            el is ReturnInstruction ||
            el is ThrowInstruction ||
            (el is StackInstruction && (el.opcode() == Opcode.POP || el.opcode() == Opcode.POP2)) ||
            (el is FieldInstruction && el.opcode().name.startsWith("PUT")) ||
            (stopOnInvoke && el is InvokeInstruction)
}
