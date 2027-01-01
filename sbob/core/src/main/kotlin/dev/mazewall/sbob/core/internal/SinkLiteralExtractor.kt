package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.StaticHoleArgument
import java.lang.classfile.CodeElement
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
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.NewPrimitiveArrayInstruction
import java.lang.classfile.instruction.NewReferenceArrayInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction
import java.lang.classfile.instruction.TypeCheckInstruction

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
    private val singlePathTrailingSlots: Map<Triple<String, String, String>, Int> =
        mapOf(
            Triple("java/nio/file/Files", "readAllBytes", "(Ljava/nio/file/Path;)[B") to 0,
            Triple("java/nio/file/Files", "readString", "(Ljava/nio/file/Path;)Ljava/lang/String;") to 0,
            Triple("java/nio/file/Files", "readString", "(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/lang/String;") to 1,
            Triple("java/nio/file/Files", "readAllLines", "(Ljava/nio/file/Path;)Ljava/util/List;") to 0,
            Triple("java/nio/file/Files", "readAllLines", "(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/util/List;") to 1,
            Triple("java/nio/file/Files", "lines", "(Ljava/nio/file/Path;)Ljava/util/stream/Stream;") to 0,
            Triple("java/nio/file/Files", "lines", "(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/util/stream/Stream;") to 1,
            Triple("java/nio/file/Files", "newBufferedReader", "(Ljava/nio/file/Path;)Ljava/io/BufferedReader;") to 0,
            Triple(
                "java/nio/file/Files",
                "newBufferedReader",
                "(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/io/BufferedReader;",
            ) to 1,
            Triple("java/nio/file/Files", "list", "(Ljava/nio/file/Path;)Ljava/util/stream/Stream;") to 0,
            Triple("java/nio/file/Files", "newDirectoryStream", "(Ljava/nio/file/Path;)Ljava/nio/file/DirectoryStream;") to 0,
            Triple(
                "java/nio/file/Files",
                "newInputStream",
                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;",
            ) to 1,
            Triple(
                "java/nio/file/Files",
                "newOutputStream",
                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;",
            ) to 1,
            Triple(
                "java/nio/file/Files",
                "newByteChannel",
                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/SeekableByteChannel;",
            ) to 1,
            Triple(
                "java/nio/file/Files",
                "newBufferedWriter",
                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/BufferedWriter;",
            ) to 1,
            Triple("java/nio/file/Files", "write", "(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;") to 2,
            Triple(
                "java/nio/file/Files",
                "writeString",
                "(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;",
            ) to 2,
            Triple("java/nio/file/Files", "delete", "(Ljava/nio/file/Path;)V") to 0,
            Triple("java/nio/file/Files", "deleteIfExists", "(Ljava/nio/file/Path;)Z") to 0,
            Triple("java/nio/file/Files", "size", "(Ljava/nio/file/Path;)J") to 0,
            Triple("java/nio/file/Files", "exists", "(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z") to 1,
            Triple("java/nio/file/Files", "notExists", "(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z") to 1,
            Triple("java/nio/file/Files", "isRegularFile", "(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z") to 1,
            Triple("java/nio/file/Files", "isDirectory", "(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z") to 1,
            Triple("java/nio/file/Files", "isReadable", "(Ljava/nio/file/Path;)Z") to 0,
            Triple("java/nio/file/Files", "isWritable", "(Ljava/nio/file/Path;)Z") to 0,
            Triple("java/nio/file/Files", "isExecutable", "(Ljava/nio/file/Path;)Z") to 0,
            Triple("java/nio/file/Files", "isSymbolicLink", "(Ljava/nio/file/Path;)Z") to 0,
            Triple("java/nio/file/Files", "readSymbolicLink", "(Ljava/nio/file/Path;)Ljava/nio/file/Path;") to 0,
            Triple("java/nio/file/Files", "isHidden", "(Ljava/nio/file/Path;)Z") to 0,
            Triple("java/nio/file/Files", "probeContentType", "(Ljava/nio/file/Path;)Ljava/lang/String;") to 0,
            Triple("java/nio/file/Files", "getFileStore", "(Ljava/nio/file/Path;)Ljava/nio/file/FileStore;") to 0,
            Triple(
                "java/nio/file/Files",
                "createFile",
                "(Ljava/nio/file/Path;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/file/Path;",
            ) to 1,
            Triple(
                "java/nio/file/Files",
                "createDirectory",
                "(Ljava/nio/file/Path;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/file/Path;",
            ) to 1,
            Triple(
                "java/nio/file/Files",
                "createDirectories",
                "(Ljava/nio/file/Path;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/file/Path;",
            ) to 1,
            Triple(
                "java/nio/channels/FileChannel",
                "open",
                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
            ) to 1,
            Triple(
                "java/nio/channels/AsynchronousFileChannel",
                "open",
                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/AsynchronousFileChannel;",
            ) to 1,
        )

    private data class StackDelta(
        val pops: Int,
        val pushes: Int,
    )

    fun extract(
        callee: MethodSignature,
        elements: List<CodeElement>,
        callIndex: Int,
    ): StaticHoleArgument {
        val isNet = isNetworkSink(callee)
        val isFs = !isNet && callee.owner in fsOwners
        val isExec =
            !isNet &&
                !isFs &&
                callee.owner == "java/lang/Runtime" &&
                callee.name == "exec" &&
                callee.descriptor == RUNTIME_EXEC_STRING_DESC
        if (!isNet && !isFs && !isExec) {
            return StaticHoleArgument.Unresolved
        }
        val jumpTargets = BytecodeLookupHelpers.collectJumpTargets(elements)
        val literal =
            when {
                isNet -> extractNetworkLiteral(callee, elements, callIndex, jumpTargets)
                isFs -> extractFsLiteral(callee, elements, callIndex, jumpTargets)
                else -> extractImmediateString(elements, callIndex, jumpTargets)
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
        jumpTargets: Set<Label>,
    ): String? =
        when {
            callee.owner == "java/net/Socket" && callee.name == "connect" -> {
                val trailingSlots = if (callee.descriptor == "(Ljava/net/SocketAddress;I)V") 1 else 0
                if (callee.descriptor == "(Ljava/net/SocketAddress;)V" || callee.descriptor == "(Ljava/net/SocketAddress;I)V") {
                    extractSocketConnectLiteral(elements, callIndex, jumpTargets, trailingSlots)
                } else {
                    null
                }
            }
            callee.owner == "java/net/ServerSocket" && callee.descriptor == "(I)V" ->
                extractImmediateInt(elements, callIndex, jumpTargets)?.takeIf { it in 0..MAX_PORT }?.let { ":$it" }
            callee.descriptor == INET_ADDR_CTOR_DESC ->
                extractHostPortBefore(elements, callIndex, jumpTargets)
            else -> null
        }

    private fun extractSocketConnectLiteral(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
        trailingSlots: Int,
    ): String? {
        val targetIdx = findArgumentProducer(elements, callIndex, jumpTargets, trailingSlots, ::isInetSocketAddressCtor)
        return targetIdx?.let { extractHostPortBefore(elements, it, jumpTargets) }
    }

    private fun isInetSocketAddressCtor(el: CodeElement): Boolean =
        el is InvokeInstruction &&
            el.owner().asInternalName() == "java/net/InetSocketAddress" &&
            el.name().stringValue() == "<init>" &&
            el.typeSymbol().descriptorString() == INET_ADDR_CTOR_DESC

    private fun extractFsLiteral(
        callee: MethodSignature,
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
    ): String? {
        val key = Triple(callee.owner, callee.name, callee.descriptor)
        return when {
            callee.owner == "java/io/RandomAccessFile" &&
                callee.name == "<init>" &&
                callee.descriptor == "(Ljava/lang/String;Ljava/lang/String;)V" ->
                extractRafPath(elements, callIndex, jumpTargets)
            callee.owner == "java/io/FileOutputStream" && callee.name == "<init>" && callee.descriptor == FILE_OUTPUT_APPEND_CTOR_DESC ->
                extractFileOutputStreamAppendPath(elements, callIndex, jumpTargets)
            callee.owner in directPathConstructors && callee.name == "<init>" && callee.descriptor == STRING_CTOR_DESC ->
                extractImmediateString(elements, callIndex, jumpTargets)
            callee.owner in directPathConstructors && callee.name == "<init>" -> null
            key in singlePathTrailingSlots ->
                extractPathOfLiteral(elements, callIndex, jumpTargets, singlePathTrailingSlots.getValue(key))
            else -> null
        }
    }

    private fun extractFileOutputStreamAppendPath(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
    ): String? {
        val prev = prevRealInstructions(elements, callIndex, 2, jumpTargets)
        val appendFlag = prev.getOrNull(0)?.let(::constInt)
        return if (prev.size >= 2 && (appendFlag == 0 || appendFlag == 1)) constString(prev[1]) else null
    }

    private fun extractRafPath(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
    ): String? {
        val prev = prevRealInstructions(elements, callIndex, 2, jumpTargets)
        val mode = prev.getOrNull(0)?.let(::constString)
        return if (prev.size >= 2 && mode in rafModes) constString(prev[1]) else null
    }

    private fun extractPathOfLiteral(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
        trailingSlots: Int,
    ): String? {
        val pathCallIdx = findArgumentProducer(elements, callIndex, jumpTargets, trailingSlots, ::isPathOfOrPathsGet)
        return pathCallIdx?.let { extractSinglePathVarargsArg(elements, it, jumpTargets) }
    }

    /**
     * Walks backward tracking exact stack-slot position [trailingSlots] below the top of the operand stack
     * so an earlier `Path.of(...)` or `new InetSocketAddress(...)` feeding a different outer argument can
     * never be misattributed to a dynamic inner call.
     */
    private fun findArgumentProducer(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
        trailingSlots: Int,
        isTargetProducer: (CodeElement) -> Boolean,
    ): Int? {
        var cursor = trailingSlots
        var inspected = 0
        var idx = callIndex - 1
        var found: Int? = null
        var stopped = false
        while (!stopped && found == null && idx >= 0 && inspected < MAX_LOOKBACK) {
            val el = elements[idx]
            val nextCursor = stepBackwardCursor(el, cursor, jumpTargets, isTargetProducer)
            when {
                nextCursor == MATCH_FOUND -> found = idx
                nextCursor == STOP_SEARCH -> stopped = true
                el is PseudoInstruction -> Unit
                else -> {
                    cursor = nextCursor
                    inspected++
                }
            }
            idx--
        }
        return found
    }

    private fun stepBackwardCursor(
        el: CodeElement,
        cursor: Int,
        jumpTargets: Set<Label>,
        isTargetProducer: (CodeElement) -> Boolean,
    ): Int =
        when {
            el is PseudoInstruction -> if (el is LabelTarget && el.label() in jumpTargets) STOP_SEARCH else cursor
            isTargetProducer(el) -> if (cursor == 0) MATCH_FOUND else STOP_SEARCH
            shouldStopBackward(el, jumpTargets, stopOnInvoke = true) -> STOP_SEARCH
            else -> {
                val delta = valueStackDelta(el)
                if (delta == null || cursor < delta.pushes) STOP_SEARCH else cursor - delta.pushes + delta.pops
            }
        }

    private fun valueStackDelta(el: CodeElement): StackDelta? =
        when (el) {
            is ConstantInstruction -> StackDelta(0, el.typeKind().slotSize())
            is LoadInstruction -> StackDelta(0, el.typeKind().slotSize())
            is FieldInstruction ->
                if (el.opcode() == Opcode.GETSTATIC) {
                    StackDelta(0, descriptorSlotSize(el.typeSymbol().descriptorString()))
                } else {
                    null
                }
            is NewReferenceArrayInstruction,
            is NewPrimitiveArrayInstruction,
            -> StackDelta(1, 1)
            is NewObjectInstruction -> StackDelta(0, 1)
            is TypeCheckInstruction -> StackDelta(1, 1)
            is StackInstruction ->
                when (el.opcode()) {
                    Opcode.DUP -> StackDelta(1, 2)
                    Opcode.DUP2 -> StackDelta(2, DUP2_PUSH_SLOTS)
                    else -> null
                }
            else -> null
        }

    private fun descriptorSlotSize(desc: String): Int = if (desc == "J" || desc == "D") 2 else 1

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
        jumpTargets: Set<Label>,
    ): String? {
        val prev = prevRealInstructions(elements, pathCallIndex, PATH_OF_LOOKBACK_COUNT, jumpTargets)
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
        jumpTargets: Set<Label>,
    ): String? {
        val prev = prevRealInstructions(elements, callIndex, 2, jumpTargets)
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
        jumpTargets: Set<Label>,
    ): String? = prevRealInstructions(elements, callIndex, 1, jumpTargets).firstOrNull()?.let(::constString)

    private fun extractImmediateInt(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
    ): Int? = prevRealInstructions(elements, callIndex, 1, jumpTargets).firstOrNull()?.let(::constInt)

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
        jumpTargets: Set<Label>,
    ): List<CodeElement> {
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
        when (el) {
            is LabelTarget -> el.label() in jumpTargets
            is BranchInstruction,
            is TableSwitchInstruction,
            is LookupSwitchInstruction,
            is StoreInstruction,
            is ReturnInstruction,
            is ThrowInstruction,
            is InvokeDynamicInstruction,
            -> true
            is StackInstruction -> el.opcode() == Opcode.POP || el.opcode() == Opcode.POP2
            is FieldInstruction -> el.opcode().name.startsWith("PUT")
            is InvokeInstruction -> stopOnInvoke
            else -> false
        }

    private const val DUP2_PUSH_SLOTS = 4
    private const val MATCH_FOUND = -1
    private const val STOP_SEARCH = -2
}
