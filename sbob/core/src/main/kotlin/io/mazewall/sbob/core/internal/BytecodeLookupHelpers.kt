package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.Opcode
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object BytecodeLookupHelpers {
    private const val CLASS_NAME_LOOKBACK = 8
    private const val OPEN_OPTION_LOOKBACK = 20

    private val isolatedTcbAndBuildToolPrefixes = listOf(
        "io/mazewall/platform/",
        "io/mazewall/enforcer/",
        "io/mazewall/sbob/agent/",
        "io/mazewall/sbob/runtime/",
        "io/mazewall/sbob/core/",
    )

    val bootstrapHiddenHostOwners: Set<String> = setOf(
        "java/lang/invoke/LambdaMetafactory",
        "java/lang/invoke/StringConcatFactory",
        "java/lang/invoke/SwitchBootstraps",
    )

    val springClassUtilsLookupMethods: Set<String> = setOf(
        "forName",
        "isPresent",
        "resolveClassName",
    )

    fun isIsolatedTcbOrBuildTool(owner: String): Boolean =
        isolatedTcbAndBuildToolPrefixes.any { owner.startsWith(it) } ||
            owner == "org/springframework/boot/SpringApplicationAotProcessor" ||
            owner.startsWith("org/springframework/boot/SpringApplicationAotProcessor\$") ||
            owner == "org/springframework/context/aot/AbstractAotProcessor" ||
            owner.startsWith("org/springframework/context/aot/AbstractAotProcessor\$")

    fun findImmediateConstantString(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val prev =
            elements
                .subList(0, callIndex)
                .asReversed()
                .firstOrNull { it !is PseudoInstruction }
                as? ConstantInstruction
        val rawValue: Any? = prev?.constantValue()
        return rawValue as? String
    }

    fun findConstantClassNameInArgs(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val matches =
            elements
                .subList(0, callIndex)
                .asReversed()
                .asSequence()
                .filter { it !is PseudoInstruction }
                .take(CLASS_NAME_LOOKBACK)
                .takeWhile { !isStatementBoundary(it) }
                .filterIsInstance<ConstantInstruction>()
                .mapNotNull { el ->
                    val rawValue: Any? = el.constantValue()
                    (rawValue as? String)?.takeIf(::isPlausibleBinaryClassName)
                }.toList()
        return matches.singleOrNull()
    }

    fun walkSupertypesForSink(
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
    ): Set<JvmEffect> {
        val seen = HashSet<String>()
        val pending = ArrayDeque(hierarchy.directSupertypes(callee.owner))
        while (pending.isNotEmpty()) {
            val cls = pending.removeFirst()
            if (!seen.add(cls)) {
                continue
            }
            val fx = SinkCatalog.effectsForExactCall(MethodSignature(cls, callee.name, callee.descriptor))
            if (fx.isNotEmpty()) {
                return fx
            }
            pending.addAll(hierarchy.directSupertypes(cls))
        }
        return emptySet()
    }

    /** `RandomAccessFile(path, mode)`: a constant `"r"` mode is read-only; anything else may write. */
    fun classifyRandomAccessFileMode(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Set<JvmEffect> {
        val modeArg =
            (callIndex - 1 downTo 0)
                .asSequence()
                .map { elements[it] }
                .firstOrNull { it !is PseudoInstruction }
        val mode: Any? = (modeArg as? ConstantInstruction)?.constantValue()
        return if (mode == "r") {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    fun classifyChannelOpenEffects(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Set<JvmEffect> {
        val windowStart = maxOf(0, callIndex - OPEN_OPTION_LOOKBACK)
        var sawWriteOption = false
        var sawReadOption = false
        for (i in windowStart until callIndex) {
            val el = elements[i]
            if (el is FieldInstruction && el.owner().asInternalName() == "java/nio/file/StandardOpenOption") {
                if (el.name().stringValue() == "READ") {
                    sawReadOption = true
                } else {
                    sawWriteOption = true
                }
            }
        }
        return if (sawReadOption && !sawWriteOption) {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    fun resolveForNameConstant(
        calleeDescriptor: String,
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? =
        when (calleeDescriptor) {
            "(Ljava/lang/String;)Ljava/lang/Class;" -> findImmediateConstantString(elements, callIndex)
            "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;",
            "(Ljava/lang/Module;Ljava/lang/String;)Ljava/lang/Class;",
            -> findConstantClassNameInArgs(elements, callIndex)
            else -> null
        }

    fun isDefineClassCall(callee: MethodSignature): Boolean =
        (callee.owner == "java/lang/ClassLoader" && callee.name == "defineClass") ||
            (
                callee.owner == "java/lang/invoke/MethodHandles\$Lookup" &&
                    (
                        callee.name == "defineClass" ||
                            callee.name == "defineHiddenClass" ||
                            callee.name == "defineHiddenClassWithClassData"
                    )
            )

    fun isUnsafeJacksonCall(callee: MethodSignature): Boolean =
        (callee.name == "enableDefaultTyping" || callee.name == "activateDefaultTyping") &&
            (
                callee.owner.startsWith("com/fasterxml/jackson/databind/") ||
                    callee.owner.startsWith("tools/jackson/databind/")
            )

    fun descriptorToInternal(desc: String): String {
        return if (desc.startsWith('L') && desc.endsWith(';')) desc.substring(1, desc.length - 1) else desc
    }

    private fun isStatementBoundary(el: CodeElement): Boolean =
        el is BranchInstruction ||
            el is TableSwitchInstruction ||
            el is LookupSwitchInstruction ||
            el is ThrowInstruction ||
            el is ReturnInstruction ||
            el is StoreInstruction ||
            (el is StackInstruction && (el.opcode() == Opcode.POP || el.opcode() == Opcode.POP2)) ||
            (el is FieldInstruction && el.opcode().name.startsWith("PUT")) ||
            isTerminatingOrLookupInvoke(el)

    private fun isTerminatingOrLookupInvoke(el: CodeElement): Boolean {
        if (el !is InvokeInstruction) {
            return false
        }
        if (el.typeSymbol().returnType().descriptorString() == "V") {
            return true
        }
        val owner = el.owner().asInternalName()
        val name = el.name().stringValue()
        return (owner == "java/lang/Class" && name == "forName") ||
            (owner == "org/springframework/util/ClassUtils" && name in springClassUtilsLookupMethods)
    }

    private fun isPlausibleBinaryClassName(raw: String): Boolean =
        raw.isNotEmpty() &&
            !raw.startsWith('.') &&
            !raw.endsWith('.') &&
            raw.all { ch -> ch == '.' || ch == '$' || ch == '_' || ch.isLetterOrDigit() }
}
