package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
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

    private const val LOOKUP_OWNER = "java/lang/invoke/MethodHandles\$Lookup"
    private val lookupMemberEscapeMethods: Set<String> =
        setOf("findStatic", "findVirtual", "findConstructor", "findSpecial", "unreflect")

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
        val invoke = elements[callIndex] as? InvokeInstruction
        val isVarargsOpenOption = invoke?.typeSymbol()?.descriptorString()?.contains("[Ljava/nio/file/OpenOption;") == true
        val jumpTargets = collectJumpTargets(elements)
        var sawWriteOption = false
        var sawReadOption = false
        var inspected = 0
        var i = callIndex - 1
        while (i >= 0 && inspected < OPEN_OPTION_LOOKBACK) {
            val step = classifyOpenOptionStep(elements, i, jumpTargets, isVarargsOpenOption)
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

    private enum class OpenOptionStep { STOP, SKIP, IGNORE, READ, WRITE }

    private fun classifyOpenOptionStep(
        elements: List<CodeElement>,
        index: Int,
        jumpTargets: Set<Label>,
        isVarargsOpenOption: Boolean,
    ): OpenOptionStep {
        val el = elements[index]
        return when {
            el is LabelTarget -> if (el.label() in jumpTargets) OpenOptionStep.STOP else OpenOptionStep.SKIP
            el is PseudoInstruction -> OpenOptionStep.SKIP
            isStatementBoundary(el) || isConfigurableChannelInvoke(el) -> OpenOptionStep.STOP
            isVarargsOpenOption && el is ArrayStoreInstruction ->
                if (isPrecededByReadOpenOption(elements, index)) OpenOptionStep.IGNORE else OpenOptionStep.WRITE
            el is FieldInstruction && el.owner().asInternalName() == OPEN_OPTION_OWNER ->
                if (el.name().stringValue() == "READ") OpenOptionStep.READ else OpenOptionStep.WRITE
            else -> OpenOptionStep.IGNORE
        }
    }

    private const val OPEN_OPTION_OWNER = "java/nio/file/StandardOpenOption"

    private fun collectJumpTargets(elements: List<CodeElement>): Set<Label> {
        val targets = HashSet<Label>()
        elements.forEach { el -> addJumpTargets(el, targets) }
        return targets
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

    private fun isConfigurableChannelInvoke(el: CodeElement): Boolean {
        val invoke = el as? InvokeInstruction ?: return false
        val sig = MethodSignature(invoke.owner().asInternalName(), invoke.name().stringValue(), invoke.typeSymbol().descriptorString())
        return SinkCatalog.isConfigurableOpenChannel(sig)
    }

    private fun isPrecededByReadOpenOption(
        elements: List<CodeElement>,
        arrayStoreIndex: Int,
    ): Boolean {
        val prev =
            (arrayStoreIndex - 1 downTo 0)
                .asSequence()
                .map { elements[it] }
                .firstOrNull { it !is PseudoInstruction }
        return prev is FieldInstruction &&
            prev.owner().asInternalName() == OPEN_OPTION_OWNER &&
            prev.name().stringValue() == "READ"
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

    private val jbossLoggingCompanionSuffixes = listOf("_\$logger", "_\$bundle")

    sealed interface EscapeCallOutcome {
        data class InstantiateTarget(
            val internalName: String,
        ) : EscapeCallOutcome

        data class BuiltinFfi(
            val model: JniLibraryCatalog.BuiltinFfiModel,
        ) : EscapeCallOutcome

        data class UnboundEscape(
            val type: RtaCallGraphEngine.EscapeType,
            val detail: String,
            val waiverKind: io.mazewall.sbob.schema.EscapeKind?,
        ) : EscapeCallOutcome
    }

    fun findJbossLoggingCompanions(
        internalName: String,
        hierarchy: HierarchyIndex,
    ): List<String> =
        jbossLoggingCompanionSuffixes
            .map { "$internalName$it" }
            .filter { companion ->
                val model = hierarchy.modelOf(companion)
                model != null && model.interfaces().any { it.asInternalName() == internalName }
            }

    fun classifyMethodHandleEscape(
        caller: MethodSignature,
        target: MethodSignature,
    ): EscapeCallOutcome? =
        when {
            caller.owner.startsWith("io/mazewall/sbob/spring/") -> null
            target.owner == "java/lang/Class" && target.name == "forName" ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "MethodHandle/method-reference Class.forName in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            target.owner == "org/springframework/util/ClassUtils" &&
                target.name in springClassUtilsLookupMethods &&
                target.name != "isPresent" ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "MethodHandle/method-reference ClassUtils.${target.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            target.owner == LOOKUP_OWNER && (target.name == "findClass" || target.name in lookupMemberEscapeMethods) ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "MethodHandle/method-reference MethodHandles.Lookup.${target.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            isDefineClassCall(target) ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_DEFINE_CLASS,
                    "Dynamic defineClass via $target",
                    null,
                )
            isUnsafeJacksonCall(target) ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING,
                    "Unsafe Jackson default typing via $target",
                    null,
                )
            target.owner == "java/lang/foreign/Linker" && target.name == "downcallHandle" ->
                classifyFfiDowncall(caller)
            else -> null
        }

    fun classifyEscapeCallSite(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
    ): EscapeCallOutcome? =
        when {
            caller.owner.startsWith("io/mazewall/sbob/spring/") -> null
            callee.owner == "java/lang/Class" && callee.name == "forName" ->
                classifyClassForName(caller, elements, index, callee)
            callee.owner == "org/springframework/util/ClassUtils" && callee.name in springClassUtilsLookupMethods ->
                classifySpringClassUtils(caller, elements, index, callee, hierarchy)
            callee.owner == LOOKUP_OWNER && callee.name == "findClass" ->
                classifyLookupFindClass(caller, elements, index)
            callee.owner == LOOKUP_OWNER && callee.name in lookupMemberEscapeMethods ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "Dynamic MethodHandles.Lookup.${callee.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            isDefineClassCall(callee) ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_DEFINE_CLASS,
                    "Dynamic defineClass via $callee",
                    null,
                )
            isUnsafeJacksonCall(callee) ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING,
                    "Unsafe Jackson default typing via $callee",
                    null,
                )
            callee.owner == "java/lang/foreign/Linker" && callee.name == "downcallHandle" ->
                classifyFfiDowncall(caller)
            else -> null
        }

    private fun classifyLookupFindClass(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
    ): EscapeCallOutcome {
        val constantTarget = findImmediateConstantString(elements, index)
        return if (constantTarget != null) {
            EscapeCallOutcome.InstantiateTarget(constantTarget.replace('.', '/'))
        } else {
            EscapeCallOutcome.UnboundEscape(
                RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                "Non-constant MethodHandles.Lookup.findClass in $caller",
                io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
            )
        }
    }

    private fun classifyClassForName(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
    ): EscapeCallOutcome {
        val constantTarget = resolveForNameConstant(callee.descriptor, elements, index)
        return if (constantTarget != null) {
            EscapeCallOutcome.InstantiateTarget(constantTarget.replace('.', '/'))
        } else {
            EscapeCallOutcome.UnboundEscape(
                RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                "Non-constant Class.forName in $caller",
                io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
            )
        }
    }

    private fun classifySpringClassUtils(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
    ): EscapeCallOutcome? {
        val constantTarget = findConstantClassNameInArgs(elements, index)
        return when {
            constantTarget != null -> {
                val internalName = constantTarget.replace('.', '/')
                if (callee.name != "isPresent" || hierarchy.modelOf(internalName) != null) {
                    EscapeCallOutcome.InstantiateTarget(internalName)
                } else {
                    null
                }
            }
            callee.name != "isPresent" ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "Non-constant ClassUtils.${callee.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            else -> null
        }
    }

    private fun classifyFfiDowncall(caller: MethodSignature): EscapeCallOutcome {
        val builtin = JniLibraryCatalog.findBuiltinFfi(caller.toString())
        return if (builtin != null) {
            EscapeCallOutcome.BuiltinFfi(builtin)
        } else {
            EscapeCallOutcome.UnboundEscape(
                RtaCallGraphEngine.EscapeType.FFI_DOWNCALL,
                "Foreign linker downcallHandle in $caller",
                io.mazewall.sbob.schema.EscapeKind.FFI_DOWNCALL,
            )
        }
    }

    fun findSuperinterfacesWithCode(
        internalName: String,
        hierarchy: HierarchyIndex,
    ): List<String> =
        hierarchy
            .supertypesPlusSelf(internalName)
            .filter { ancestor ->
                if (ancestor == internalName) {
                    false
                } else {
                    val model = hierarchy.modelOf(ancestor)
                    model != null &&
                        (model.flags().flagsMask() and java.lang.classfile.ClassFile.ACC_INTERFACE) != 0 &&
                        model.methods().any { it.code().isPresent }
                }
            }
}
