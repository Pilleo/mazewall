package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.constant.ClassDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object BytecodeLookupHelpers {
    private const val CLASS_NAME_LOOKBACK = 8

    private val isolatedTcbPrefixes = listOf(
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

    private const val LOOKUP_OWNER = "java/lang/invoke/MethodHandles\$Lookup"
    private val lookupMemberEscapeMethods: Set<String> =
        setOf(
            "findStatic",
            "findVirtual",
            "findConstructor",
            "findSpecial",
            "bind",
            "unreflect",
            "unreflectSpecial",
            "unreflectConstructor",
        )

    fun isIsolatedTcbOrBuildTool(
        owner: String,
        buildToolPrefixes: Set<String> = emptySet(),
    ): Boolean =
        isolatedTcbPrefixes.any { owner.startsWith(it) } ||
            buildToolPrefixes.any { prefix ->
                owner == prefix || owner.startsWith("$prefix\$") || (prefix.endsWith('/') && owner.startsWith(prefix))
            }

    fun prevRealInstruction(
        elements: List<CodeElement>,
        beforeIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
    ): CodeElement? = BytecodeLookupShared.prevRealInstruction(elements, beforeIndex, jumpTargets)

    fun findImmediateConstantString(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val prev = prevRealInstruction(elements, callIndex) as? ConstantInstruction
        val rawValue: Any? = prev?.constantValue()
        return rawValue as? String
    }

    private fun linearInstructionsBefore(
        elements: List<CodeElement>,
        callIndex: Int,
        limit: Int,
        reflectiveLookupWrappers: List<io.mazewall.sbob.core.ReflectiveLookupWrapper> = emptyList(),
    ): List<CodeElement> {
        val jumpTargets = collectJumpTargets(elements)
        val out = ArrayList<CodeElement>(limit)
        var idx = callIndex - 1
        while (idx >= 0 && out.size < limit) {
            val el = elements[idx]
            val boundary = el !is PseudoInstruction && isStatementBoundary(el, reflectiveLookupWrappers)
            if ((el is LabelTarget && el.label() in jumpTargets) || boundary) {
                break
            }
            if (el !is PseudoInstruction) {
                out.add(el)
            }
            idx--
        }
        return out
    }

    fun findConstantClassNameInArgs(
        elements: List<CodeElement>,
        callIndex: Int,
        reflectiveLookupWrappers: List<io.mazewall.sbob.core.ReflectiveLookupWrapper> = emptyList(),
    ): String? =
        linearInstructionsBefore(elements, callIndex, CLASS_NAME_LOOKBACK, reflectiveLookupWrappers)
            .filterIsInstance<ConstantInstruction>()
            .mapNotNull { el ->
                val rawValue: Any? = el.constantValue()
                (rawValue as? String)?.takeIf(::isPlausibleBinaryClassName)
            }.singleOrNull()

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
    ): Set<JvmEffect> = BytecodeLookupShared.classifyRandomAccessFileMode(elements, callIndex)

    fun classifyChannelOpenEffects(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Set<JvmEffect> =
        BytecodeLookupShared.classifyChannelOpenEffects(
            elements = elements,
            callIndex = callIndex,
            isStatementBoundary = { el -> isStatementBoundary(el, emptyList()) },
            isConfigurableChannelInvoke = ::isConfigurableChannelInvoke,
        )

    fun collectJumpTargets(elements: List<CodeElement>): Set<Label> = BytecodeLookupShared.collectJumpTargets(elements)

    private fun isConfigurableChannelInvoke(el: CodeElement): Boolean {
        val invoke = el as? InvokeInstruction ?: return false
        val sig = MethodSignature(invoke.owner().asInternalName(), invoke.name().stringValue(), invoke.typeSymbol().descriptorString())
        return SinkCatalog.isConfigurableOpenChannel(sig)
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

    fun isDefineClassCall(
        callee: MethodSignature,
        hierarchy: HierarchyIndex? = null,
    ): Boolean =
        (
            callee.name == "defineClass" &&
                (
                    callee.owner == "java/lang/ClassLoader" ||
                        (hierarchy != null && "java/lang/ClassLoader" in hierarchy.supertypesPlusSelf(callee.owner))
                )
        ) ||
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

    fun descriptorToInternal(desc: String): String = BytecodeLookupShared.descriptorToInternal(desc)

    private fun isStatementBoundary(
        el: CodeElement,
        reflectiveLookupWrappers: List<io.mazewall.sbob.core.ReflectiveLookupWrapper>,
    ): Boolean = BytecodeLookupShared.isBaseStatementBoundary(el) || isLookupInvoke(el, reflectiveLookupWrappers)

    private fun isLookupInvoke(
        el: CodeElement,
        reflectiveLookupWrappers: List<io.mazewall.sbob.core.ReflectiveLookupWrapper>,
    ): Boolean {
        if (el !is InvokeInstruction) {
            return false
        }
        val owner = el.owner().asInternalName()
        val name = el.name().stringValue()
        return (owner == "java/lang/Class" && name == "forName") ||
            reflectiveLookupWrappers.any { it.ownerInternal == owner && name in it.lookupMethods }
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
            val targetsJdkSinkClass: Boolean = false,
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
        reflectiveLookupWrappers: List<io.mazewall.sbob.core.ReflectiveLookupWrapper> = emptyList(),
        hierarchy: HierarchyIndex? = null,
        disableBuiltinSuppressions: Boolean = false,
    ): EscapeCallOutcome? {
        val wrapper = reflectiveLookupWrappers.firstOrNull { it.ownerInternal == target.owner && target.name in it.lookupMethods }
        return when {
            target.owner == "java/lang/Class" && target.name == "forName" ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "MethodHandle/method-reference Class.forName in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            wrapper != null && target.name !in wrapper.presenceCheckMethods ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "MethodHandle/method-reference ${target.owner}.${target.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            target.owner == LOOKUP_OWNER && target.name == "findClass" ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "MethodHandle/method-reference MethodHandles.Lookup.findClass in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            target.owner == LOOKUP_OWNER && target.name in lookupMemberEscapeMethods ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP,
                    "MethodHandle/method-reference MethodHandles.Lookup.${target.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            else -> EscapeCallClassifier.classifyUnboundOrFfiEscape(caller, target, hierarchy, disableBuiltinSuppressions)
        }
    }

    fun classifyEscapeCallSite(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
        exemptReflectiveBootstrapOwners: Set<String> = emptySet(),
        reflectiveLookupWrappers: List<io.mazewall.sbob.core.ReflectiveLookupWrapper> = emptyList(),
        disableBuiltinSuppressions: Boolean = false,
    ): EscapeCallOutcome? {
        if (callee.owner == "java/lang/Class" &&
            callee.name == "forName" &&
            isExemptReflectiveBootstrapOwner(caller.owner, exemptReflectiveBootstrapOwners)
        ) {
            return null
        }
        val wrapper = reflectiveLookupWrappers.firstOrNull { it.ownerInternal == callee.owner && callee.name in it.lookupMethods }
        return when {
            callee.owner == "java/lang/Class" && callee.name == "forName" ->
                classifyClassForName(caller, elements, index, callee)
            wrapper != null ->
                classifyReflectiveWrapper(caller, elements, index, callee, wrapper, hierarchy)
            callee.owner == LOOKUP_OWNER && callee.name == "findClass" ->
                classifyLookupFindClass(caller, elements, index)
            callee.owner == LOOKUP_OWNER && callee.name in lookupMemberEscapeMethods ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP,
                    "Dynamic MethodHandles.Lookup.${callee.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                    targetsJdkSinkClass = referencesJdkSinkClassConstant(elements, index),
                )
            else -> EscapeCallClassifier.classifyUnboundOrFfiEscape(caller, callee, hierarchy, disableBuiltinSuppressions)
        }
    }

    private object EscapeCallClassifier {
        fun classifyUnboundOrFfiEscape(
            caller: MethodSignature,
            callee: MethodSignature,
            hierarchy: HierarchyIndex?,
            disableBuiltinSuppressions: Boolean,
        ): EscapeCallOutcome? =
            when {
                isDefineClassCall(callee, hierarchy) ->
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
                    classifyFfiDowncall(caller, disableBuiltinSuppressions)
                else -> null
            }

        private fun classifyFfiDowncall(
            caller: MethodSignature,
            disableBuiltinSuppressions: Boolean,
        ): EscapeCallOutcome {
            val builtin = if (disableBuiltinSuppressions) null else JniLibraryCatalog.findBuiltinFfi(caller.toString())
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
    }

    private fun isExemptReflectiveBootstrapOwner(
        owner: String,
        exemptOwners: Set<String>,
    ): Boolean = exemptOwners.any { owner == it || owner.startsWith("$it\$") }

    private fun referencesJdkSinkClassConstant(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Boolean =
        linearInstructionsBefore(elements, callIndex, CLASS_NAME_LOOKBACK)
            .filterIsInstance<ConstantInstruction>()
            .any { el ->
                val classDesc = el.constantValue() as? ClassDesc
                classDesc != null &&
                    !classDesc.isPrimitive &&
                    descriptorToInternal(classDesc.descriptorString()) in SinkCatalog.knownSinkOwners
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

    private fun classifyReflectiveWrapper(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
        wrapper: io.mazewall.sbob.core.ReflectiveLookupWrapper,
        hierarchy: HierarchyIndex,
    ): EscapeCallOutcome? {
        val constantTarget = findConstantClassNameInArgs(elements, index, listOf(wrapper))
        val isPresenceCheck = callee.name in wrapper.presenceCheckMethods
        return when {
            constantTarget != null -> {
                val internalName = constantTarget.replace('.', '/')
                if (!isPresenceCheck || hierarchy.modelOf(internalName) != null) {
                    EscapeCallOutcome.InstantiateTarget(internalName)
                } else {
                    null
                }
            }
            !isPresenceCheck ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                    "Non-constant ${callee.owner}.${callee.name} in $caller",
                    io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                )
            else -> null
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
