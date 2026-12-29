package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.LibraryJarOrigin
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.ReflectiveLookupWrapper
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object BytecodeLookupHelpers {
    private const val CLASS_LOADER_OWNER = "java/lang/ClassLoader"
    private const val SPEL_STANDARD_CONTEXT = "org/springframework/expression/spel/support/StandardEvaluationContext"
    private const val SCRIPT_ENGINE = "javax/script/ScriptEngine"
    private const val JNDI_CONTEXT = "javax/naming/Context"
    private const val JNDI_INITIAL_CONTEXT = "javax/naming/InitialContext"

    private val isolatedTcbPrefixes =
        listOf("io/mazewall/platform/", "io/mazewall/enforcer/", "io/mazewall/ffi/") +
            listOf("io/mazewall/sbob/agent/", "io/mazewall/sbob/runtime/", "io/mazewall/sbob/core/")

    val bootstrapHiddenHostOwners: Set<String> =
        setOf("java/lang/invoke/LambdaMetafactory", "java/lang/invoke/StringConcatFactory", "java/lang/runtime/SwitchBootstraps")

    private const val LOOKUP_OWNER = "java/lang/invoke/MethodHandles\$Lookup"
    private val lookupRefClassMethods = setOf("findStatic", "findVirtual", "findConstructor", "findSpecial")
    private val lookupMemberEscapeMethods: Set<String> =
        lookupRefClassMethods + setOf("bind", "unreflect", "unreflectSpecial", "unreflectConstructor")
    private val classLoaderLookupMethods = setOf("loadClass", "findClass", "findSystemClass")
    private val stage4RefClassEscapeOwners =
        setOf(CLASS_LOADER_OWNER, "sun/misc/Unsafe", "jdk/internal/misc/Unsafe", SCRIPT_ENGINE, JNDI_CONTEXT, SPEL_STANDARD_CONTEXT)
    private val unsafeJacksonMethods =
        setOf(
            "enableDefaultTyping",
            "enableDefaultTypingAsProperty",
            "activateDefaultTyping",
            "activateDefaultTypingAsProperty",
            "setDefaultTyping",
        )
    private val configGatedLogbackJndiHandlers =
        setOf(
            "ch/qos/logback/core/model/processor/InsertFromJNDIModelHandler",
            "ch/qos/logback/classic/selector/ContextJNDISelector",
        )

    fun isIsolatedTcbOrBuildTool(
        owner: String,
        buildToolPrefixes: Set<String> = emptySet(),
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
        libraryOriginsByJar: Map<String, LibraryJarOrigin> = emptyMap(),
    ): Boolean {
        val corroborated =
            isolatedTcbPrefixes.any { owner.startsWith(it) } &&
                EscapeCallClassifier.matchesCorroboratedGroup(owner, "io.mazewall", appClasses, classToLibraryJar, libraryOriginsByJar)
        return corroborated ||
            (
                owner !in appClasses &&
                    buildToolPrefixes.any { prefix ->
                        owner == prefix || owner.startsWith("$prefix\$") || (prefix.endsWith('/') && owner.startsWith(prefix))
                    }
            )
    }

    /**
     * Config-gated Logback JNDI handlers loaded unconditionally by `DefaultProcessor` even when
     * `logback.xml` contains no `<insertFromJNDI>`. `LoggingConfigAnalyzer` fails closed whenever
     * any JNDI tag/class is configured, while `allowClass` still allows classloading so `JNDIUtil`
     * stays unreachable and runtime-poisoned.
     */
    fun isConfigGatedLogbackJndiHandler(
        owner: String,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
        libraryOriginsByJar: Map<String, LibraryJarOrigin> = emptyMap(),
    ): Boolean =
        owner in configGatedLogbackJndiHandlers &&
            EscapeCallClassifier.matchesCorroboratedGroup(owner, "ch.qos.logback", appClasses, classToLibraryJar, libraryOriginsByJar)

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

    internal fun findArgProducerIndex(
        elements: List<CodeElement>,
        callIndex: Int,
        paramIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
    ): Int? = BytecodeLookupShared.findArgProducerIndex(elements, callIndex, paramIndex, jumpTargets)

    internal fun findArgConstantValue(
        elements: List<CodeElement>,
        callIndex: Int,
        paramIndex: Int,
        jumpTargets: Set<Label> = collectJumpTargets(elements),
    ): Any? = BytecodeLookupShared.findArgConstantValue(elements, callIndex, paramIndex, jumpTargets)

    fun findConstantClassNameInArgs(
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? {
        val invoke = elements.getOrNull(callIndex) as? InvokeInstruction ?: return null
        val params = invoke.typeSymbol().parameterList()
        val strIdx = params.indexOfFirst { it.descriptorString() == "Ljava/lang/String;" }
        if (strIdx < 0 || params.count { it.descriptorString() == "Ljava/lang/String;" } != 1) {
            return null
        }
        return (findArgConstantValue(elements, callIndex, strIdx) as? String)?.takeIf(::isPlausibleBinaryClassName)
    }

    fun walkSupertypesForSink(
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
        sinkCatalog: SinkCatalogTable = hierarchy.sinkCatalog,
    ): Set<JvmEffect> {
        val seen = HashSet<String>()
        val pending = ArrayDeque(hierarchy.directSupertypes(callee.owner))
        val accumulated = sortedSetOf<JvmEffect>()
        while (pending.isNotEmpty()) {
            val cls = pending.removeFirst()
            if (!seen.add(cls)) {
                continue
            }
            val fx = sinkCatalog.effectsForExactCall(MethodSignature(cls, callee.name, callee.descriptor))
            if (fx.isNotEmpty()) {
                accumulated.addAll(fx)
            }
            pending.addAll(hierarchy.directSupertypes(cls))
        }
        return accumulated
    }

    /** `RandomAccessFile(path, mode)`: a constant `"r"` mode is read-only; anything else may write. */
    fun classifyRandomAccessFileMode(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Set<JvmEffect> = BytecodeLookupShared.classifyRandomAccessFileMode(elements, callIndex)

    fun classifyChannelOpenEffects(
        elements: List<CodeElement>,
        callIndex: Int,
        sinkCatalog: SinkCatalogTable = SinkCatalog.DEFAULT,
    ): Set<JvmEffect> =
        BytecodeLookupShared.classifyChannelOpenEffects(
            elements = elements,
            callIndex = callIndex,
            isStatementBoundary = { el -> BytecodeLookupShared.isBaseStatementBoundary(el) },
            isConfigurableChannelInvoke = { el -> isConfigurableChannelInvoke(el, sinkCatalog) },
        )

    fun collectJumpTargets(elements: List<CodeElement>): Set<Label> = BytecodeLookupShared.collectJumpTargets(elements)

    private fun isConfigurableChannelInvoke(
        el: CodeElement,
        sinkCatalog: SinkCatalogTable,
    ): Boolean {
        val invoke = el as? InvokeInstruction ?: return false
        val sig = MethodSignature(invoke.owner().asInternalName(), invoke.name().stringValue(), invoke.typeSymbol().descriptorString())
        return sinkCatalog.isConfigurableOpenChannel(sig)
    }

    fun resolveForNameConstant(
        calleeDescriptor: String,
        elements: List<CodeElement>,
        callIndex: Int,
    ): String? =
        when (calleeDescriptor) {
            "(Ljava/lang/String;)Ljava/lang/Class;",
            "(Ljava/lang/Module;Ljava/lang/String;)Ljava/lang/Class;",
            -> findImmediateConstantString(elements, callIndex)
            "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;" ->
                (findArgConstantValue(elements, callIndex, paramIndex = 0) as? String)?.takeIf(::isPlausibleBinaryClassName)
            else -> null
        }

    fun isDefineClassCall(
        callee: MethodSignature,
        hierarchy: HierarchyIndex? = null,
    ): Boolean {
        val classLoaderDefine =
            callee.name == "defineClass" &&
                (
                    callee.owner == CLASS_LOADER_OWNER ||
                        (hierarchy != null && CLASS_LOADER_OWNER in hierarchy.supertypesPlusSelf(callee.owner))
                )
        val lookupDefine =
            callee.owner == LOOKUP_OWNER &&
                (callee.name == "defineClass" || callee.name == "defineHiddenClass" || callee.name == "defineHiddenClassWithClassData")
        val unsafeDefine =
            callee.name == "defineAnonymousClass" &&
                (callee.owner == "sun/misc/Unsafe" || callee.owner == "jdk/internal/misc/Unsafe")
        return classLoaderDefine || lookupDefine || unsafeDefine
    }

    fun isUnsafeJacksonCall(
        callee: MethodSignature,
        hierarchy: HierarchyIndex? = null,
        requirePresentTarget: Boolean = false,
    ): Boolean {
        val absentTarget = requirePresentTarget && hierarchy != null && hierarchy.modelOf(callee.owner) == null
        if (callee.name !in unsafeJacksonMethods || absentTarget) return false
        val candidates = hierarchy?.supertypesPlusSelf(callee.owner) ?: setOf(callee.owner)
        return candidates.any { owner ->
            owner.startsWith("com/fasterxml/jackson/databind/") || owner.startsWith("tools/jackson/databind/")
        }
    }

    private fun isClassLoaderLookupCall(
        callee: MethodSignature,
        hierarchy: HierarchyIndex?,
    ): Boolean {
        if (callee.name !in classLoaderLookupMethods || !callee.descriptor.startsWith("(Ljava/lang/String;")) {
            return false
        }
        return callee.owner == CLASS_LOADER_OWNER ||
            (hierarchy != null && CLASS_LOADER_OWNER in hierarchy.supertypesPlusSelf(callee.owner))
    }

    fun isUnsafeSpelOwner(
        owner: String,
        hierarchy: HierarchyIndex?,
    ): Boolean = owner == SPEL_STANDARD_CONTEXT || (hierarchy != null && SPEL_STANDARD_CONTEXT in hierarchy.supertypesPlusSelf(owner))

    fun descriptorToInternal(desc: String): String = BytecodeLookupShared.descriptorToInternal(desc)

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
            val waiverKind: EscapeKind?,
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
        reflectiveLookupWrappers: List<ReflectiveLookupWrapper> = emptyList(),
        hierarchy: HierarchyIndex? = null,
        disableBuiltinSuppressions: Boolean = false,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): EscapeCallOutcome? {
        val wrapper = reflectiveLookupWrappers.firstOrNull { it.ownerInternal == target.owner && target.name in it.lookupMethods }
        return when {
            target.owner == "java/lang/Class" && target.name == "forName" ->
                EscapeCallClassifier.unboundClassForName("MethodHandle/method-reference Class.forName in $caller")
            isClassLoaderLookupCall(target, hierarchy) ->
                EscapeCallClassifier.unboundClassForName("MethodHandle/method-reference ${target.owner}.${target.name} in $caller")
            wrapper != null && target.name !in wrapper.presenceCheckMethods ->
                EscapeCallClassifier.unboundClassForName("MethodHandle/method-reference ${target.owner}.${target.name} in $caller")
            target.owner == LOOKUP_OWNER && target.name == "findClass" ->
                EscapeCallClassifier.unboundClassForName("MethodHandle/method-reference MethodHandles.Lookup.findClass in $caller")
            target.owner == LOOKUP_OWNER && target.name in lookupMemberEscapeMethods ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP,
                    "MethodHandle/method-reference MethodHandles.Lookup.${target.name} in $caller",
                    EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                    targetsJdkSinkClass = true,
                )
            else ->
                EscapeCallClassifier.classifyUnboundOrFfiEscape(
                    caller,
                    target,
                    hierarchy,
                    disableBuiltinSuppressions,
                    appClasses,
                    classToLibraryJar,
                )
        }
    }

    fun classifyEscapeCallSite(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
        exemptReflectiveBootstrapOwners: Set<String> = emptySet(),
        reflectiveLookupWrappers: List<ReflectiveLookupWrapper> = emptyList(),
        disableBuiltinSuppressions: Boolean = false,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): EscapeCallOutcome? {
        if (EscapeCallClassifier.isExemptBootstrapCall(caller, callee, hierarchy, exemptReflectiveBootstrapOwners)) {
            return null
        }
        val wrapper = reflectiveLookupWrappers.firstOrNull { it.ownerInternal == callee.owner && callee.name in it.lookupMethods }
        return when {
            callee.owner == "java/lang/Class" && callee.name == "forName" ->
                classifyClassForName(caller, elements, index, callee)
            isClassLoaderLookupCall(callee, hierarchy) ->
                classifyClassLoaderLookup(caller, elements, index, callee)
            wrapper != null ->
                classifyReflectiveWrapper(caller, elements, index, callee, wrapper, hierarchy)
            callee.owner == LOOKUP_OWNER && callee.name == "findClass" ->
                classifyLookupFindClass(caller, elements, index)
            callee.owner == LOOKUP_OWNER && callee.name in lookupMemberEscapeMethods ->
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP,
                    "Dynamic MethodHandles.Lookup.${callee.name} in $caller",
                    EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                    targetsJdkSinkClass =
                        isUnprovenOrSinkLookupTarget(callee.name, elements, index, hierarchy, reflectiveLookupWrappers),
                )
            else ->
                EscapeCallClassifier.classifyUnboundOrFfiEscape(
                    caller,
                    callee,
                    hierarchy,
                    disableBuiltinSuppressions,
                    appClasses,
                    classToLibraryJar,
                )
        }
    }

    private object EscapeCallClassifier {
        private const val MAX_CONDY_DEPTH = 16

        fun unboundClassForName(detail: String): EscapeCallOutcome.UnboundEscape =
            EscapeCallOutcome.UnboundEscape(
                RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
                detail,
                EscapeKind.DYNAMIC_CLASS_FOR_NAME,
            )

        fun matchesCorroboratedGroup(
            owner: String,
            expectedGroup: String,
            appClasses: Set<String>,
            classToLibraryJar: Map<String, String>,
            libraryOriginsByJar: Map<String, LibraryJarOrigin>,
        ): Boolean =
            when {
                owner in appClasses -> false
                // Nested-JAR and CLASSPATH_DIR layouts enforce strict per-JAR provenance.
                classToLibraryJar.isNotEmpty() || libraryOriginsByJar.isNotEmpty() -> {
                    val origin = classToLibraryJar[owner]?.let(libraryOriginsByJar::get)
                    origin != null &&
                        (
                            origin.mavenCoords.keys.any { coord -> coord.substringBefore(':') == expectedGroup } ||
                                origin.manifestModuleNames.any { mod -> mod == expectedGroup || mod.startsWith("$expectedGroup.") }
                        )
                }
                // Flat shaded JAR explicitly partitioned by appPackagePrefixes (owner is not in appClasses).
                else -> true
            }

        fun isExemptBootstrapCall(
            caller: MethodSignature,
            callee: MethodSignature,
            hierarchy: HierarchyIndex,
            exemptOwners: Set<String>,
        ): Boolean {
            val exemptCaller = exemptOwners.any { caller.owner == it || caller.owner.startsWith("$it\$") }
            val exemptTarget =
                (callee.owner == "java/lang/Class" && callee.name == "forName") ||
                    isClassLoaderLookupCall(callee, hierarchy) ||
                    (callee.owner == LOOKUP_OWNER && (callee.name == "findClass" || callee.name in lookupMemberEscapeMethods))
            return exemptCaller && exemptTarget
        }

        private val jdkInternalPrefixes = listOf("java/", "javax/", "jdk/", "sun/", "com/sun/")

        fun methodReferencesSinkClass(
            elements: List<CodeElement>,
            hierarchy: HierarchyIndex,
        ): Boolean = elements.any { elementReferencesSink(it, hierarchy) }

        fun methodReferencesSinkOrDynamicLoad(
            elements: List<CodeElement>,
            hierarchy: HierarchyIndex,
            wrappers: List<ReflectiveLookupWrapper>,
        ): Boolean =
            elements.indices.any { idx ->
                elementReferencesSink(elements[idx], hierarchy) ||
                    isNonConstantDynamicClassLoad(elements, idx, hierarchy, wrappers)
            }

        fun hasDisjointNonJdkMethodType(
            methodName: String,
            elements: List<CodeElement>,
            callIndex: Int,
            hierarchy: HierarchyIndex,
        ): Boolean {
            val mtParamIdx =
                when (methodName) {
                    "findConstructor" -> 1
                    "findStatic", "findVirtual", "findSpecial", "bind" -> 2
                    else -> null
                } ?: return false
            val jumpTargets = collectJumpTargets(elements)
            val mtIdx = findArgProducerIndex(elements, callIndex, mtParamIdx, jumpTargets) ?: return false
            val mtInvoke = elements[mtIdx] as? InvokeInstruction
            val isMethodTypeCall =
                mtInvoke != null &&
                    mtInvoke.opcode() == Opcode.INVOKESTATIC &&
                    mtInvoke.owner().asInternalName() == "java/lang/invoke/MethodType" &&
                    mtInvoke.name().stringValue() == "methodType"
            val params = if (isMethodTypeCall) mtInvoke.typeSymbol().parameterList() else emptyList()
            return params.indices.any { pIdx ->
                params[pIdx].descriptorString() == "Ljava/lang/Class;" &&
                    isDisjointNonJdkClassArg(
                        findArgConstantValue(elements, mtIdx, pIdx, jumpTargets) as? ClassDesc,
                        hierarchy,
                        methodName == "findConstructor",
                    )
            }
        }

        private fun isDisjointNonJdkClassArg(
            clsDesc: ClassDesc?,
            hierarchy: HierarchyIndex,
            constructorsOnly: Boolean,
        ): Boolean =
            clsDesc != null &&
                !clsDesc.isPrimitive &&
                !clsDesc.isArray &&
                descriptorToInternal(clsDesc.descriptorString()).let { internal ->
                    jdkInternalPrefixes.none(internal::startsWith) &&
                        !isSinkOwnerOrSupertype(internal, hierarchy) &&
                        !isJacksonDatabindOwner(internal) &&
                        !hierarchy.hasSinkSubtypeMethodReferencing(internal, constructorsOnly)
                }

        fun isJacksonDatabindOwner(internalName: String): Boolean = internalName.startsWith("com/fasterxml/jackson/databind/") || internalName.startsWith("tools/jackson/databind/")

        private fun isSinkOwnerOrSupertype(
            internalName: String,
            hierarchy: HierarchyIndex,
        ): Boolean =
            internalName in hierarchy.sinkCatalog.knownSinkOwners ||
                hierarchy.supertypesPlusSelf(internalName).any { it in hierarchy.sinkCatalog.knownSinkOwners }

        private fun elementReferencesSink(
            el: CodeElement,
            hierarchy: HierarchyIndex,
        ): Boolean =
            when (el) {
                is ConstantInstruction ->
                    el.constantValue()?.let { constantReferencesSink(it, hierarchy, 0, HashSet()) } == true
                is NewObjectInstruction -> isSinkOwnerOrSupertype(el.className().asInternalName(), hierarchy)
                is TypeCheckInstruction -> isSinkOwnerOrSupertype(el.type().asInternalName(), hierarchy)
                is FieldInstruction -> isSinkOwnerOrSupertype(el.owner().asInternalName(), hierarchy)
                is InvokeInstruction -> isSinkOwnerOrSupertype(el.owner().asInternalName(), hierarchy)
                is InvokeDynamicInstruction ->
                    constantReferencesSink(el.bootstrapMethod(), hierarchy, 0, HashSet()) ||
                        el.bootstrapArgs().any { constantReferencesSink(it, hierarchy, 0, HashSet()) }
                else -> false
            }

        private fun constantReferencesSink(
            value: Any,
            hierarchy: HierarchyIndex,
            depth: Int,
            visited: MutableSet<DynamicConstantDesc<*>>,
        ): Boolean =
            when {
                depth > MAX_CONDY_DEPTH -> true
                value is ClassDesc ->
                    !value.isPrimitive && isSinkOwnerOrSupertype(descriptorToInternal(value.descriptorString()), hierarchy)
                value is String -> {
                    val norm = value.replace('.', '/')
                    norm.contains('/') && isSinkOwnerOrSupertype(norm, hierarchy)
                }
                value is DirectMethodHandleDesc ->
                    isSinkOwnerOrSupertype(descriptorToInternal(value.owner().descriptorString()), hierarchy)
                value is DynamicConstantDesc<*> ->
                    visited.add(value) &&
                        (
                            constantReferencesSink(value.bootstrapMethod(), hierarchy, depth + 1, visited) ||
                                value.bootstrapArgsList().any { constantReferencesSink(it, hierarchy, depth + 1, visited) }
                        )
                else -> false
            }

        private fun isNonConstantDynamicClassLoad(
            elements: List<CodeElement>,
            index: Int,
            hierarchy: HierarchyIndex,
            wrappers: List<ReflectiveLookupWrapper>,
        ): Boolean {
            val invoke = elements[index] as? InvokeInstruction ?: return false
            val sig = MethodSignature(invoke.owner().asInternalName(), invoke.name().stringValue(), invoke.typeSymbol().descriptorString())
            val wrapper = wrappers.firstOrNull { it.ownerInternal == sig.owner && sig.name in it.lookupMethods }
            return when {
                sig.owner == "java/lang/Class" && sig.name == "forName" ->
                    resolveForNameConstant(sig.descriptor, elements, index) == null
                isClassLoaderLookupCall(sig, hierarchy) ->
                    (findArgConstantValue(elements, index, paramIndex = 0) as? String)?.takeIf(::isPlausibleBinaryClassName) == null
                sig.owner == LOOKUP_OWNER && sig.name == "findClass" ->
                    findImmediateConstantString(elements, index) == null
                wrapper != null && sig.name !in wrapper.presenceCheckMethods ->
                    findConstantClassNameInArgs(elements, index) == null
                else -> false
            }
        }

        fun classifyUnboundOrFfiEscape(
            caller: MethodSignature,
            callee: MethodSignature,
            hierarchy: HierarchyIndex?,
            disableBuiltinSuppressions: Boolean,
            appClasses: Set<String>,
            classToLibraryJar: Map<String, String>,
        ): EscapeCallOutcome? =
            when {
                isDefineClassCall(callee, hierarchy) ->
                    EscapeCallOutcome.UnboundEscape(
                        RtaCallGraphEngine.EscapeType.DYNAMIC_DEFINE_CLASS,
                        "Dynamic defineClass via $callee",
                        null,
                    )
                isUnsafeJacksonCall(callee, hierarchy, requirePresentTarget = caller.owner !in appClasses) ->
                    EscapeCallOutcome.UnboundEscape(
                        RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING,
                        "Unsafe Jackson default typing via $callee",
                        null,
                    )
                callee.owner == "java/lang/foreign/Linker" && callee.name == "downcallHandle" ->
                    classifyFfiDowncall(caller, disableBuiltinSuppressions, appClasses, classToLibraryJar)
                else -> classifyEvalOrJndiSink(callee, hierarchy)
            }

        private fun classifyEvalOrJndiSink(
            callee: MethodSignature,
            hierarchy: HierarchyIndex?,
        ): EscapeCallOutcome? {
            val supers = hierarchy?.supertypesPlusSelf(callee.owner) ?: setOf(callee.owner)
            val detail =
                when {
                    callee.name == "eval" && SCRIPT_ENGINE in supers -> "Dynamic ScriptEngine.eval via $callee"
                    (callee.name == "lookup" || callee.name == "lookupLink") && JNDI_CONTEXT in supers ->
                        "Dynamic JNDI Context.${callee.name} via $callee"
                    callee.name == "doLookup" && JNDI_INITIAL_CONTEXT in supers -> "Dynamic JNDI InitialContext.doLookup via $callee"
                    SPEL_STANDARD_CONTEXT in supers -> "Unsafe SpEL StandardEvaluationContext via $callee"
                    else -> return null
                }
            return EscapeCallOutcome.UnboundEscape(
                RtaCallGraphEngine.EscapeType.DYNAMIC_EVAL_OR_JNDI,
                detail,
                waiverKind = null,
                targetsJdkSinkClass = true,
            )
        }

        private fun classifyFfiDowncall(
            caller: MethodSignature,
            disableBuiltinSuppressions: Boolean,
            appClasses: Set<String>,
            classToLibraryJar: Map<String, String>,
        ): EscapeCallOutcome {
            val builtin =
                if (disableBuiltinSuppressions) {
                    null
                } else {
                    JniLibraryCatalog.findBuiltinFfi(caller.toString(), appClasses, classToLibraryJar)
                }
            return if (builtin != null) {
                EscapeCallOutcome.BuiltinFfi(builtin)
            } else {
                EscapeCallOutcome.UnboundEscape(
                    RtaCallGraphEngine.EscapeType.FFI_DOWNCALL,
                    "Foreign linker downcallHandle in $caller",
                    EscapeKind.FFI_DOWNCALL,
                )
            }
        }
    }

    private fun isUnprovenOrSinkLookupTarget(
        methodName: String,
        elements: List<CodeElement>,
        callIndex: Int,
        hierarchy: HierarchyIndex,
        wrappers: List<ReflectiveLookupWrapper>,
    ): Boolean {
        val refc =
            if (methodName in lookupRefClassMethods) {
                findArgConstantValue(elements, callIndex, paramIndex = 0) as? ClassDesc
            } else {
                null
            }
        return when {
            refc != null ->
                refc.isPrimitive ||
                    hierarchy.supertypesPlusSelf(descriptorToInternal(refc.descriptorString())).any {
                        it in hierarchy.sinkCatalog.knownSinkOwners ||
                            it in stage4RefClassEscapeOwners ||
                            EscapeCallClassifier.isJacksonDatabindOwner(it)
                    }
            EscapeCallClassifier.hasDisjointNonJdkMethodType(methodName, elements, callIndex, hierarchy) &&
                !EscapeCallClassifier.methodReferencesSinkClass(elements, hierarchy) ->
                false
            else ->
                EscapeCallClassifier.methodReferencesSinkOrDynamicLoad(elements, hierarchy, wrappers)
        }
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
            EscapeCallClassifier.unboundClassForName("Non-constant MethodHandles.Lookup.findClass in $caller")
        }
    }

    private fun classifyClassLoaderLookup(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
    ): EscapeCallOutcome {
        val constantTarget = findArgConstantValue(elements, index, paramIndex = 0) as? String
        return if (constantTarget != null && isPlausibleBinaryClassName(constantTarget)) {
            EscapeCallOutcome.InstantiateTarget(constantTarget.replace('.', '/'))
        } else {
            EscapeCallClassifier.unboundClassForName("Non-constant ClassLoader.${callee.name} in $caller")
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
            EscapeCallClassifier.unboundClassForName("Non-constant Class.forName in $caller")
        }
    }

    private fun classifyReflectiveWrapper(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        callee: MethodSignature,
        wrapper: ReflectiveLookupWrapper,
        hierarchy: HierarchyIndex,
    ): EscapeCallOutcome? {
        val constantTarget = findConstantClassNameInArgs(elements, index)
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
            !isPresenceCheck -> EscapeCallClassifier.unboundClassForName("Non-constant ${callee.owner}.${callee.name} in $caller")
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
