package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.LibraryJarOrigin
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.ReflectiveLookupWrapper
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationValue
import java.lang.classfile.AttributedElement
import java.lang.classfile.Attributes
import java.lang.classfile.ClassModel
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Optional framework-contributed hooks passed into RTA graph analysis and local slicing. */
internal data class FrameworkAnalyzerHooks(
    val isolatedBuildToolClassPrefixes: Set<String> = emptySet(),
    val exemptReflectiveBootstrapOwners: Set<String> = emptySet(),
    val reflectiveLookupWrappers: List<ReflectiveLookupWrapper> = emptyList(),
) {
    companion object {
        val EMPTY = FrameworkAnalyzerHooks()
    }
}

/** Types instantiated and classes whose methods are enqueued at the start of every pass. */
internal data class RtaPassSeeds(
    val instantiated: Set<String>,
    val rootClasses: Set<String>,
    val seedUnconditionalReflection: Boolean = true,
) {
    companion object {
        val NONE = RtaPassSeeds(emptySet(), emptySet(), seedUnconditionalReflection = false)
    }
}

internal data class RtaPassContext(
    val hierarchy: HierarchyIndex,
    val jdkIndex: JdkRuntimeIndex,
    val reachability: ReachabilityMetadataParser.ParsedMetadata,
    val syntheticEdges: Map<MethodSignature, List<String>>,
    val waivers: SbobWaivers,
    val seeds: RtaPassSeeds,
    val appClasses: Set<String>,
    val librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
    val isolatedBuildToolClassPrefixes: Set<String> = emptySet(),
    val exemptReflectiveBootstrapOwners: Set<String> = emptySet(),
    val reflectiveLookupWrappers: List<ReflectiveLookupWrapper> = emptyList(),
    val disableBuiltinSuppressions: Boolean = false,
    val classToLibraryJar: Map<String, String> = emptyMap(),
    val libraryOriginsByJar: Map<String, LibraryJarOrigin> = emptyMap(),
    val sinkCatalog: SinkCatalogTable = SinkCatalog.DEFAULT,
    val callEdgeCalleeFilter: ((MethodSignature) -> Boolean)? = null,
    val resilienceScanner: ResilienceBytecodeScanner? = null,
)

internal data class RtaPassOutput(
    val reachableClasses: Set<String>,
    val visitedMethods: Set<MethodSignature>,
    val instantiatedTypes: Set<String>,
    val callEdges: Map<MethodSignature, Set<MethodSignature>>,
    val proxyTuples: Set<List<String>>,
    val lambdaHosts: Set<String>,
    val effects: Set<JvmEffect>,
    val methodEffects: Map<MethodSignature, Set<JvmEffect>>,
    val escapeFindings: List<RtaCallGraphEngine.EscapeFinding>,
    val witnessParents: Map<MethodSignature, MethodSignature?>,
    val nativeMethods: Set<MethodSignature>,
    val rawSinkSites: List<RawSinkSite> = emptyList(),
    val appToLibraryEdges: List<AppLibraryBoundaryEdge> = emptyList(),
    val witnessParentLines: Map<MethodSignature, Int?> = emptyMap(),
)

internal fun seedVirtualRoot(
    root: MethodSignature,
    hierarchy: HierarchyIndex,
    shouldRecordCallEdge: (MethodSignature) -> Boolean,
    callEdges: MutableMap<MethodSignature, MutableSet<MethodSignature>>,
    enqueue: (MethodSignature, MethodSignature?) -> Unit,
    dispatch: (String, MethodSignature, MethodSignature?) -> Unit,
) {
    val resolved = hierarchy.resolveMethodHierarchy(root.owner, root.name, root.descriptor)
    val flags = hierarchy.methodFlagsOf(resolved ?: root) ?: 0
    enqueue(resolved ?: root, null)
    if (resolved != null && resolved != root && shouldRecordCallEdge(resolved)) {
        callEdges.computeIfAbsent(root) { LinkedHashSet() }.add(resolved)
    }
    val isVirtualCandidate =
        root.name != "<init>" &&
            root.name != "<clinit>" &&
            (flags and (java.lang.classfile.ClassFile.ACC_STATIC or java.lang.classfile.ClassFile.ACC_PRIVATE)) == 0
    if (isVirtualCandidate) {
        dispatch(root.owner, root, null)
    }
}

internal object RtaPassHelpers {
    private const val MAX_CONDY_DEPTH = 16
    private const val JACKSON_TYPE_INFO_DESC = "Lcom/fasterxml/jackson/annotation/JsonTypeInfo;"
    private const val JACKSON_SUBTYPES_DESC = "Lcom/fasterxml/jackson/annotation/JsonSubTypes;"
    private val unsafeTypeInfoUses = setOf("CLASS", "MINIMAL_CLASS")
    private val standardBootstrapOwners =
        setOf(
            "java/lang/invoke/LambdaMetafactory",
            "java/lang/invoke/StringConcatFactory",
            "java/lang/runtime/SwitchBootstraps",
            "java/lang/runtime/ObjectMethods",
            "java/lang/invoke/ConstantBootstraps",
        )

    /**
     * Skips Phase-0-only bodies during Pass B (`steadyStateNativeOnly = true`).
     *
     * `skipClasses` holds split-phase `phase0PreInitClass` entries intentionally cut off from Pass B
     * (e.g., audited `JNI_NATIVE_SUMMARY` Java loader helpers like `DriverLoader#initialize()` and
     * built-in Netty `Epoll`/`IoUring` init classes with explicit `steadyStateEffects`), whereas
     * `clinitSkipClasses` cuts off only `<clinit>()V` so non-`<clinit>` steady-state methods remain analyzed.
     */
    fun shouldSkipPhase0Body(
        steadyStateNativeOnly: Boolean,
        isNative: Boolean,
        sig: MethodSignature,
        skipClasses: Set<String>,
        clinitSkipClasses: Set<String>,
    ): Boolean =
        steadyStateNativeOnly &&
            !isNative &&
            (sig.owner in skipClasses || (sig.name == "<clinit>" && sig.owner in clinitSkipClasses))

    fun shouldInspectClassLinks(
        internalName: String,
        steadyStateNativeOnly: Boolean,
        disableBuiltinSuppressions: Boolean,
        isolatedBuildToolClassPrefixes: Set<String>,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
        libraryOriginsByJar: Map<String, LibraryJarOrigin> = emptyMap(),
    ): Boolean =
        !steadyStateNativeOnly &&
            (
                disableBuiltinSuppressions ||
                    !BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(
                        internalName,
                        isolatedBuildToolClassPrefixes,
                        appClasses,
                        classToLibraryJar,
                        libraryOriginsByJar,
                    )
            )

    fun applyBuiltinEffects(
        internalName: String,
        steadyStateNativeOnly: Boolean,
        readOnlySummaries: Boolean,
        disableBuiltinSuppressions: Boolean,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        effects: MutableSet<JvmEffect>,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ) {
        if (disableBuiltinSuppressions) return
        JniLibraryCatalog.findBuiltinForClass(internalName, appClasses, classToLibraryJar)?.let { builtin ->
            val raw = if (steadyStateNativeOnly) builtin.steadyStateEffects else builtin.phase0Effects
            effects.addAll(librarySummaries.cap(internalName, raw, steadyStateNativeOnly, readOnlySummaries))
        }
    }

    fun isStandardBootstrapOwner(owner: String): Boolean = owner in standardBootstrapOwners

    class ClassClosureQueues {
        val pendingAllow = ArrayDeque<Pair<String, MethodSignature?>>()
        val pendingInit = ArrayDeque<Pair<String, MethodSignature?>>()
        val pendingInstantiate = ArrayDeque<Pair<String, MethodSignature?>>()
        private var draining = false

        fun enqueueAllow(
            rawName: String,
            caller: MethodSignature?,
        ) {
            pendingAllow.addLast(rawName to caller)
        }

        fun enqueueInit(
            rawName: String,
            caller: MethodSignature?,
        ) {
            pendingInit.addLast(rawName to caller)
        }

        fun enqueueInstantiate(
            rawName: String,
            caller: MethodSignature?,
        ) {
            pendingInstantiate.addLast(rawName to caller)
        }

        fun drain(
            onAllow: (String, MethodSignature?) -> Unit,
            onInit: (String, MethodSignature?) -> Unit,
            onInstantiate: (String, MethodSignature?) -> Unit,
        ) {
            if (draining) return
            draining = true
            try {
                while (pendingAllow.isNotEmpty() || pendingInit.isNotEmpty() || pendingInstantiate.isNotEmpty()) {
                    when {
                        pendingAllow.isNotEmpty() -> {
                            val (raw, caller) = pendingAllow.removeFirst()
                            onAllow(raw, caller)
                        }
                        pendingInit.isNotEmpty() -> {
                            val (raw, caller) = pendingInit.removeFirst()
                            onInit(raw, caller)
                        }
                        else -> {
                            val (raw, caller) = pendingInstantiate.removeFirst()
                            onInstantiate(raw, caller)
                        }
                    }
                }
            } finally {
                draining = false
            }
        }
    }

    fun dynamicLookupFinding(
        caller: MethodSignature,
        detail: String,
        appClasses: Set<String>,
    ): RtaCallGraphEngine.EscapeFinding =
        RtaCallGraphEngine.EscapeFinding(
            type = RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP,
            caller = caller,
            detail = detail,
            isApplicationCode = caller.owner in appClasses,
            targetsJdkSinkClass = true,
        )

    fun evalOrJndiFinding(
        caller: MethodSignature,
        detail: String,
        appClasses: Set<String>,
    ): RtaCallGraphEngine.EscapeFinding =
        RtaCallGraphEngine.EscapeFinding(
            type = RtaCallGraphEngine.EscapeType.DYNAMIC_EVAL_OR_JNDI,
            caller = caller,
            detail = detail,
            isApplicationCode = caller.owner in appClasses,
            targetsJdkSinkClass = true,
        )

    fun enqueuePresent(
        names: Collection<String>,
        hierarchy: HierarchyIndex,
        enqueue: (String) -> Unit,
    ) {
        for (name in names) {
            if (hierarchy.hasClass(name)) enqueue(name)
        }
    }

    fun inspectInitLinks(
        internalName: String,
        model: ClassModel?,
        caller: MethodSignature?,
        hierarchy: HierarchyIndex,
        closure: ClassClosureQueues,
        enqueueMethod: (MethodSignature, MethodSignature?) -> Unit,
    ) {
        model?.let {
            enqueuePresent(ClassStructureTypeExtractor.extractLinkTimeTypes(it), hierarchy) { ref -> closure.enqueueAllow(ref, caller) }
            enqueuePresent(ClassStructureTypeExtractor.extractAnnotationEnumTypes(it), hierarchy) { cls ->
                closure.enqueueInit(cls, caller)
            }
        }
        for (companion in BytecodeLookupHelpers.findJbossLoggingCompanions(internalName, hierarchy)) {
            closure.enqueueInstantiate(companion, caller)
            hierarchy.methodSignaturesForClass(companion).filter { it.name == "<init>" }.forEach { enqueueMethod(it, caller) }
        }
    }

    /**
     * Walks past synthetic AOP proxy subclasses in [excluded] to the first real superclass not in
     * [excluded]. Returns `null` when it stops at `java/lang/Object`, `rootOwner`, or a cycle so
     * concrete roots skip their own proxy trampoline while interface roots still hit the real bean.
     */
    fun unwrapExcludedRootOwner(
        startClass: String,
        rootOwner: String,
        hierarchy: HierarchyIndex,
        excluded: Set<String>,
    ): String? {
        var cur: String? = startClass
        val seen = HashSet<String>()
        while (cur != null && cur in excluded && seen.add(cur)) {
            cur = hierarchy.superNameOf(cur)
        }
        return cur?.takeIf { it != "java/lang/Object" && it != rootOwner && it !in excluded }
    }

    fun dispatchVirtualSubtypes(
        owner: String,
        hierarchy: HierarchyIndex,
        instantiatedTypes: Set<String>,
        excludedSubtypes: Set<String>,
        onTarget: (String) -> Unit,
    ) {
        val subtypes = hierarchy.subtypesOf(owner)
        val (candidates, filterSet) =
            if (subtypes.size <= instantiatedTypes.size) subtypes to instantiatedTypes else instantiatedTypes to subtypes
        for (cls in candidates) {
            if (cls !in filterSet) continue
            val effective =
                if (cls in excludedSubtypes) unwrapExcludedRootOwner(cls, owner, hierarchy, excludedSubtypes) else cls
            if (effective != null) onTarget(effective)
        }
    }

    class ConstantDescCallbacks(
        val allowClass: (String, MethodSignature?) -> Unit,
        val initializeClass: (String, MethodSignature?) -> Unit,
        val allowDescriptorTypes: (String, MethodSignature?) -> Unit,
        val handleMethodHandle: (MethodSignature, DirectMethodHandleDesc) -> Unit,
        val recordLambdaHost: (String) -> Unit,
        val recordDynamicEscape: (MethodSignature, String) -> Unit,
    )

    fun inspectConstantDesc(
        caller: MethodSignature,
        value: ConstantDesc,
        callbacks: ConstantDescCallbacks,
        depth: Int = 0,
        visited: MutableSet<DynamicConstantDesc<*>> = HashSet(),
    ) {
        if (value is DynamicConstantDesc<*>) {
            inspectDynamicConstantDesc(caller, value, callbacks, depth, visited)
        } else if (value is DirectMethodHandleDesc) {
            callbacks.handleMethodHandle(caller, value)
        }
        if (value is ClassDesc && !value.isPrimitive) {
            callbacks.allowClass(value.descriptorString(), caller)
        } else if (value is MethodTypeDesc) {
            callbacks.allowDescriptorTypes(value.descriptorString(), caller)
        }
    }

    private fun inspectDynamicConstantDesc(
        caller: MethodSignature,
        condy: DynamicConstantDesc<*>,
        callbacks: ConstantDescCallbacks,
        depth: Int,
        visited: MutableSet<DynamicConstantDesc<*>>,
    ) {
        if (depth > MAX_CONDY_DEPTH) {
            callbacks.recordDynamicEscape(caller, "CONSTANT_Dynamic nesting limit exceeded in $caller")
            return
        }
        if (!visited.add(condy)) return
        if (!condy.constantType().isPrimitive) {
            callbacks.allowClass(condy.constantType().descriptorString(), caller)
        }
        val bsm = condy.bootstrapMethod()
        val bsmOwner = BytecodeLookupHelpers.descriptorToInternal(bsm.owner().descriptorString())
        val bsmName = bsm.methodName()
        if (bsmOwner in BytecodeLookupHelpers.bootstrapHiddenHostOwners) {
            callbacks.recordLambdaHost(caller.owner)
        }
        callbacks.handleMethodHandle(caller, bsm)
        val args = condy.bootstrapArgsList()
        inspectCondyBootstrap(caller, bsmOwner, bsmName, condy.constantType(), args, callbacks)
        for (arg in args) {
            inspectConstantDesc(caller, arg, callbacks, depth + 1, visited)
        }
    }

    private fun inspectCondyBootstrap(
        caller: MethodSignature,
        bsmOwner: String,
        bsmName: String,
        constantType: ClassDesc,
        args: List<ConstantDesc>,
        callbacks: ConstantDescCallbacks,
    ) {
        when {
            bsmOwner == "java/lang/invoke/ConstantBootstraps" && (bsmName == "getStaticFinal" || bsmName == "enumConstant") -> {
                val targetDesc = if (bsmName == "getStaticFinal") (args.firstOrNull() as? ClassDesc) ?: constantType else constantType
                if (!targetDesc.isPrimitive) callbacks.initializeClass(targetDesc.descriptorString(), caller)
            }
            bsmOwner == "java/lang/invoke/ConstantBootstraps" && bsmName == "invoke" ->
                if (args.firstOrNull() !is DirectMethodHandleDesc) {
                    callbacks.recordDynamicEscape(caller, "Dynamic ConstantBootstraps.invoke in $caller")
                }
            bsmOwner !in standardBootstrapOwners ->
                callbacks.recordDynamicEscape(caller, "Dynamic CONSTANT_Dynamic BSM $bsmOwner#$bsmName in $caller")
        }
    }

    private val perClassSerializationHooks: List<Pair<String, String>> =
        listOf(
            "readObject" to "(Ljava/io/ObjectInputStream;)V",
            "readObjectNoData" to "()V",
            "writeObject" to "(Ljava/io/ObjectOutputStream;)V",
        )
    private val virtualSerializationHooks: List<Pair<String, String>> =
        listOf(
            "readResolve" to "()Ljava/lang/Object;",
            "writeReplace" to "()Ljava/lang/Object;",
        )

    fun enqueueSerializationHooks(
        targets: Set<String>,
        hierarchy: HierarchyIndex,
        enqueue: (MethodSignature) -> Unit,
    ) {
        for (target in targets) {
            if (!hierarchy.hasClass(target)) continue
            enqueuePerClassSerializationHooks(target, hierarchy, enqueue)
            for ((name, desc) in virtualSerializationHooks) {
                hierarchy.resolveMethodHierarchy(target, name, desc)?.let(enqueue)
            }
        }
    }

    private fun enqueuePerClassSerializationHooks(
        target: String,
        hierarchy: HierarchyIndex,
        enqueue: (MethodSignature) -> Unit,
    ) {
        var cur: String? = target
        val seen = HashSet<String>()
        while (cur != null && seen.add(cur)) {
            if (!hierarchy.hasClass(cur)) break
            for ((name, desc) in perClassSerializationHooks) {
                val sig = MethodSignature(cur, name, desc)
                if (hierarchy.methodFlagsOf(sig) != null) enqueue(sig)
            }
            cur = hierarchy.superNameOf(cur)
        }
    }

    fun isInheritedConfigurableOpenChannel(
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
        sinkCatalog: SinkCatalogTable = hierarchy.sinkCatalog,
    ): Boolean =
        sinkCatalog.isConfigurableOpenChannel(callee) ||
            (
                callee.name != "<init>" &&
                    hierarchy.supertypesPlusSelf(callee.owner).any { owner ->
                        sinkCatalog.isConfigurableOpenChannel(MethodSignature(owner, callee.name, callee.descriptor))
                    }
            )

    fun isInheritedConfigurableRandomAccessFile(
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
        sinkCatalog: SinkCatalogTable = hierarchy.sinkCatalog,
    ): Boolean =
        sinkCatalog.isConfigurableRandomAccessFile(callee) ||
            (
                callee.name != "<init>" &&
                    hierarchy.supertypesPlusSelf(callee.owner).any { owner ->
                        sinkCatalog.isConfigurableRandomAccessFile(MethodSignature(owner, callee.name, callee.descriptor))
                    }
            )

    fun inspectJacksonTypeInfoAnnotations(
        internalName: String,
        model: ClassModel,
        isApplicationCode: Boolean,
        instantiateSubtype: (String) -> Unit,
        recordFinding: (RtaCallGraphEngine.EscapeFinding) -> Unit,
    ) {
        val classCaller = MethodSignature(internalName, "<typeinfo>", "()V")
        checkAnnotationList(classCaller, readElementAnnotations(model), isApplicationCode, instantiateSubtype, recordFinding)
        model.findAttribute(Attributes.record()).ifPresent { recordAttr ->
            for (comp in recordAttr.components()) {
                val caller = MethodSignature(internalName, comp.name().stringValue(), "()V")
                checkAnnotationList(caller, readElementAnnotations(comp), isApplicationCode, instantiateSubtype, recordFinding)
            }
        }
        for (field in model.fields()) {
            val caller = MethodSignature(internalName, field.fieldName().stringValue(), "()V")
            checkAnnotationList(caller, readElementAnnotations(field), isApplicationCode, instantiateSubtype, recordFinding)
        }
        for (method in model.methods()) {
            val caller = MethodSignature(internalName, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString())
            checkAnnotationList(caller, readElementAnnotations(method), isApplicationCode, instantiateSubtype, recordFinding)
            readParameterAnnotationLists(method).forEach { paramAnns ->
                checkAnnotationList(caller, paramAnns, isApplicationCode, instantiateSubtype, recordFinding)
            }
        }
    }

    private fun checkAnnotationList(
        caller: MethodSignature,
        anns: List<Annotation>,
        isApplicationCode: Boolean,
        instantiateSubtype: (String) -> Unit,
        recordFinding: (RtaCallGraphEngine.EscapeFinding) -> Unit,
    ) {
        val subTypesAnn = anns.firstOrNull { it.classSymbol().descriptorString() == JACKSON_SUBTYPES_DESC }
        extractJsonSubTypeClasses(subTypesAnn).forEach(instantiateSubtype)
        val typeInfo = anns.firstOrNull { it.classSymbol().descriptorString() == JACKSON_TYPE_INFO_DESC } ?: return
        val useEnum =
            typeInfo
                .elements()
                .firstOrNull { it.name().equalsString("use") }
                ?.value() as? AnnotationValue.OfEnum
                ?: return
        val useName = useEnum.constantName().stringValue()
        if (useName !in unsafeTypeInfoUses) return
        recordFinding(
            RtaCallGraphEngine.EscapeFinding(
                type = RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING,
                caller = caller,
                detail = "Unsafe @JsonTypeInfo(use = $useName) on $caller; use Id.NAME with @JsonSubTypes instead",
                isApplicationCode = isApplicationCode,
            ),
        )
    }

    private fun extractJsonSubTypeClasses(ann: Annotation?): List<String> {
        val arr =
            ann
                ?.elements()
                ?.firstOrNull { it.name().equalsString("value") }
                ?.value() as? AnnotationValue.OfArray
                ?: return emptyList()
        return arr.values().mapNotNull { item ->
            val subAnn = (item as? AnnotationValue.OfAnnotation)?.annotation() ?: return@mapNotNull null
            val cls =
                subAnn
                    .elements()
                    .firstOrNull { it.name().equalsString("value") }
                    ?.value() as? AnnotationValue.OfClass
                    ?: return@mapNotNull null
            if (cls.classSymbol().isPrimitive) null else BytecodeLookupHelpers.descriptorToInternal(cls.classSymbol().descriptorString())
        }
    }

    private fun readElementAnnotations(element: AttributedElement): List<Annotation> {
        val vis = element.findAttribute(Attributes.runtimeVisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        val invis = element.findAttribute(Attributes.runtimeInvisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        return vis + invis
    }

    private fun readParameterAnnotationLists(element: AttributedElement): List<List<Annotation>> {
        val vis =
            element
                .findAttribute(Attributes.runtimeVisibleParameterAnnotations())
                .map { it.parameterAnnotations() }
                .orElse(emptyList())
        val invis =
            element
                .findAttribute(Attributes.runtimeInvisibleParameterAnnotations())
                .map { it.parameterAnnotations() }
                .orElse(emptyList())
        return vis + invis
    }
}
