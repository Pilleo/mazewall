package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.CallGraphView
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SinkOriginKind
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeElement
import java.lang.classfile.Instruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LineNumber
import java.lang.classfile.instruction.NewMultiArrayInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.NewReferenceArrayInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DirectMethodHandleDesc.Kind
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Stage 3 Two-Pass Rapid Type Analysis (RTA) engine built on OpenJDK 25 `java.lang.classfile`.
 */
internal object RtaCallGraphEngine {
    enum class EscapeType {
        DYNAMIC_CLASS_FOR_NAME,
        DYNAMIC_DEFINE_CLASS,
        UNSAFE_JACKSON_TYPING,
        FFI_DOWNCALL,
        UNMODELED_NATIVE,
    }

    data class EscapeFinding(
        val type: EscapeType,
        val caller: MethodSignature,
        val detail: String,
        val isApplicationCode: Boolean = true,
    )

    data class AnalysisOutcome(
        val callGraph: RtaCallGraphView,
        val phaseAEffects: Set<JvmEffect>,
        val phaseBEffects: Set<JvmEffect>,
        val escapeFindings: List<EscapeFinding>,
        val classHierarchy: HierarchyIndex,
        val phaseBMethodEffects: Map<MethodSignature, Set<JvmEffect>> = emptyMap(),
        val phaseBWitnessParents: Map<MethodSignature, MethodSignature?> = emptyMap(),
        val phaseASinkSites: List<RawSinkSite> = emptyList(),
        val phaseBSinkSites: List<RawSinkSite> = emptyList(),
        val appToLibraryEdges: List<AppLibraryBoundaryEdge> = emptyList(),
    )

    data class RtaCallGraphView(
        override val reachableClasses: Set<String>,
        override val phaseAMethods: Set<MethodSignature>,
        override val phaseBMethods: Set<MethodSignature>,
        override val callEdges: Map<MethodSignature, Set<MethodSignature>>,
        override val instantiatedTypes: Set<String>,
        override val dynamicProxyTuples: Set<List<String>>,
        override val lambdaHostClasses: Set<String>,
        override val phase0PreInitClasses: Set<String>,
        private val methodEffectsMap: Map<MethodSignature, Set<JvmEffect>>,
        private val witnessParents: Map<MethodSignature, MethodSignature?>,
        /** Visited non-JDK `ACC_NATIVE` methods across Pass A and Pass B. */
        val nativeMethods: Set<MethodSignature> = emptySet(),
    ) : CallGraphView {
        override fun methodEffects(method: MethodSignature): Set<JvmEffect> = methodEffectsMap[method].orEmpty()

        override fun witnessPath(targetMethod: MethodSignature): List<String> {
            val chain = mutableListOf<String>()
            var current: MethodSignature? = targetMethod
            val visited = HashSet<MethodSignature>()
            while (current != null && visited.add(current)) {
                chain.add(current.toString())
                current = witnessParents[current]
            }
            return chain.asReversed()
        }
    }

    fun analyze(
        universe: ClasspathUniverse,
        jdkIndex: JdkRuntimeIndex,
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
    ): AnalysisOutcome {
        val hierarchy = HierarchyIndex(universe, jdkIndex)
        val syntheticReflectiveEdges = AotBeanGraphExtractor.buildSyntheticReflectionMap(aotGraph, waivers)
        val jniUpcallTypes = reachability.jniTypes.filter { hierarchy.modelOf(it) != null }.toSortedSet()
        val seeds =
            PassSeeds(
                instantiated = (aotGraph.serviceProviderClasses + jniUpcallTypes).filter { hierarchy.modelOf(it) != null }.toSortedSet(),
                rootClasses = jniUpcallTypes,
            )
        val ctx =
            PassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = syntheticReflectiveEdges,
                waivers = waivers,
                seeds = seeds,
                appClasses = universe.appClassNames,
                librarySummaries = librarySummaries,
            )

        val phaseARoots = AotBeanGraphExtractor.collectPhaseARoots(aotGraph, logging, hierarchy)
        val passA =
            PassRunner(
                ctx,
                initialInstantiated = aotGraph.phaseAInstantiatedClasses,
                steadyStateNativeOnly = false,
            ).run(phaseARoots)

        val phase0SplitClasses =
            JniLibraryCatalog
                .collectPhase0PreInitClasses(passA.reachableClasses, passA.nativeMethods, waivers, splitOnly = true)
                .filter { hierarchy.modelOf(it) != null }
                .toSet()
        val phase0ClinitSkipClasses =
            JniLibraryCatalog.phase0ClinitPreInitClasses
                .filter { it in passA.reachableClasses && hierarchy.modelOf(it) != null }
                .toSet()
        val phaseBRoots = AotBeanGraphExtractor.collectPhaseBRoots(aotGraph)
        val passB =
            PassRunner(
                ctx,
                initialInstantiated = passA.instantiatedTypes,
                steadyStateNativeOnly = true,
                phase0SkipClasses = phase0SplitClasses,
                phase0ClinitSkipClasses = phase0ClinitSkipClasses,
            ).run(phaseBRoots)

        val phaseAEffects = passA.effects.toMutableSet()
        val phaseBEffects = passB.effects.toMutableSet()
        phaseBEffects.addAll(JniLibraryCatalog.collectNettySteadyStateEffects(passA.reachableClasses, phaseAEffects, hierarchy))
        if (logging.usesFileAppender) {
            phaseAEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            phaseBEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
        val nativeMethods = (passA.nativeMethods + passB.nativeMethods).toSortedSet()
        val preInit =
            JniLibraryCatalog
                .collectPhase0PreInitClasses(passA.reachableClasses, nativeMethods, waivers)
                .filter { hierarchy.modelOf(it) != null }
                .toSortedSet()
        val view =
            RtaCallGraphView(
                reachableClasses = passA.reachableClasses,
                phaseAMethods = passA.visitedMethods,
                phaseBMethods = passB.visitedMethods,
                callEdges = passA.callEdges,
                instantiatedTypes = passA.instantiatedTypes,
                dynamicProxyTuples = passA.proxyTuples + ClassStructureTypeExtractor.collectAnnotationProxyTuples(passA.reachableClasses, hierarchy),
                lambdaHostClasses = passA.lambdaHosts,
                phase0PreInitClasses = preInit,
                methodEffectsMap = passA.methodEffects,
                witnessParents = passA.witnessParents,
                nativeMethods = nativeMethods,
            )
        return AnalysisOutcome(
            callGraph = view,
            phaseAEffects = phaseAEffects,
            phaseBEffects = phaseBEffects,
            escapeFindings = passA.escapeFindings,
            classHierarchy = hierarchy,
            phaseBMethodEffects = passB.methodEffects,
            phaseBWitnessParents = passB.witnessParents,
            phaseASinkSites = passA.rawSinkSites,
            phaseBSinkSites = passB.rawSinkSites,
            appToLibraryEdges = passA.appToLibraryEdges,
        )
    }

    /** Computes bean-scoped local RTA reachable effects starting from a single enclave [entrypoint]. */
    fun sliceLocalSubgraph(
        entrypoint: MethodSignature,
        hierarchy: HierarchyIndex,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        processInstantiated: Set<String>,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
        syntheticEdges: Map<MethodSignature, List<String>> = emptyMap(),
    ): Set<JvmEffect> =
        sliceLocalSubgraphDetailed(
            entrypoint = entrypoint,
            hierarchy = hierarchy,
            jdkIndex = jdkIndex,
            reachability = reachability,
            processInstantiated = processInstantiated,
            waivers = waivers,
            librarySummaries = librarySummaries,
            syntheticEdges = syntheticEdges,
        ).effects

    /**
     * Computes an O(V) local subgraph slice returning spanning-tree [LocalSliceOutcome.witnessParents]
     * and recorded [LocalSliceOutcome.rawSinkSites] without materializing full `callEdges`.
     */
    fun sliceLocalSubgraphDetailed(
        entrypoint: MethodSignature,
        hierarchy: HierarchyIndex,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        processInstantiated: Set<String>,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
        syntheticEdges: Map<MethodSignature, List<String>> = emptyMap(),
    ): LocalSliceOutcome {
        val ctx =
            PassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = syntheticEdges,
                waivers = waivers,
                seeds = PassSeeds.NONE,
                appClasses = emptySet(),
                librarySummaries = librarySummaries,
            )
        val out =
            PassRunner(
                ctx,
                initialInstantiated = processInstantiated,
                steadyStateNativeOnly = true,
                readOnlySummaries = true,
                recordWitnessParents = true,
            ).run(setOf(entrypoint))
        return LocalSliceOutcome(out.effects, out.witnessParents, out.rawSinkSites)
    }

    /** Types instantiated and classes whose methods are enqueued at the start of every pass. */
    private data class PassSeeds(
        val instantiated: Set<String>,
        val rootClasses: Set<String>,
        val seedUnconditionalReflection: Boolean = true,
    ) {
        companion object {
            val NONE = PassSeeds(emptySet(), emptySet(), seedUnconditionalReflection = false)
        }
    }

    private data class PassContext(
        val hierarchy: HierarchyIndex,
        val jdkIndex: JdkRuntimeIndex,
        val reachability: ReachabilityMetadataParser.ParsedMetadata,
        val syntheticEdges: Map<MethodSignature, List<String>>,
        val waivers: SbobWaivers,
        val seeds: PassSeeds,
        val appClasses: Set<String>,
        val librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
    )

    private data class PassOutput(
        val reachableClasses: Set<String>,
        val visitedMethods: Set<MethodSignature>,
        val instantiatedTypes: Set<String>,
        val callEdges: Map<MethodSignature, Set<MethodSignature>>,
        val proxyTuples: Set<List<String>>,
        val lambdaHosts: Set<String>,
        val effects: Set<JvmEffect>,
        val methodEffects: Map<MethodSignature, Set<JvmEffect>>,
        val escapeFindings: List<EscapeFinding>,
        val witnessParents: Map<MethodSignature, MethodSignature?>,
        val nativeMethods: Set<MethodSignature>,
        val rawSinkSites: List<RawSinkSite> = emptyList(),
        val appToLibraryEdges: List<AppLibraryBoundaryEdge> = emptyList(),
    )

    private class PassRunner(
        ctx: PassContext,
        initialInstantiated: Set<String>,
        private val steadyStateNativeOnly: Boolean,
        private val phase0SkipClasses: Set<String> = emptySet(),
        private val phase0ClinitSkipClasses: Set<String> = emptySet(),
        private val readOnlySummaries: Boolean = false,
        private val recordWitnessParents: Boolean = !steadyStateNativeOnly,
    ) {
        private val recordGraphDetails: Boolean = !steadyStateNativeOnly
        private val hierarchy = ctx.hierarchy
        private val jdkIndex = ctx.jdkIndex
        private val reachability = ctx.reachability
        private val syntheticEdges = ctx.syntheticEdges
        private val waivers = ctx.waivers
        private val seeds = ctx.seeds
        private val appClasses = ctx.appClasses
        private val librarySummaries = ctx.librarySummaries
        private val visited = HashSet<MethodSignature>()
        private val queue = ArrayDeque<MethodSignature>()
        private val witnessParents = LinkedHashMap<MethodSignature, MethodSignature?>()
        private val callEdges = LinkedHashMap<MethodSignature, MutableSet<MethodSignature>>()
        private val reachableClasses = sortedSetOf<String>()
        private val instantiatedTypes = initialInstantiated.toMutableSet()
        private val clinitDone = HashSet<String>()
        private val virtualWaitlist = HashMap<String, LinkedHashMap<MethodSignature, MethodSignature?>>()
        private val proxyTuples = LinkedHashSet<List<String>>(reachability.unconditionalProxies)
        private val lambdaHosts = sortedSetOf<String>()
        private val effects = sortedSetOf<JvmEffect>()
        private val methodEffects = LinkedHashMap<MethodSignature, MutableSet<JvmEffect>>()
        private val escapeFindings = mutableListOf<EscapeFinding>()
        private val nativeMethods = sortedSetOf<MethodSignature>()
        private val sinkMemo = HashMap<MethodSignature, Set<JvmEffect>>()
        private val jniUpcallsSeeded = HashSet<String>()
        private val rawSinkSites = mutableListOf<RawSinkSite>()
        private val appToLibraryEdges = mutableListOf<AppLibraryBoundaryEdge>()
        private var currentCursor: MethodLocationCursor = MethodLocationCursor()

        fun run(roots: Set<MethodSignature>): PassOutput {
            if (!steadyStateNativeOnly && seeds.seedUnconditionalReflection) {
                seedReflectionTargets(
                    reachability.unconditionalReflection,
                    reachability.unconditionalReflectionMethods,
                    null,
                )
                for (t in seeds.instantiated) {
                    instantiateClass(t, null)
                }
                for (cls in seeds.rootClasses) {
                    hierarchy.methodSignaturesForClass(cls).forEach { enqueueMethod(it, null) }
                }
            }
            for (root in roots) {
                enqueueMethod(root, null)
            }
            while (queue.isNotEmpty()) {
                val method = queue.removeFirst()
                analyzeMethod(method)
            }
            return PassOutput(
                nativeMethods = nativeMethods,
                reachableClasses = reachableClasses,
                visitedMethods = visited.toSortedSet(),
                instantiatedTypes = instantiatedTypes.toSortedSet(),
                callEdges = if (recordGraphDetails) callEdges.mapValues { it.value.toSet() } else emptyMap(),
                proxyTuples = proxyTuples,
                lambdaHosts = lambdaHosts,
                effects = effects,
                methodEffects = methodEffects.mapValues { it.value.toSet() },
                escapeFindings = escapeFindings,
                witnessParents = witnessParents,
                rawSinkSites = rawSinkSites,
                appToLibraryEdges = appToLibraryEdges,
            )
        }

        private fun enqueueMethod(
            sig: MethodSignature,
            caller: MethodSignature?,
        ) {
            initializeClass(sig.owner, caller)
            if (recordGraphDetails && caller != null) {
                callEdges.computeIfAbsent(caller) { LinkedHashSet() }.add(sig)
            }
            if (visited.add(sig)) {
                if (recordWitnessParents) {
                    witnessParents.putIfAbsent(sig, caller)
                }
                queue.addLast(sig)
            }
        }

        private fun allowClass(
            rawName: String,
            caller: MethodSignature?,
        ) {
            val internalName = ClassStructureTypeExtractor.stripArrayComponent(rawName) ?: return
            if (jdkIndex.classExists(internalName) || !reachableClasses.add(internalName)) {
                return
            }
            val model = hierarchy.modelOf(internalName)
            if (model != null) {
                allowRefs(ClassStructureTypeExtractor.extractDefineTimeTypes(model), caller)
                if (!steadyStateNativeOnly && !BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(internalName)) {
                    initializePresentClasses(ClassStructureTypeExtractor.extractDefineTimeAnnotationEnums(model), caller)
                }
            }
            if (!steadyStateNativeOnly && seeds.seedUnconditionalReflection) {
                triggerConditionalMetadata(internalName, caller)
            }
        }

        private fun allowRefs(
            refs: Set<String>,
            caller: MethodSignature?,
        ) {
            for (ref in refs) {
                if (hierarchy.modelOf(ref) != null) {
                    allowClass(ref, caller)
                }
            }
        }

        private fun triggerConditionalMetadata(
            internalName: String,
            caller: MethodSignature?,
        ) {
            reachability.conditionalReflectionByTrigger[internalName]?.let { targets ->
                seedReflectionTargets(
                    targets,
                    reachability.conditionalReflectionMethodsByTrigger[internalName].orEmpty(),
                    caller,
                )
            }
            reachability.conditionalProxyByTrigger[internalName]?.forEach { proxyTuples.add(it) }
        }

        private fun seedReflectionTargets(
            targets: Set<String>,
            methodsByTarget: Map<String, ReachabilityMetadataParser.ReflectiveMethodSpec>,
            caller: MethodSignature?,
        ) {
            for (target in targets) {
                if (target in reachability.instantiableReflectionTypes) {
                    instantiateReflectionTarget(target, caller)
                } else {
                    initializeClass(target, caller)
                }
                if (hierarchy.modelOf(target) == null) continue
                val spec = methodsByTarget[target] ?: continue
                for (ref in spec.explicit) {
                    hierarchy
                        .resolveReflectiveMethods(target, ref.name, ref.parameterDescriptorPrefix)
                        .forEach { enqueueReflectiveMethod(it, caller) }
                }
                if (ReachabilityMetadataParser.MethodWildcard.ALL_PUBLIC in spec.wildcards) {
                    hierarchy.resolveAllPublicMethods(target).forEach { enqueueReflectiveMethod(it, caller) }
                }
                if (ReachabilityMetadataParser.MethodWildcard.ALL_DECLARED in spec.wildcards) {
                    hierarchy.resolveAllDeclaredMethods(target).forEach { enqueueReflectiveMethod(it, caller) }
                }
            }
        }

        private fun enqueueReflectiveMethod(
            sig: MethodSignature,
            caller: MethodSignature?,
        ) {
            enqueueMethod(sig, caller)
            val flags = hierarchy.findMethod(sig)?.flags()?.flagsMask() ?: 0
            if ((flags and (ClassFile.ACC_STATIC or ClassFile.ACC_PRIVATE or ClassFile.ACC_FINAL)) == 0) {
                dispatchVirtual(sig.owner, sig, caller)
            }
        }

        private fun initializePresentClasses(
            classes: Set<String>,
            caller: MethodSignature?,
        ) {
            for (cls in classes) {
                if (hierarchy.modelOf(cls) != null) {
                    initializeClass(cls, caller)
                }
            }
        }

        private fun seedJniUpcallTargets(
            targets: List<String>,
            caller: MethodSignature,
        ) {
            for (rawTarget in targets) {
                val target = rawTarget.replace('.', '/')
                if (hierarchy.modelOf(target) != null) {
                    instantiateClass(target, caller)
                    hierarchy.methodSignaturesForClass(target).forEach { enqueueMethod(it, caller) }
                }
            }
        }

        private fun initializeClass(
            rawName: String,
            caller: MethodSignature?,
        ) {
            val internalName = ClassStructureTypeExtractor.stripArrayComponent(rawName) ?: return
            if (jdkIndex.classExists(internalName)) return
            allowClass(internalName, caller)
            if (!clinitDone.add(internalName)) return
            val model = hierarchy.modelOf(internalName)
            if (!steadyStateNativeOnly && !BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(internalName)) {
                model?.let {
                    allowRefs(ClassStructureTypeExtractor.extractLinkTimeTypes(it), caller)
                    initializePresentClasses(ClassStructureTypeExtractor.extractAnnotationEnumTypes(it), caller)
                }
                for (companion in BytecodeLookupHelpers.findJbossLoggingCompanions(internalName, hierarchy)) {
                    instantiateClass(companion, caller)
                    hierarchy.methodSignaturesForClass(companion).filter { it.name == "<init>" }.forEach { enqueueMethod(it, caller) }
                }
            }
            model?.superclass()?.ifPresent { initializeClass(it.asInternalName(), caller) }
            BytecodeLookupHelpers.findSuperinterfacesWithCode(internalName, hierarchy).forEach { initializeClass(it, caller) }
            hierarchy
                .resolveMethodHierarchy(internalName, "<clinit>", "()V")
                ?.takeIf { it.owner == internalName }
                ?.let { enqueueMethod(it, caller) }
            if (!steadyStateNativeOnly && !readOnlySummaries) {
                librarySummaries.markTouched(internalName)
            }
            if (model != null) {
                JniLibraryCatalog.findBuiltinForClass(internalName)?.let { builtin ->
                    val raw = if (steadyStateNativeOnly) builtin.steadyStateEffects else builtin.phase0Effects
                    effects.addAll(librarySummaries.cap(internalName, raw, steadyStateNativeOnly, readOnlySummaries))
                }
            }
        }

        private fun instantiateReflectionTarget(
            target: String,
            caller: MethodSignature?,
        ) {
            instantiateClass(target, caller)
            if (target !in reachability.unsafeAllocatedTypes) {
                for (ctor in hierarchy.methodSignaturesForClass(target)) {
                    if (ctor.name == "<init>") {
                        enqueueMethod(ctor, caller)
                    }
                }
            }
        }

        private fun instantiateClass(
            rawName: String,
            caller: MethodSignature?,
        ) {
            val internalName = ClassStructureTypeExtractor.stripArrayComponent(rawName) ?: return
            initializeClass(internalName, caller)
            if (!instantiatedTypes.add(internalName)) return
            for (ancestor in hierarchy.supertypesPlusSelf(internalName)) {
                val pending = virtualWaitlist[ancestor] ?: continue
                for ((sig, waitCaller) in pending) {
                    hierarchy.resolveMethodHierarchy(internalName, sig.name, sig.descriptor)?.let { resolved ->
                        enqueueMethod(resolved, waitCaller)
                    }
                }
            }
        }

        private fun allowDescriptorTypes(
            descriptor: String,
            caller: MethodSignature?,
        ) {
            if (!descriptor.contains('L')) return
            val refs = ArrayList<String>()
            ClassStructureTypeExtractor.extractDescriptorTypes(descriptor, refs)
            for (ref in refs) {
                if (hierarchy.modelOf(ref) != null) allowClass(ref, caller)
            }
        }

        private fun analyzeMethod(sig: MethodSignature) {
            if (BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(sig.owner)) return
            val model = hierarchy.findMethod(sig) ?: return
            val isNative = (model.flags().flagsMask() and ClassFile.ACC_NATIVE) != 0
            if (isNative && !jdkIndex.classExists(sig.owner)) {
                handleNativeMethod(sig)
            }
            val skipPhase0Body =
                steadyStateNativeOnly &&
                    !isNative &&
                    (
                        sig.owner in phase0SkipClasses ||
                            (sig.name == "<clinit>" && sig.owner in phase0ClinitSkipClasses)
                    )
            val code =
                if (skipPhase0Body) {
                    null
                } else {
                    syntheticEdges[sig]?.forEach { target ->
                        instantiateClass(target, sig)
                        hierarchy.methodSignaturesForClass(target).forEach { enqueueMethod(it, sig) }
                    }
                    model.code().orElse(null)
                }
                    ?: return
            val elements = code.elementList()
            val cursor = MethodLocationCursor()
            currentCursor = cursor
            for (index in elements.indices) {
                val el = elements[index]
                if (el is LineNumber) {
                    cursor.lineNumber = el.line()
                }
                inspectElement(sig, elements, index)
                if (el is Instruction) {
                    cursor.bytecodeIndex += el.sizeInBytes()
                }
            }
        }

        private fun handleNativeMethod(sig: MethodSignature) {
            nativeMethods.add(sig)
            val jniModel = JniLibraryCatalog.resolveForNativeMethod(sig.toString(), waivers)
            if (jniModel == null) {
                escapeFindings.add(
                    EscapeFinding(
                        type = EscapeType.UNMODELED_NATIVE,
                        caller = sig,
                        detail = "Unmodeled ACC_NATIVE method $sig",
                        isApplicationCode = sig.owner in appClasses,
                    ),
                )
            } else {
                val fx = if (steadyStateNativeOnly) jniModel.steadyStateEffects else jniModel.phase0Effects
                val isBuiltin = JniLibraryCatalog.findBuiltinForClass(sig.owner) != null
                recordEffects(
                    caller = sig,
                    fx = fx,
                    bypassSummaryCap = !isBuiltin,
                    sinkCallee = sig,
                    originKind = if (isBuiltin) SinkOriginKind.JNI_BUILTIN else SinkOriginKind.JNI_WAIVER,
                    bci = 0,
                    lineNumber = null,
                    occurrence = 0,
                )
                if (!steadyStateNativeOnly &&
                    jniModel.jniUpcallTargets.isNotEmpty() &&
                    jniUpcallsSeeded.add(jniModel.catalogId)
                ) {
                    seedJniUpcallTargets(jniModel.jniUpcallTargets, sig)
                }
            }
        }

        private fun inspectElement(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
        ) {
            val el = elements[index]
            when {
                el is NewObjectInstruction -> instantiateClass(el.className().asInternalName(), caller)
                el is NewReferenceArrayInstruction -> instantiateClass(el.componentType().asInternalName(), caller)
                el is NewMultiArrayInstruction -> instantiateClass(el.arrayType().asInternalName(), caller)
                el is TypeCheckInstruction -> allowClass(el.type().asInternalName(), caller)
                el is FieldInstruction -> handleFieldInstruction(caller, el)
                el is ExceptionCatch -> el.catchType().ifPresent { allowClass(it.asInternalName(), caller) }
                el is ConstantInstruction -> handleConstantInstruction(caller, el)
                el is InvokeDynamicInstruction -> handleInvokeDynamic(caller, el)
                el is InvokeInstruction -> handleInvoke(caller, elements, index, el)
            }
        }

        private fun handleFieldInstruction(
            caller: MethodSignature,
            el: FieldInstruction,
        ) {
            val op = el.opcode().name
            if (op == "GETSTATIC" || op == "PUTSTATIC") {
                initializeClass(el.owner().asInternalName(), caller)
            } else {
                allowClass(el.owner().asInternalName(), caller)
            }
            allowDescriptorTypes(el.typeSymbol().descriptorString(), caller)
        }

        private fun handleConstantInstruction(
            caller: MethodSignature,
            el: ConstantInstruction,
        ) {
            when (val value = el.constantValue()) {
                is ClassDesc -> if (!value.isPrimitive) allowClass(value.descriptorString(), caller)
                is DirectMethodHandleDesc -> handleDirectMethodHandleArg(caller, value)
                else -> {}
            }
        }

        private fun handleInvokeDynamic(
            caller: MethodSignature,
            el: InvokeDynamicInstruction,
        ) {
            allowDescriptorTypes(el.typeSymbol().descriptorString(), caller)
            val owner = BytecodeLookupHelpers.descriptorToInternal(el.bootstrapMethod().owner().descriptorString())
            if (owner in BytecodeLookupHelpers.bootstrapHiddenHostOwners) {
                lambdaHosts.add(caller.owner)
            }
            for (arg in el.bootstrapArgs()) {
                when {
                    arg is DirectMethodHandleDesc -> handleDirectMethodHandleArg(caller, arg)
                    arg is MethodTypeDesc -> allowDescriptorTypes(arg.descriptorString(), caller)
                    arg is ClassDesc && !arg.isPrimitive -> allowClass(arg.descriptorString(), caller)
                }
            }
        }

        private fun handleDirectMethodHandleArg(
            caller: MethodSignature,
            arg: DirectMethodHandleDesc,
        ) {
            allowDescriptorTypes(arg.lookupDescriptor(), caller)
            val owner = BytecodeLookupHelpers.descriptorToInternal(arg.owner().descriptorString())
            val target = MethodSignature(owner, arg.methodName(), arg.lookupDescriptor())
            when (checkNotNull(arg.kind())) {
                Kind.CONSTRUCTOR -> {
                    instantiateClass(owner, caller)
                    checkMethodHandleSinkAndEscapes(caller, target)
                    enqueueMethod(target, caller)
                }
                Kind.VIRTUAL, Kind.INTERFACE_VIRTUAL -> {
                    allowClass(owner, caller)
                    checkMethodHandleSinkAndEscapes(caller, target)
                    dispatchVirtual(owner, target, caller)
                    enqueueMethod(target, caller)
                }
                Kind.STATIC, Kind.INTERFACE_STATIC, Kind.SPECIAL, Kind.INTERFACE_SPECIAL -> {
                    checkMethodHandleSinkAndEscapes(caller, target)
                    enqueueMethod(target, caller)
                }
                Kind.STATIC_GETTER, Kind.STATIC_SETTER -> initializeClass(owner, caller)
                Kind.GETTER, Kind.SETTER -> allowClass(owner, caller)
            }
        }

        private fun checkMethodHandleSinkAndEscapes(
            caller: MethodSignature,
            target: MethodSignature,
        ) {
            val isBuiltinFfi =
                target.owner == "java/lang/foreign/Linker" &&
                    target.name == "downcallHandle" &&
                    JniLibraryCatalog.findBuiltinFfi(caller.toString()) != null
            val bci = currentCursor.bytecodeIndex
            val line = currentCursor.lineNumber
            if (!isBuiltinFfi) {
                inheritedSinkEffects(target).takeIf { it.isNotEmpty() }?.let {
                    recordEffects(caller, it, sinkCallee = target, originKind = SinkOriginKind.JDK_METHOD_HANDLE, bci = bci, lineNumber = line)
                }
            }
            if (SinkCatalog.isConfigurableOpenChannel(target) || SinkCatalog.isConfigurableRandomAccessFile(target)) {
                recordEffects(
                    caller,
                    setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    sinkCallee = target,
                    originKind = SinkOriginKind.JDK_METHOD_HANDLE,
                    bci = bci,
                    lineNumber = line,
                )
            }
            BytecodeLookupHelpers.classifyMethodHandleEscape(caller, target)?.let { outcome ->
                applyEscapeOutcome(caller, outcome, target)
            }
        }

        private fun handleInvoke(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            el: InvokeInstruction,
        ) {
            val owner = el.owner().asInternalName()
            val name = el.name().stringValue()
            val desc = el.typeSymbol().descriptorString()
            val callee = MethodSignature(owner, name, desc)
            if (el.opcode().name == "INVOKESTATIC") {
                initializeClass(owner, caller)
            } else {
                allowClass(owner, caller)
            }
            allowDescriptorTypes(desc, caller)

            val occ = currentCursor.nextOccurrence(callee)
            if (caller.owner in appClasses && !jdkIndex.classExists(owner) && owner !in appClasses) {
                appToLibraryEdges.add(
                    AppLibraryBoundaryEdge(caller, callee, currentCursor.bytecodeIndex, currentCursor.lineNumber, occ),
                )
            }
            checkSinkAndEscapes(caller, elements, index, callee, occ)

            if (el.opcode().name == "INVOKESTATIC" || el.opcode().name == "INVOKESPECIAL") {
                hierarchy.resolveMethodHierarchy(owner, name, desc)?.let { enqueueMethod(it, caller) }
            } else {
                dispatchVirtual(owner, callee, caller)
            }
        }

        private fun dispatchVirtual(
            owner: String,
            callee: MethodSignature,
            caller: MethodSignature?,
        ) {
            val waitForOwner = virtualWaitlist.computeIfAbsent(owner) { LinkedHashMap() }
            if (waitForOwner.containsKey(callee)) {
                if (recordGraphDetails && caller != null) {
                    callEdges.computeIfAbsent(caller) { LinkedHashSet() }.add(callee)
                }
                return
            }
            waitForOwner[callee] = caller
            dispatchToInstantiatedSubtypes(owner, callee.name, callee.descriptor, caller)
        }

        private fun dispatchToInstantiatedSubtypes(
            owner: String,
            name: String,
            desc: String,
            caller: MethodSignature?,
        ) {
            if (owner in instantiatedTypes) {
                hierarchy.resolveMethodHierarchy(owner, name, desc)?.let { enqueueMethod(it, caller) }
            }
            val subtypes = hierarchy.subtypesOf(owner)
            val (candidates, filterSet) =
                if (subtypes.size <= instantiatedTypes.size) subtypes to instantiatedTypes else instantiatedTypes to subtypes
            for (cls in candidates) {
                if (cls in filterSet) hierarchy.resolveMethodHierarchy(cls, name, desc)?.let { enqueueMethod(it, caller) }
            }
        }

        private fun checkSinkAndEscapes(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            callee: MethodSignature,
            occurrence: Int,
        ) {
            val isBuiltinFfi =
                callee.owner == "java/lang/foreign/Linker" &&
                    callee.name == "downcallHandle" &&
                    JniLibraryCatalog.findBuiltinFfi(caller.toString()) != null
            val bci = currentCursor.bytecodeIndex
            val line = currentCursor.lineNumber
            if (!isBuiltinFfi) {
                inheritedSinkEffects(callee).takeIf { it.isNotEmpty() }?.let {
                    recordEffects(caller, it, sinkCallee = callee, originKind = SinkOriginKind.JDK_CATALOG, bci = bci, lineNumber = line, occurrence = occurrence)
                }
            }
            if (SinkCatalog.isConfigurableOpenChannel(callee)) {
                recordEffects(
                    caller,
                    BytecodeLookupHelpers.classifyChannelOpenEffects(elements, index),
                    sinkCallee = callee,
                    originKind = SinkOriginKind.JDK_CATALOG,
                    bci = bci,
                    lineNumber = line,
                    occurrence = occurrence,
                )
            }
            if (SinkCatalog.isConfigurableRandomAccessFile(callee)) {
                recordEffects(
                    caller,
                    BytecodeLookupHelpers.classifyRandomAccessFileMode(elements, index),
                    sinkCallee = callee,
                    originKind = SinkOriginKind.JDK_CATALOG,
                    bci = bci,
                    lineNumber = line,
                    occurrence = occurrence,
                )
            }
            StaticProxyTupleExtractor.collectIfProxyCall(callee, elements, index, hierarchy, proxyTuples)
            checkEscapeCallSite(caller, elements, index, callee)
        }

        /**
         * Exact catalog effects for [callee], or for the same name/descriptor declared on a supertype of its owner
         * (constructors are never inherited). javac emits the static receiver type as owner, so
         * `SSLSocketFactory.createSocket(String,int)` must resolve to the `SocketFactory` declaration.
         */
        private fun inheritedSinkEffects(callee: MethodSignature): Set<JvmEffect> =
            sinkMemo.getOrPut(callee) {
                val direct = SinkCatalog.effectsForExactCall(callee)
                if (direct.isNotEmpty() || callee.name == "<init>") {
                    direct
                } else {
                    BytecodeLookupHelpers.walkSupertypesForSink(callee, hierarchy)
                }
            }

        private fun checkEscapeCallSite(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            callee: MethodSignature,
        ) {
            val outcome = BytecodeLookupHelpers.classifyEscapeCallSite(caller, elements, index, callee, hierarchy) ?: return
            applyEscapeOutcome(caller, outcome, callee)
        }

        private fun applyEscapeOutcome(
            caller: MethodSignature,
            outcome: BytecodeLookupHelpers.EscapeCallOutcome,
            callee: MethodSignature,
        ) {
            when (outcome) {
                is BytecodeLookupHelpers.EscapeCallOutcome.InstantiateTarget ->
                    instantiateClass(outcome.internalName, caller)
                is BytecodeLookupHelpers.EscapeCallOutcome.BuiltinFfi ->
                    recordEffects(
                        caller,
                        if (steadyStateNativeOnly) outcome.model.steadyStateEffects else outcome.model.phase0Effects,
                        sinkCallee = callee,
                        originKind = SinkOriginKind.FFI_DOWNCALL,
                        bci = currentCursor.bytecodeIndex,
                        lineNumber = currentCursor.lineNumber,
                    )
                is BytecodeLookupHelpers.EscapeCallOutcome.UnboundEscape -> {
                    escapeFindings.add(EscapeFinding(outcome.type, caller, outcome.detail, caller.owner in appClasses))
                    outcome.waiverKind?.let { applyWaiverDeclaredEffects(caller, it, callee) }
                }
            }
        }

        private fun applyWaiverDeclaredEffects(
            caller: MethodSignature,
            escapeKind: io.mazewall.sbob.schema.EscapeKind,
            callee: MethodSignature,
        ) {
            val callerStr = caller.toString()
            for (waiver in waivers.waivers) {
                if (waiver.escapeKind == escapeKind && waiver.caller == callerStr) {
                    recordEffects(
                        caller,
                        waiver.declaredEffects,
                        bypassSummaryCap = true,
                        sinkCallee = callee,
                        originKind = if (escapeKind == io.mazewall.sbob.schema.EscapeKind.FFI_DOWNCALL) {
                            SinkOriginKind.FFI_DOWNCALL
                        } else {
                            SinkOriginKind.JDK_CATALOG
                        },
                        bci = currentCursor.bytecodeIndex,
                        lineNumber = currentCursor.lineNumber,
                    )
                }
            }
        }

        private fun recordEffects(
            caller: MethodSignature,
            fx: Set<JvmEffect>,
            bypassSummaryCap: Boolean = false,
            sinkCallee: MethodSignature? = null,
            originKind: SinkOriginKind = SinkOriginKind.JDK_CATALOG,
            bci: Int = currentCursor.bytecodeIndex,
            lineNumber: Int? = currentCursor.lineNumber,
            occurrence: Int = 0,
        ) {
            val effective =
                if (bypassSummaryCap) {
                    fx
                } else {
                    librarySummaries.cap(caller.owner, fx, steadyStateNativeOnly, readOnlySummaries)
                }
            val capped = if (bypassSummaryCap) emptySet() else fx.filter { it !in effective }.toSet()
            if (sinkCallee != null && (effective.isNotEmpty() || capped.isNotEmpty())) {
                rawSinkSites.add(RawSinkSite(caller, sinkCallee, bci, lineNumber, occurrence, originKind, fx, effective, capped))
            }
            if (effective.isNotEmpty()) {
                effects.addAll(effective)
                methodEffects.computeIfAbsent(caller) { sortedSetOf() }.addAll(effective)
            }
        }
    }
}
