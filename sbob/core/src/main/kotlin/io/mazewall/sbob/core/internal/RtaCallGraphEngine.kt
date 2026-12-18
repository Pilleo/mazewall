package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.CallGraphView
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeElement
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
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
        val classMethodsIndex: Map<String, Set<MethodSignature>>,
        val classHierarchy: HierarchyIndex,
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
            )

        val phaseARoots = AotBeanGraphExtractor.collectPhaseARoots(aotGraph, logging, hierarchy)
        val passA =
            PassRunner(
                ctx,
                initialInstantiated = aotGraph.phaseAInstantiatedClasses,
                steadyStateNativeOnly = false,
            ).run(phaseARoots)

        val phase0SplitClasses = JniLibraryCatalog.collectPhase0PreInitClasses(passA.reachableClasses, passA.nativeMethods, waivers, splitOnly = true)
        val phaseBRoots = AotBeanGraphExtractor.collectPhaseBRoots(aotGraph, passA.reachableClasses, hierarchy)
        val passB =
            PassRunner(
                ctx,
                initialInstantiated = passA.instantiatedTypes,
                steadyStateNativeOnly = true,
                phase0SkipClasses = phase0SplitClasses,
            ).run(phaseBRoots)

        val phaseAEffects = passA.effects.toMutableSet()
        val phaseBEffects = passB.effects.toMutableSet()
        if (logging.usesFileAppender) {
            phaseAEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            phaseBEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
        val nativeMethods = (passA.nativeMethods + passB.nativeMethods).toSortedSet()
        val preInit = JniLibraryCatalog.collectPhase0PreInitClasses(passA.reachableClasses, nativeMethods, waivers)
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
            classMethodsIndex = hierarchy.allMethodSignaturesMap(),
            classHierarchy = hierarchy,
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
    ): Set<JvmEffect> {
        val ctx =
            PassContext(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = emptyMap(),
                waivers = waivers,
                seeds = PassSeeds.NONE,
                appClasses = emptySet(),
            )
        return PassRunner(ctx, initialInstantiated = processInstantiated, steadyStateNativeOnly = true).run(setOf(entrypoint)).effects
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
    )

    private class PassRunner(
        ctx: PassContext,
        initialInstantiated: Set<String>,
        private val steadyStateNativeOnly: Boolean,
        private val phase0SkipClasses: Set<String> = emptySet(),
    ) {
        private val hierarchy = ctx.hierarchy
        private val jdkIndex = ctx.jdkIndex
        private val reachability = ctx.reachability
        private val syntheticEdges = ctx.syntheticEdges
        private val waivers = ctx.waivers
        private val seeds = ctx.seeds
        private val appClasses = ctx.appClasses
        private val visited = HashSet<MethodSignature>()
        private val queue = ArrayDeque<MethodSignature>()
        private val witnessParents = LinkedHashMap<MethodSignature, MethodSignature?>()
        private val callEdges = LinkedHashMap<MethodSignature, MutableSet<MethodSignature>>()
        private val reachableClasses = sortedSetOf<String>()
        private val instantiatedTypes = initialInstantiated.toMutableSet()
        private val clinitDone = HashSet<String>()
        private val virtualWaitlist = HashMap<String, MutableSet<Pair<MethodSignature, MethodSignature>>>()
        private val proxyTuples = LinkedHashSet<List<String>>(reachability.unconditionalProxies)
        private val lambdaHosts = sortedSetOf<String>()
        private val effects = sortedSetOf<JvmEffect>()
        private val methodEffects = LinkedHashMap<MethodSignature, MutableSet<JvmEffect>>()
        private val escapeFindings = mutableListOf<EscapeFinding>()
        private val nativeMethods = sortedSetOf<MethodSignature>()
        private val sinkMemo = HashMap<MethodSignature, Set<JvmEffect>>()
        private val jniUpcallsSeeded = HashSet<String>()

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
            }
            for (cls in seeds.rootClasses) {
                hierarchy.methodSignaturesForClass(cls).forEach { enqueueMethod(it, null) }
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
                callEdges = callEdges.mapValues { it.value.toSet() },
                proxyTuples = proxyTuples,
                lambdaHosts = lambdaHosts,
                effects = effects,
                methodEffects = methodEffects.mapValues { it.value.toSet() },
                escapeFindings = escapeFindings,
                witnessParents = witnessParents,
            )
        }

        private fun enqueueMethod(
            sig: MethodSignature,
            caller: MethodSignature?,
        ) {
            initializeClass(sig.owner, caller)
            if (caller != null) {
                callEdges.computeIfAbsent(caller) { sortedSetOf() }.add(sig)
            }
            if (visited.add(sig)) {
                witnessParents.putIfAbsent(sig, caller)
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
            methodsByTarget: Map<String, Set<ReachabilityMetadataParser.ReflectiveMethodRef>>,
            caller: MethodSignature?,
        ) {
            for (target in targets) {
                if (target in reachability.instantiableReflectionTypes) {
                    instantiateReflectionTarget(target, caller)
                } else {
                    initializeClass(target, caller)
                }
                if (hierarchy.modelOf(target) == null) continue
                for (ref in methodsByTarget[target].orEmpty()) {
                    hierarchy
                        .resolveReflectiveMethods(target, ref.name, ref.parameterDescriptorPrefix)
                        .forEach { enqueueMethod(it, caller) }
                }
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
            if (jdkIndex.classExists(internalName)) {
                return
            }
            allowClass(internalName, caller)
            if (!clinitDone.add(internalName)) {
                return
            }
            if (!steadyStateNativeOnly && !BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(internalName)) {
                hierarchy.modelOf(internalName)?.let { model ->
                    allowRefs(ClassStructureTypeExtractor.extractLinkTimeTypes(model), caller)
                    initializePresentClasses(ClassStructureTypeExtractor.extractAnnotationEnumTypes(model), caller)
                }
            }
            hierarchy.modelOf(internalName)?.superclass()?.ifPresent { sup ->
                initializeClass(sup.asInternalName(), caller)
            }
            hierarchy.resolveMethodHierarchy(internalName, "<clinit>", "()V")?.let { clinit ->
                if (clinit.owner == internalName) {
                    enqueueMethod(clinit, caller)
                }
            }
            JniLibraryCatalog.findBuiltinForClass(internalName)?.let { model ->
                effects.addAll(if (steadyStateNativeOnly) model.steadyStateEffects else model.phase0Effects)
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
            if (!instantiatedTypes.add(internalName)) {
                return
            }
            for (ancestor in hierarchy.supertypesPlusSelf(internalName)) {
                val pending = virtualWaitlist[ancestor] ?: continue
                for ((waitCaller, sig) in pending) {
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
            if (!descriptor.contains('L')) {
                return
            }
            val refs = ArrayList<String>()
            ClassStructureTypeExtractor.extractDescriptorTypes(descriptor, refs)
            for (ref in refs) {
                if (hierarchy.modelOf(ref) != null) {
                    allowClass(ref, caller)
                }
            }
        }

        private fun analyzeMethod(sig: MethodSignature) {
            if (BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(sig.owner)) {
                return
            }
            val model = hierarchy.findMethod(sig) ?: return
            val isNative = (model.flags().flagsMask() and ClassFile.ACC_NATIVE) != 0
            if (isNative && !jdkIndex.classExists(sig.owner)) {
                handleNativeMethod(sig)
            }
            val code =
                if (steadyStateNativeOnly && !isNative && sig.owner in phase0SkipClasses) {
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
            for (index in elements.indices) {
                inspectElement(sig, elements, index)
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
                recordEffects(sig, fx)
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
            val value = el.constantValue()
            if (value is ClassDesc && !value.isPrimitive) {
                allowClass(value.descriptorString(), caller)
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
                    enqueueMethod(target, caller)
                }
                Kind.VIRTUAL, Kind.INTERFACE_VIRTUAL -> {
                    allowClass(owner, caller)
                    virtualWaitlist.computeIfAbsent(owner) { HashSet() }.add(caller to target)
                    dispatchToInstantiatedSubtypes(owner, target.name, target.descriptor, caller)
                    enqueueMethod(target, caller)
                }
                Kind.STATIC, Kind.INTERFACE_STATIC, Kind.SPECIAL, Kind.INTERFACE_SPECIAL -> enqueueMethod(target, caller)
                Kind.STATIC_GETTER, Kind.STATIC_SETTER -> initializeClass(owner, caller)
                Kind.GETTER, Kind.SETTER -> allowClass(owner, caller)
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

            checkSinkAndEscapes(caller, elements, index, callee)

            if (el.opcode().name == "INVOKESTATIC" || el.opcode().name == "INVOKESPECIAL") {
                hierarchy.resolveMethodHierarchy(owner, name, desc)?.let { enqueueMethod(it, caller) }
            } else {
                virtualWaitlist.computeIfAbsent(owner) { HashSet() }.add(caller to callee)
                dispatchToInstantiatedSubtypes(owner, name, desc, caller)
            }
        }

        private fun dispatchToInstantiatedSubtypes(
            owner: String,
            name: String,
            desc: String,
            caller: MethodSignature,
        ) {
            if (owner in instantiatedTypes) {
                hierarchy.resolveMethodHierarchy(owner, name, desc)?.let { enqueueMethod(it, caller) }
            }
            val subtypes = hierarchy.subtypesOf(owner)
            if (subtypes.size <= instantiatedTypes.size) {
                for (sub in subtypes) {
                    if (sub in instantiatedTypes) {
                        hierarchy.resolveMethodHierarchy(sub, name, desc)?.let { enqueueMethod(it, caller) }
                    }
                }
            } else {
                for (concrete in instantiatedTypes) {
                    if (concrete in subtypes) {
                        hierarchy.resolveMethodHierarchy(concrete, name, desc)?.let { enqueueMethod(it, caller) }
                    }
                }
            }
        }

        private fun checkSinkAndEscapes(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            callee: MethodSignature,
        ) {
            val sinkFx = inheritedSinkEffects(callee)
            if (sinkFx.isNotEmpty()) {
                recordEffects(caller, sinkFx)
            }
            if (SinkCatalog.isConfigurableOpenChannel(callee)) {
                recordEffects(caller, BytecodeLookupHelpers.classifyChannelOpenEffects(elements, index))
            }
            if (SinkCatalog.isConfigurableRandomAccessFile(callee)) {
                recordEffects(caller, BytecodeLookupHelpers.classifyRandomAccessFileMode(elements, index))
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
            if (caller.owner.startsWith("io/mazewall/sbob/spring/")) {
                return
            }
            val isApp = caller.owner in appClasses
            when {
                callee.owner == "java/lang/Class" && callee.name == "forName" ->
                    inspectClassForName(caller, elements, index, callee, isApp)
                callee.owner == "org/springframework/util/ClassUtils" &&
                    callee.name in BytecodeLookupHelpers.springClassUtilsLookupMethods ->
                    inspectSpringClassUtils(caller, elements, index, callee, isApp)
                BytecodeLookupHelpers.isDefineClassCall(callee) ->
                    escapeFindings.add(EscapeFinding(EscapeType.DYNAMIC_DEFINE_CLASS, caller, "Dynamic defineClass via $callee", isApp))
                BytecodeLookupHelpers.isUnsafeJacksonCall(callee) ->
                    escapeFindings.add(
                        EscapeFinding(EscapeType.UNSAFE_JACKSON_TYPING, caller, "Unsafe Jackson default typing via $callee", isApp),
                    )
                callee.owner == "java/lang/foreign/Linker" && callee.name == "downcallHandle" -> {
                    escapeFindings.add(EscapeFinding(EscapeType.FFI_DOWNCALL, caller, "Foreign linker downcallHandle in $caller", isApp))
                    applyWaiverDeclaredEffects(caller, io.mazewall.sbob.schema.EscapeKind.FFI_DOWNCALL)
                }
            }
        }

        private fun inspectClassForName(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            callee: MethodSignature,
            isApp: Boolean,
        ) {
            val constantTarget = BytecodeLookupHelpers.resolveForNameConstant(callee.descriptor, elements, index)
            if (constantTarget != null) {
                instantiateClass(constantTarget.replace('.', '/'), caller)
            } else {
                escapeFindings.add(
                    EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, caller, "Non-constant Class.forName in $caller", isApp),
                )
                applyWaiverDeclaredEffects(caller, io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME)
            }
        }

        private fun inspectSpringClassUtils(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            callee: MethodSignature,
            isApp: Boolean,
        ) {
            val constantTarget = BytecodeLookupHelpers.findConstantClassNameInArgs(elements, index)
            if (constantTarget != null) {
                val internalName = constantTarget.replace('.', '/')
                if (callee.name != "isPresent" || hierarchy.modelOf(internalName) != null) {
                    instantiateClass(internalName, caller)
                }
            } else if (callee.name != "isPresent") {
                escapeFindings.add(
                    EscapeFinding(EscapeType.DYNAMIC_CLASS_FOR_NAME, caller, "Non-constant ClassUtils.${callee.name} in $caller", isApp),
                )
                applyWaiverDeclaredEffects(caller, io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME)
            }
        }

        private fun applyWaiverDeclaredEffects(
            caller: MethodSignature,
            escapeKind: io.mazewall.sbob.schema.EscapeKind,
        ) {
            val callerStr = caller.toString()
            for (waiver in waivers.waivers) {
                if (waiver.escapeKind == escapeKind && waiver.caller == callerStr) {
                    recordEffects(caller, waiver.declaredEffects)
                }
            }
        }

        private fun recordEffects(
            caller: MethodSignature,
            fx: Set<JvmEffect>,
        ) {
            if (fx.isNotEmpty()) {
                effects.addAll(fx)
                methodEffects.computeIfAbsent(caller) { sortedSetOf() }.addAll(fx)
            }
        }
    }
}
