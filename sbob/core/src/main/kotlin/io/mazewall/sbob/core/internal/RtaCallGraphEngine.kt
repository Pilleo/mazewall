package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.CallGraphView
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeElement
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.NewReferenceArrayInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Stage 3 Two-Pass Rapid Type Analysis (RTA) engine built on OpenJDK 25 `java.lang.classfile`.
 */
internal object RtaCallGraphEngine {
    private const val OPEN_OPTION_LOOKBACK = 20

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
        val syntheticReflectiveEdges = buildSyntheticReflectionMap(aotGraph, waivers)
        val jniUpcallTypes = reachability.jniTypes.filter { hierarchy.modelOf(it) != null }.toSortedSet()
        val seeds =
            PassSeeds(
                instantiated = (aotGraph.serviceProviderClasses + jniUpcallTypes).filter { hierarchy.modelOf(it) != null }.toSortedSet(),
                rootClasses = jniUpcallTypes,
            )

        val phaseARoots = collectPhaseARoots(aotGraph, logging, hierarchy)
        val passA =
            PassRunner(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = syntheticReflectiveEdges,
                waivers = waivers,
                initialInstantiated = sortedSetOf(),
                steadyStateNativeOnly = false,
                seeds = seeds,
            ).run(phaseARoots)

        val phaseBRoots = collectPhaseBRoots(aotGraph, passA.reachableClasses, hierarchy)
        val passB =
            PassRunner(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = syntheticReflectiveEdges,
                waivers = waivers,
                initialInstantiated = passA.instantiatedTypes,
                steadyStateNativeOnly = true,
                seeds = seeds,
            ).run(phaseBRoots)

        val phaseAEffects = passA.effects.toMutableSet()
        val phaseBEffects = passB.effects.toMutableSet()
        if (logging.usesFileAppender) {
            phaseAEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            phaseBEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
        val nativeMethods = (passA.nativeMethods + passB.nativeMethods).toSortedSet()
        val preInit = collectPhase0PreInitClasses(passA.reachableClasses, nativeMethods, waivers)
        val view =
            RtaCallGraphView(
                reachableClasses = passA.reachableClasses,
                phaseAMethods = passA.visitedMethods,
                phaseBMethods = passB.visitedMethods,
                callEdges = passA.callEdges,
                instantiatedTypes = passA.instantiatedTypes,
                dynamicProxyTuples = passA.proxyTuples,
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
        val runner =
            PassRunner(
                hierarchy = hierarchy,
                jdkIndex = jdkIndex,
                reachability = reachability,
                syntheticEdges = emptyMap(),
                waivers = waivers,
                initialInstantiated = processInstantiated,
                steadyStateNativeOnly = true,
            )
        return runner.run(setOf(entrypoint)).effects
    }

    private fun buildSyntheticReflectionMap(
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        waivers: SbobWaivers,
    ): Map<MethodSignature, List<String>> {
        val combined = linkedMapOf<MethodSignature, MutableList<String>>()
        for ((sig, targets) in aotGraph.reflectiveCallerBindings) {
            combined.computeIfAbsent(sig) { mutableListOf() }.addAll(targets)
        }
        for (waiver in waivers.waivers) {
            if (waiver.escapeKind == io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME &&
                waiver.allowedTargets.isNotEmpty()
            ) {
                val callerSig =
                    runCatching { MethodSignature.parse(waiver.caller) }.getOrNull()
                        ?: throw SbobFailureException(
                            ExitCode.ERR_INVALID_CONFIGURATION,
                            "Waiver '${waiver.id}' has malformed caller signature '${waiver.caller}'",
                        )
                combined.computeIfAbsent(callerSig) { mutableListOf() }.addAll(waiver.allowedTargets)
            }
        }
        return combined
    }

    private fun collectPhaseARoots(
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        hierarchy: HierarchyIndex,
    ): Set<MethodSignature> {
        val roots = sortedSetOf<MethodSignature>()
        val seedClasses = aotGraph.phaseARootClasses + logging.referencedClassesInternal
        for (cls in seedClasses) {
            roots.addAll(hierarchy.methodSignaturesForClass(cls))
        }
        roots.addAll(aotGraph.phaseBRootMethods)
        return roots
    }

    private fun collectPhaseBRoots(
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        reachableClasses: Set<String>,
        hierarchy: HierarchyIndex,
    ): Set<MethodSignature> {
        val roots = sortedSetOf<MethodSignature>()
        roots.addAll(aotGraph.phaseBRootMethods)
        val nettyWorkers = listOf(
            "io/netty/channel/SingleThreadIoEventLoop",
            "io/netty/channel/nio/NioIoHandler",
            "io/netty/channel/epoll/EpollIoHandler",
            "io/netty/channel/uring/IoUringIoHandler",
            "io/netty/channel/epoll/EpollEventLoop",
            "io/netty/channel/nio/NioEventLoop",
        )
        for (worker in nettyWorkers) {
            if (worker in reachableClasses) {
                roots.addAll(hierarchy.methodSignaturesForClass(worker))
            }
        }
        return roots
    }

    private fun collectPhase0PreInitClasses(
        reachableClasses: Set<String>,
        nativeMethods: Set<MethodSignature>,
        waivers: SbobWaivers,
    ): Set<String> {
        val result = sortedSetOf<String>()
        for (model in JniLibraryCatalog.builtinModels) {
            val preInit = model.phase0PreInitClass ?: continue
            if (reachableClasses.any { it.startsWith(model.classPrefix) }) {
                result.add(preInit)
            }
        }
        for (native in nativeMethods) {
            JniLibraryCatalog.resolveWaiver(native.toString(), waivers)?.phase0PreInitClass?.let(result::add)
        }
        return result
    }

    /** Types instantiated and classes whose methods are enqueued at the start of every pass. */
    private data class PassSeeds(
        val instantiated: Set<String>,
        val rootClasses: Set<String>,
    ) {
        companion object {
            val NONE = PassSeeds(emptySet(), emptySet())
        }
    }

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
        private val hierarchy: HierarchyIndex,
        private val jdkIndex: JdkRuntimeIndex,
        private val reachability: ReachabilityMetadataParser.ParsedMetadata,
        private val syntheticEdges: Map<MethodSignature, List<String>>,
        private val waivers: SbobWaivers,
        initialInstantiated: Set<String>,
        private val steadyStateNativeOnly: Boolean,
        private val seeds: PassSeeds = PassSeeds.NONE,
    ) {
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

        fun run(roots: Set<MethodSignature>): PassOutput {
            for (t in reachability.unconditionalReflection) {
                if (t in reachability.unsafeAllocatedTypes) {
                    instantiateClass(t, null)
                } else {
                    markClassReachable(t, null)
                }
            }
            for (t in seeds.instantiated) {
                instantiateClass(t, null)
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
            markClassReachable(sig.owner, caller)
            if (caller != null) {
                callEdges.computeIfAbsent(caller) { sortedSetOf() }.add(sig)
            }
            if (visited.add(sig)) {
                witnessParents.putIfAbsent(sig, caller)
                queue.addLast(sig)
            }
        }

        private fun markClassReachable(
            internalName: String,
            caller: MethodSignature?,
        ) {
            if (internalName.startsWith('[') || jdkIndex.classExists(internalName)) {
                return
            }
            if (reachableClasses.add(internalName) && clinitDone.add(internalName)) {
                propagateClassReachabilityMetadata(internalName, caller)
            }
        }

        private fun propagateClassReachabilityMetadata(
            internalName: String,
            caller: MethodSignature?,
        ) {
            hierarchy.resolveMethodHierarchy(internalName, "<clinit>", "()V")?.let { clinit ->
                if (clinit.owner == internalName) {
                    enqueueMethod(clinit, caller)
                }
            }
            reachability.conditionalReflectionByTrigger[internalName]?.forEach { target ->
                if (target in reachability.unsafeAllocatedTypes) {
                    instantiateClass(target, caller)
                } else {
                    markClassReachable(target, caller)
                }
            }
            reachability.conditionalProxyByTrigger[internalName]?.forEach { proxyTuples.add(it) }
            JniLibraryCatalog.findBuiltinForClass(internalName)?.let { model ->
                effects.addAll(if (steadyStateNativeOnly) model.steadyStateEffects else model.phase0Effects)
            }
        }

        private fun instantiateClass(
            internalName: String,
            caller: MethodSignature?,
        ) {
            markClassReachable(internalName, caller)
            if (!instantiatedTypes.add(internalName)) {
                return
            }
            val pending = virtualWaitlist.entries
                .filter { (base, _) -> isSubtypeOrSame(internalName, base) }
                .flatMap { it.value }
            for ((waitCaller, sig) in pending) {
                hierarchy.resolveMethodHierarchy(internalName, sig.name, sig.descriptor)?.let { resolved ->
                    enqueueMethod(resolved, waitCaller)
                }
            }
        }

        private fun isSubtypeOrSame(
            candidate: String,
            targetBase: String,
        ): Boolean = candidate == targetBase || candidate in hierarchy.subtypesOf(targetBase)

        private fun analyzeMethod(sig: MethodSignature) {
            val model = hierarchy.findMethod(sig) ?: return
            val isNative = (model.flags().flagsMask() and ClassFile.ACC_NATIVE) != 0
            if (isNative && !jdkIndex.classExists(sig.owner)) {
                handleNativeMethod(sig)
            }
            syntheticEdges[sig]?.forEach { target ->
                instantiateClass(target, sig)
                hierarchy.methodSignaturesForClass(target).forEach { enqueueMethod(it, sig) }
            }
            val code = model.code().orElse(null) ?: return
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
                    EscapeFinding(EscapeType.UNMODELED_NATIVE, sig, "Unmodeled ACC_NATIVE method $sig"),
                )
            } else {
                val fx = if (steadyStateNativeOnly) jniModel.steadyStateEffects else jniModel.phase0Effects
                recordEffects(sig, fx)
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
                el is TypeCheckInstruction -> markClassReachable(el.type().asInternalName(), caller)
                el is ConstantInstruction -> handleConstantInstruction(caller, el)
                el is InvokeDynamicInstruction -> handleInvokeDynamic(caller, el)
                el is InvokeInstruction -> handleInvoke(caller, elements, index, el)
            }
        }

        private fun handleConstantInstruction(
            caller: MethodSignature,
            el: ConstantInstruction,
        ) {
            val value = el.constantValue()
            if (value is ClassDesc && value.isClassOrInterface) {
                markClassReachable(descriptorToInternal(value.descriptorString()), caller)
            }
        }

        private fun handleInvokeDynamic(
            caller: MethodSignature,
            el: InvokeDynamicInstruction,
        ) {
            val bsm = el.bootstrapMethod()
            val owner = descriptorToInternal(bsm.owner().descriptorString())
            if (owner == "java/lang/invoke/LambdaMetafactory") {
                lambdaHosts.add(caller.owner)
            }
            for (arg in el.bootstrapArgs()) {
                if (arg is DirectMethodHandleDesc) {
                    val target = MethodSignature(
                        owner = descriptorToInternal(arg.owner().descriptorString()),
                        name = arg.methodName(),
                        descriptor = arg.lookupDescriptor(),
                    )
                    enqueueMethod(target, caller)
                }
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
            markClassReachable(owner, caller)

            checkSinkAndEscapes(caller, elements, index, callee)

            if (el.opcode().name == "INVOKESTATIC" || el.opcode().name == "INVOKESPECIAL") {
                hierarchy.resolveMethodHierarchy(owner, name, desc)?.let { enqueueMethod(it, caller) }
            } else {
                virtualWaitlist.computeIfAbsent(owner) { mutableSetOf() }.add(caller to callee)
                val candidates = (setOf(owner) + hierarchy.subtypesOf(owner)).filter { it in instantiatedTypes }
                for (concrete in candidates) {
                    hierarchy.resolveMethodHierarchy(concrete, name, desc)?.let { resolved ->
                        enqueueMethod(resolved, caller)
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
                recordEffects(caller, classifyChannelOpenEffects(elements, index))
            }
            if (SinkCatalog.isConfigurableRandomAccessFile(callee)) {
                recordEffects(caller, classifyRandomAccessFileMode(elements, index))
            }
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
                    walkSupertypesForSink(callee)
                }
            }

        private fun walkSupertypesForSink(callee: MethodSignature): Set<JvmEffect> {
            val seen = HashSet<String>()
            val pending = ArrayDeque(directSupertypes(callee.owner))
            while (pending.isNotEmpty()) {
                val cls = pending.removeFirst()
                if (!seen.add(cls)) {
                    continue
                }
                val fx = SinkCatalog.effectsForExactCall(MethodSignature(cls, callee.name, callee.descriptor))
                if (fx.isNotEmpty()) {
                    return fx
                }
                pending.addAll(directSupertypes(cls))
            }
            return emptySet()
        }

        private fun directSupertypes(cls: String): List<String> {
            val model = hierarchy.modelOf(cls)
            if (model != null) {
                return listOfNotNull(model.superclass().map { it.asInternalName() }.orElse(null)) +
                    model.interfaces().map { it.asInternalName() }
            }
            val header = jdkIndex.headerOf(cls) ?: return emptyList()
            return listOfNotNull(header.superName) + header.interfaces
        }

        /** `RandomAccessFile(path, mode)`: a constant `"r"` mode is read-only; anything else may write. */
        private fun classifyRandomAccessFileMode(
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

        private fun classifyChannelOpenEffects(
            elements: List<CodeElement>,
            callIndex: Int,
        ): Set<JvmEffect> {
            val windowStart = maxOf(0, callIndex - OPEN_OPTION_LOOKBACK)
            var sawWriteOption = false
            var sawReadOption = false
            for (i in windowStart until callIndex) {
                val el = elements[i]
                if (el is FieldInstruction && el.owner().asInternalName() == "java/nio/file/StandardOpenOption") {
                    val opt = el.name().stringValue()
                    if (opt == "READ") {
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

        private fun checkEscapeCallSite(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            callee: MethodSignature,
        ) {
            when {
                callee.owner == "java/lang/Class" && callee.name == "forName" ->
                    inspectClassForName(caller, elements, index, callee)
                isDefineClassCall(callee) ->
                    escapeFindings.add(
                        EscapeFinding(EscapeType.DYNAMIC_DEFINE_CLASS, caller, "Dynamic defineClass via $callee"),
                    )
                isUnsafeJacksonCall(callee) ->
                    escapeFindings.add(
                        EscapeFinding(
                            EscapeType.UNSAFE_JACKSON_TYPING,
                            caller,
                            "Unsafe Jackson default typing via $callee",
                        ),
                    )
                callee.owner == "java/lang/foreign/Linker" && callee.name == "downcallHandle" -> {
                    escapeFindings.add(
                        EscapeFinding(EscapeType.FFI_DOWNCALL, caller, "Foreign linker downcallHandle in $caller"),
                    )
                    applyWaiverDeclaredEffects(caller, io.mazewall.sbob.schema.EscapeKind.FFI_DOWNCALL)
                }
            }
        }

        private fun inspectClassForName(
            caller: MethodSignature,
            elements: List<CodeElement>,
            index: Int,
            callee: MethodSignature,
        ) {
            val prev = elements.getOrNull(index - 1) as? ConstantInstruction
            val rawConst: Any? = prev?.constantValue()
            val constantTarget =
                (rawConst as? String)?.takeIf {
                    callee.descriptor == "(Ljava/lang/String;)Ljava/lang/Class;"
                }
            if (constantTarget != null) {
                instantiateClass(constantTarget.replace('.', '/'), caller)
            } else {
                escapeFindings.add(
                    EscapeFinding(
                        EscapeType.DYNAMIC_CLASS_FOR_NAME,
                        caller,
                        "Non-constant Class.forName in $caller",
                    ),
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

        private fun isDefineClassCall(callee: MethodSignature): Boolean =
            (callee.owner == "java/lang/ClassLoader" && callee.name == "defineClass") ||
                (
                    callee.owner == "java/lang/invoke/MethodHandles\$Lookup" &&
                    (
                        callee.name == "defineClass" ||
                            callee.name == "defineHiddenClass" ||
                            callee.name == "defineHiddenClassWithClassData"
                    )
                )

        private fun isUnsafeJacksonCall(callee: MethodSignature): Boolean =
            (callee.name == "enableDefaultTyping" || callee.name == "activateDefaultTyping") &&
                (
                    callee.owner.startsWith("com/fasterxml/jackson/databind/") ||
                    callee.owner.startsWith("tools/jackson/databind/")
                )

        private fun recordEffects(
            caller: MethodSignature,
            fx: Set<JvmEffect>,
        ) {
            if (fx.isNotEmpty()) {
                effects.addAll(fx)
                methodEffects.computeIfAbsent(caller) { sortedSetOf() }.addAll(fx)
            }
        }

        private fun descriptorToInternal(desc: String): String = if (desc.startsWith('L') && desc.endsWith(';')) desc.substring(1, desc.length - 1) else desc
    }
}
