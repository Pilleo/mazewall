package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.StaticHoleArgument
import dev.mazewall.sbob.schema.JvmEffect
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
import java.lang.constant.DirectMethodHandleDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal class RtaPassRunner(
    ctx: RtaPassContext,
    initialInstantiated: Set<String>,
    internal val steadyStateNativeOnly: Boolean,
    private val phase0SkipClasses: Set<String> = emptySet(),
    private val phase0ClinitSkipClasses: Set<String> = emptySet(),
    internal val readOnlySummaries: Boolean = false,
    private val recordWitnessParents: Boolean = !steadyStateNativeOnly,
    internal val recordGraphDetails: Boolean = !steadyStateNativeOnly,
    private val dispatchRootVirtually: Boolean = false,
    private val excludeRootDispatchOwners: Set<String> = emptySet(),
) {
    private val resilienceScanner: ResilienceBytecodeScanner? = ctx.resilienceScanner
    private val callEdgeCalleeFilter: ((MethodSignature) -> Boolean)? = ctx.callEdgeCalleeFilter

    internal fun shouldRecordCallEdge(callee: MethodSignature): Boolean = recordGraphDetails && (callEdgeCalleeFilter == null || callEdgeCalleeFilter.invoke(callee))

    internal val hierarchy = ctx.hierarchy
    internal val jdkIndex = ctx.jdkIndex
    private val reachability = ctx.reachability
    private val syntheticEdges = ctx.syntheticEdges
    internal val waivers = ctx.waivers
    private val seeds = ctx.seeds
    internal val appClasses = ctx.appClasses
    internal val librarySummaries = ctx.librarySummaries
    private val isolatedBuildToolClassPrefixes = ctx.isolatedBuildToolClassPrefixes
    internal val exemptReflectiveBootstrapOwners = ctx.exemptReflectiveBootstrapOwners
    internal val reflectiveLookupWrappers = ctx.reflectiveLookupWrappers
    internal val disableBuiltinSuppressions = ctx.disableBuiltinSuppressions
    internal val classToLibraryJar = ctx.classToLibraryJar
    private val libraryOriginsByJar = ctx.libraryOriginsByJar
    private val visited = LinkedHashSet<MethodSignature>()
    private val queue = ArrayDeque<MethodSignature>()
    private val closure = RtaPassHelpers.ClassClosureQueues()
    private val witnessParents = LinkedHashMap<MethodSignature, MethodSignature?>()
    private val witnessParentLines = LinkedHashMap<MethodSignature, Int?>()
    private var currentMethod: MethodSignature? = null
    private var replayingWaitlist: Boolean = false
    internal val callEdges = LinkedHashMap<MethodSignature, MutableSet<MethodSignature>>()
    private val reachableClasses = HashSet<String>()
    private val triggeredConditions = HashSet<String>()
    internal val instantiatedTypes = initialInstantiated.toMutableSet()
    private val clinitDone = HashSet<String>()
    internal val virtualWaitlist = HashMap<String, LinkedHashMap<MethodSignature, MethodSignature?>>()
    internal val proxyTuples = LinkedHashSet<List<String>>(reachability.unconditionalProxies)
    internal val lambdaHosts = sortedSetOf<String>()
    internal val effects = sortedSetOf<JvmEffect>()
    internal val methodEffects = LinkedHashMap<MethodSignature, MutableSet<JvmEffect>>()
    internal val escapeFindings = mutableListOf<RtaCallGraphEngine.EscapeFinding>()
    private val nativeMethods = sortedSetOf<MethodSignature>()
    internal val sinkMemo = HashMap<MethodSignature, Set<JvmEffect>>()
    private val jniUpcallsSeeded = HashSet<String>()
    internal val rawSinkSites = mutableListOf<RawSinkSite>()
    internal val appToLibraryEdges = mutableListOf<AppLibraryBoundaryEdge>()
    internal var currentCursor: MethodLocationCursor = MethodLocationCursor()
    internal val constantCallbacks =
        RtaPassHelpers.ConstantDescCallbacks(
            allowClass = ::allowClass,
            initializeClass = ::initializeClass,
            allowDescriptorTypes = ::allowDescriptorTypes,
            handleMethodHandle = ::handleDirectMethodHandleArg,
            recordLambdaHost = { lambdaHosts.add(it) },
            recordDynamicEscape = { caller, detail -> escapeFindings.add(RtaPassHelpers.dynamicLookupFinding(caller, detail, appClasses)) },
        )

    fun run(roots: Set<MethodSignature>): RtaPassOutput =
        runInternal(sortVisitedMethods = true) {
            for (root in roots) {
                if (dispatchRootVirtually) {
                    seedVirtualRoot(root, hierarchy, ::shouldRecordCallEdge, callEdges, ::enqueueMethod) { owner, sig, caller ->
                        dispatchVirtual(owner, sig, caller, excludeRootDispatchOwners)
                    }
                } else {
                    enqueueMethod(root, null)
                }
            }
        }

    fun runClasses(
        classes: Iterable<String>,
        sortVisitedMethods: Boolean = true,
    ): RtaPassOutput =
        runInternal(sortVisitedMethods = sortVisitedMethods) {
            for (cls in classes) {
                for (sig in hierarchy.methodSignaturesForClass(cls)) {
                    enqueueMethod(sig, null)
                }
            }
        }

    private fun runInternal(
        sortVisitedMethods: Boolean,
        seedRoots: () -> Unit,
    ): RtaPassOutput {
        if (!steadyStateNativeOnly && seeds.seedUnconditionalReflection) {
            reachability.unconditionalProxies.forEach { tuple -> tuple.forEach { allowClass(it, null) } }
            seedReflectionTargets(
                targets = reachability.unconditionalReflection,
                instantiable = reachability.instantiableReflectionTypes + reachability.serializationTypes,
                unsafeOnly = reachability.unsafeAllocatedTypes - reachability.serializationTypes,
                methodsByTarget = reachability.unconditionalReflectionMethods,
                caller = null,
            )
            RtaPassHelpers.enqueueSerializationHooks(reachability.serializationTypes, hierarchy) { enqueueMethod(it, null) }
            seeds.instantiated.forEach { instantiateClass(it, null) }
            seeds.rootClasses.forEach { cls -> hierarchy.methodSignaturesForClass(cls).forEach { enqueueMethod(it, null) } }
        }
        seedRoots()
        drainClassWorklists()
        while (queue.isNotEmpty()) {
            analyzeMethod(queue.removeFirst())
            drainClassWorklists()
        }
        return RtaPassOutput(
            nativeMethods = nativeMethods,
            reachableClasses = if (sortVisitedMethods) reachableClasses.toSortedSet() else reachableClasses,
            visitedMethods = if (sortVisitedMethods) visited.toSortedSet() else visited,
            instantiatedTypes = if (sortVisitedMethods) instantiatedTypes.toSortedSet() else instantiatedTypes,
            callEdges = if (recordGraphDetails) callEdges else emptyMap(),
            proxyTuples = proxyTuples,
            lambdaHosts = lambdaHosts,
            effects = effects,
            methodEffects = methodEffects,
            escapeFindings = escapeFindings,
            witnessParents = witnessParents,
            rawSinkSites = rawSinkSites,
            appToLibraryEdges = appToLibraryEdges,
            witnessParentLines = witnessParentLines,
        )
    }

    internal fun enqueueMethod(
        sig: MethodSignature,
        caller: MethodSignature?,
    ) {
        initializeClass(sig.owner, caller)
        if (caller != null && caller != sig && shouldRecordCallEdge(sig)) {
            callEdges.computeIfAbsent(caller) { LinkedHashSet() }.add(sig)
        }
        if (visited.add(sig)) {
            if (recordWitnessParents && caller != null && !witnessParents.containsKey(sig)) {
                witnessParents[sig] = caller
                witnessParentLines[sig] =
                    if (!replayingWaitlist && caller == currentMethod) {
                        currentCursor.lineNumber?.takeIf { it > 0 }
                    } else {
                        null
                    }
            }
            queue.addLast(sig)
        }
    }

    internal fun allowClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        val canSkip =
            !rawName.startsWith('[') &&
                (steadyStateNativeOnly || !seeds.seedUnconditionalReflection) &&
                (rawName in reachableClasses || jdkIndex.classExists(rawName))
        if (canSkip) return
        closure.enqueueAllow(rawName, caller)
        drainClassWorklists()
    }

    internal fun initializeClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        val canSkip =
            !rawName.startsWith('[') &&
                (steadyStateNativeOnly || !seeds.seedUnconditionalReflection) &&
                (rawName in clinitDone || jdkIndex.classExists(rawName))
        if (canSkip) return
        closure.enqueueInit(rawName, caller)
        drainClassWorklists()
    }

    internal fun instantiateClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        if (!rawName.startsWith('[') && rawName in instantiatedTypes && rawName in clinitDone) return
        closure.enqueueInstantiate(rawName, caller)
        drainClassWorklists()
    }

    private fun drainClassWorklists() = closure.drain(::processAllowClass, ::processInitClass, ::processInstantiateClass)

    private fun isIsolatedClass(internalName: String): Boolean =
        !disableBuiltinSuppressions &&
            (
                BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(
                    internalName,
                    isolatedBuildToolClassPrefixes,
                    appClasses,
                    classToLibraryJar,
                    libraryOriginsByJar,
                ) ||
                    BytecodeLookupHelpers.isConfigGatedLogbackJndiHandler(
                        internalName,
                        appClasses,
                        classToLibraryJar,
                        libraryOriginsByJar,
                    )
            )

    private fun processAllowClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        val internalName = ClassStructureTypeExtractor.stripArrayComponent(rawName) ?: return
        if (!steadyStateNativeOnly && seeds.seedUnconditionalReflection) {
            hierarchy.supertypesPlusSelf(internalName).filter(triggeredConditions::add).forEach { triggerConditionalMetadata(it, caller) }
        }
        if (jdkIndex.classExists(internalName) || !reachableClasses.add(internalName)) return
        val model = hierarchy.modelOf(internalName) ?: return
        RtaPassHelpers.enqueuePresent(ClassStructureTypeExtractor.extractDefineTimeTypes(model), hierarchy) {
            closure.enqueueAllow(it, caller)
        }
        if (!steadyStateNativeOnly && !isIsolatedClass(internalName)) {
            RtaPassHelpers.enqueuePresent(ClassStructureTypeExtractor.extractDefineTimeAnnotationEnums(model), hierarchy) {
                closure.enqueueInit(it, caller)
            }
            RtaPassHelpers.inspectJacksonTypeInfoAnnotations(
                internalName = internalName,
                model = model,
                isApplicationCode = internalName in appClasses,
                instantiateSubtype = { sub ->
                    instantiateClass(sub, caller)
                    hierarchy.methodSignaturesForClass(sub).filter { it.name == "<init>" }.forEach { enqueueMethod(it, caller) }
                },
                recordFinding = { escapeFindings.add(it) },
            )
        }
    }

    private fun processInitClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        val internalName = ClassStructureTypeExtractor.stripArrayComponent(rawName) ?: return
        closure.enqueueAllow(internalName, caller)
        if (jdkIndex.classExists(internalName) || !clinitDone.add(internalName)) return
        val model = hierarchy.modelOf(internalName)
        if (!steadyStateNativeOnly && !isIsolatedClass(internalName)) {
            RtaPassHelpers.inspectInitLinks(internalName, model, caller, hierarchy, closure, ::enqueueMethod)
        }
        hierarchy.superNameOf(internalName)?.let { closure.enqueueInit(it, caller) }
        BytecodeLookupHelpers.findSuperinterfacesWithCode(internalName, hierarchy).forEach { closure.enqueueInit(it, caller) }
        hierarchy
            .resolveMethodHierarchy(internalName, "<clinit>", "()V")
            ?.takeIf { it.owner == internalName }
            ?.let { enqueueMethod(it, caller) }
        if (!steadyStateNativeOnly && !readOnlySummaries) librarySummaries.markTouched(internalName)
        model?.let {
            RtaPassHelpers.applyBuiltinEffects(
                internalName,
                steadyStateNativeOnly,
                readOnlySummaries,
                disableBuiltinSuppressions,
                librarySummaries,
                effects,
                appClasses,
                classToLibraryJar,
            )
        }
    }

    private fun processInstantiateClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        val internalName = ClassStructureTypeExtractor.stripArrayComponent(rawName) ?: return
        closure.enqueueInit(internalName, caller)
        if (!instantiatedTypes.add(internalName)) return
        val prevReplaying = replayingWaitlist
        replayingWaitlist = true
        try {
            for (ancestor in hierarchy.supertypesPlusSelf(internalName)) {
                val pending = virtualWaitlist[ancestor] ?: continue
                for ((sig, waitCaller) in pending) {
                    dispatchResolvedTarget(internalName, sig, waitCaller, bci = 0, lineNumber = null)
                }
            }
        } finally {
            replayingWaitlist = prevReplaying
        }
    }

    private fun triggerConditionalMetadata(
        internalName: String,
        caller: MethodSignature?,
    ) {
        reachability.conditionalReflectionByTrigger[internalName]?.let { targets ->
            val condInstantiable =
                reachability.conditionalInstantiableByTrigger[internalName].orEmpty() +
                    reachability.conditionalSerializationByTrigger[internalName].orEmpty()
            val condUnsafe = reachability.conditionalUnsafeByTrigger[internalName].orEmpty()
            seedReflectionTargets(
                targets = targets,
                instantiable = reachability.instantiableReflectionTypes + condInstantiable,
                unsafeOnly = condUnsafe + (reachability.unsafeAllocatedTypes - condInstantiable),
                methodsByTarget = reachability.conditionalReflectionMethodsByTrigger[internalName].orEmpty(),
                caller = caller,
            )
        }
        reachability.conditionalJniByTrigger[internalName]?.forEach { jniTarget ->
            if (hierarchy.hasClass(jniTarget)) {
                instantiateClass(jniTarget, caller)
                hierarchy.methodSignaturesForClass(jniTarget).forEach { enqueueMethod(it, caller) }
            }
        }
        reachability.conditionalSerializationByTrigger[internalName]?.let { serTargets ->
            RtaPassHelpers.enqueueSerializationHooks(serTargets, hierarchy) { enqueueMethod(it, caller) }
        }
        reachability.conditionalProxyByTrigger[internalName]?.forEach { tuple ->
            proxyTuples.add(tuple)
            tuple.forEach { closure.enqueueAllow(it, caller) }
        }
    }

    private fun seedReflectionTargets(
        targets: Set<String>,
        instantiable: Set<String>,
        unsafeOnly: Set<String>,
        methodsByTarget: Map<String, ReachabilityMetadataParser.ReflectiveMethodSpec>,
        caller: MethodSignature?,
    ) {
        for (target in targets) {
            if (target in instantiable) {
                instantiateClass(target, caller)
                if (target !in unsafeOnly) {
                    hierarchy.methodSignaturesForClass(target).filter { it.name == "<init>" }.forEach { enqueueMethod(it, caller) }
                }
            } else {
                initializeClass(target, caller)
            }
            if (!hierarchy.hasClass(target)) continue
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
        val flags = hierarchy.methodFlagsOf(sig) ?: 0
        if ((flags and (ClassFile.ACC_STATIC or ClassFile.ACC_PRIVATE or ClassFile.ACC_FINAL)) == 0) {
            dispatchVirtual(sig.owner, sig, caller)
        }
    }

    internal fun allowDescriptorTypes(
        descriptor: String,
        caller: MethodSignature?,
    ) {
        if (!descriptor.contains('L')) return
        val refs = ArrayList<String>()
        ClassStructureTypeExtractor.extractDescriptorTypes(descriptor, refs)
        for (ref in refs) {
            if (hierarchy.hasClass(ref)) allowClass(ref, caller)
        }
    }

    private fun analyzeMethod(sig: MethodSignature) {
        val model = if (isIsolatedClass(sig.owner)) null else hierarchy.findMethod(sig)
        if (model == null) return
        val isNative = (model.flags().flagsMask() and ClassFile.ACC_NATIVE) != 0
        if (isNative && !jdkIndex.classExists(sig.owner)) handleNativeMethod(sig)
        val skip = RtaPassHelpers.shouldSkipPhase0Body(steadyStateNativeOnly, isNative, sig, phase0SkipClasses, phase0ClinitSkipClasses)
        val code =
            if (skip) {
                null
            } else {
                syntheticEdges[sig]?.forEach { target ->
                    instantiateClass(target, sig)
                    hierarchy.methodSignaturesForClass(target).forEach { enqueueMethod(it, sig) }
                }
                model.code().orElse(null)
            } ?: return
        val elements = code.elementList()
        if (!steadyStateNativeOnly && resilienceScanner != null) {
            resilienceScanner.scanMethod(sig, model, elements, hierarchy)
        }
        val cursor = MethodLocationCursor()
        currentCursor = cursor
        currentMethod = sig
        try {
            for (index in elements.indices) {
                val el = elements[index]
                if (el is LineNumber) cursor.lineNumber = el.line().takeIf { it > 0 }
                inspectElement(sig, elements, index)
                if (el is Instruction) cursor.bytecodeIndex += el.sizeInBytes()
                drainClassWorklists()
            }
        } finally {
            currentMethod = null
        }
    }

    private fun handleNativeMethod(sig: MethodSignature) {
        nativeMethods.add(sig)
        val jniModel =
            if (disableBuiltinSuppressions) {
                null
            } else {
                JniLibraryCatalog.resolveForNativeMethod(sig.toString(), waivers, appClasses, classToLibraryJar)
            }
        if (jniModel == null) {
            escapeFindings.add(
                RtaCallGraphEngine.EscapeFinding(
                    type = RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE,
                    caller = sig,
                    detail = "Unmodeled ACC_NATIVE method $sig",
                    isApplicationCode = sig.owner in appClasses,
                ),
            )
            return
        }
        val fx = if (steadyStateNativeOnly) jniModel.steadyStateEffects else jniModel.phase0Effects
        val isBuiltin = JniLibraryCatalog.findBuiltinForClass(sig.owner, appClasses, classToLibraryJar) != null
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
        if (!steadyStateNativeOnly && jniModel.jniUpcallTargets.isNotEmpty() && jniUpcallsSeeded.add(jniModel.catalogId)) {
            for (rawTarget in jniModel.jniUpcallTargets) {
                val target = rawTarget.replace('.', '/')
                if (hierarchy.hasClass(target)) {
                    instantiateClass(target, sig)
                    hierarchy.methodSignaturesForClass(target).forEach { enqueueMethod(it, sig) }
                }
            }
        }
    }

    private fun inspectElement(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
    ) {
        val el = elements[index]
        when (el) {
            is NewObjectInstruction -> {
                val className = el.className().asInternalName()
                instantiateClass(className, caller)
                if (BytecodeLookupHelpers.isUnsafeSpelOwner(className, hierarchy)) {
                    val detail = "Unsafe SpEL StandardEvaluationContext instantiation in $caller"
                    escapeFindings.add(RtaPassHelpers.evalOrJndiFinding(caller, detail, appClasses))
                }
            }
            is NewReferenceArrayInstruction -> instantiateClass(el.componentType().asInternalName(), caller)
            is NewMultiArrayInstruction -> instantiateClass(el.arrayType().asInternalName(), caller)
            is TypeCheckInstruction -> allowClass(el.type().asInternalName(), caller)
            is FieldInstruction -> {
                val op = el.opcode().name
                if (op == "GETSTATIC" || op == "PUTSTATIC") {
                    initializeClass(el.owner().asInternalName(), caller)
                } else {
                    allowClass(el.owner().asInternalName(), caller)
                }
                allowDescriptorTypes(el.typeSymbol().descriptorString(), caller)
            }
            is ExceptionCatch -> el.catchType().ifPresent { allowClass(it.asInternalName(), caller) }
            is ConstantInstruction -> el.constantValue()?.let { RtaPassHelpers.inspectConstantDesc(caller, it, constantCallbacks) }
            is InvokeDynamicInstruction -> handleInvokeDynamic(caller, el)
            is InvokeInstruction -> handleInvoke(caller, elements, index, el)
            else -> Unit
        }
    }

    private val dispatcher = RtaInvocationDispatcher(this)

    private fun handleInvokeDynamic(
        caller: MethodSignature,
        el: InvokeDynamicInstruction,
    ) = dispatcher.handleInvokeDynamic(caller, el)

    private fun handleDirectMethodHandleArg(
        caller: MethodSignature,
        mh: DirectMethodHandleDesc,
    ) = dispatcher.handleDirectMethodHandleArg(caller, mh)

    private fun handleInvoke(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        el: InvokeInstruction,
    ) = dispatcher.handleInvoke(caller, elements, index, el)

    private fun dispatchVirtual(
        owner: String,
        callee: MethodSignature,
        caller: MethodSignature?,
        excludedSubtypes: Set<String> = emptySet(),
    ) = dispatcher.dispatchVirtual(owner, callee, caller, excludedSubtypes)

    private fun dispatchResolvedTarget(
        cls: String,
        declared: MethodSignature,
        waitCaller: MethodSignature?,
        bci: Int,
        lineNumber: Int?,
    ) = dispatcher.dispatchResolvedTarget(cls, declared, waitCaller, bci, lineNumber)

    private fun recordEffects(
        caller: MethodSignature,
        fx: Set<JvmEffect>,
        bypassSummaryCap: Boolean = false,
        sinkCallee: MethodSignature? = null,
        originKind: SinkOriginKind = SinkOriginKind.JDK_CATALOG,
        bci: Int = currentCursor.bytecodeIndex,
        lineNumber: Int? = currentCursor.lineNumber,
        occurrence: Int = 0,
        argumentHint: StaticHoleArgument = StaticHoleArgument.Unresolved,
    ) = dispatcher.recordEffects(caller, fx, bypassSummaryCap, sinkCallee, originKind, bci, lineNumber, occurrence, argumentHint)
}
