package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.CallGraphView
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SinkOriginKind
import io.mazewall.sbob.core.StaticHoleArgument
import io.mazewall.sbob.schema.JvmEffect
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

internal class RtaPassRunner(
    ctx: RtaPassContext,
    initialInstantiated: Set<String>,
    private val steadyStateNativeOnly: Boolean,
    private val phase0SkipClasses: Set<String> = emptySet(),
    private val phase0ClinitSkipClasses: Set<String> = emptySet(),
    private val readOnlySummaries: Boolean = false,
    private val recordWitnessParents: Boolean = !steadyStateNativeOnly,
    private val recordGraphDetails: Boolean = !steadyStateNativeOnly,
    private val dispatchRootVirtually: Boolean = false,
) {
    private val hierarchy = ctx.hierarchy
    private val jdkIndex = ctx.jdkIndex
    private val reachability = ctx.reachability
    private val syntheticEdges = ctx.syntheticEdges
    private val waivers = ctx.waivers
    private val seeds = ctx.seeds
    private val appClasses = ctx.appClasses
    private val librarySummaries = ctx.librarySummaries
    private val isolatedBuildToolClassPrefixes = ctx.isolatedBuildToolClassPrefixes
    private val exemptReflectiveBootstrapOwners = ctx.exemptReflectiveBootstrapOwners
    private val reflectiveLookupWrappers = ctx.reflectiveLookupWrappers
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
    private val escapeFindings = mutableListOf<RtaCallGraphEngine.EscapeFinding>()
    private val nativeMethods = sortedSetOf<MethodSignature>()
    private val sinkMemo = HashMap<MethodSignature, Set<JvmEffect>>()
    private val jniUpcallsSeeded = HashSet<String>()
    private val rawSinkSites = mutableListOf<RawSinkSite>()
    private val appToLibraryEdges = mutableListOf<AppLibraryBoundaryEdge>()
    private var currentCursor: MethodLocationCursor = MethodLocationCursor()

    fun run(roots: Set<MethodSignature>): RtaPassOutput {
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
            if (dispatchRootVirtually) {
                seedVirtualRoot(
                    root = root,
                    hierarchy = hierarchy,
                    recordGraphDetails = recordGraphDetails,
                    callEdges = callEdges,
                    enqueue = ::enqueueMethod,
                    dispatch = ::dispatchVirtual,
                )
            } else {
                enqueueMethod(root, null)
            }
        }
        while (queue.isNotEmpty()) {
            val method = queue.removeFirst()
            analyzeMethod(method)
        }
        return RtaPassOutput(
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
        if (recordGraphDetails && caller != null && caller != sig) {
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
            if (!steadyStateNativeOnly && !BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(internalName, isolatedBuildToolClassPrefixes)) {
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

    private object RtaPassHelpers {
        fun shouldSkipPhase0Body(
            steadyStateNativeOnly: Boolean,
            isNative: Boolean,
            sig: MethodSignature,
            skipClasses: Set<String>,
            clinitSkipClasses: Set<String>,
        ): Boolean = steadyStateNativeOnly && !isNative && (sig.owner in skipClasses || (sig.name == "<clinit>" && sig.owner in clinitSkipClasses))

        fun applyBuiltinEffects(
            internalName: String,
            steadyStateNativeOnly: Boolean,
            readOnlySummaries: Boolean,
            librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
            effects: MutableSet<JvmEffect>,
        ) {
            JniLibraryCatalog.findBuiltinForClass(internalName)?.let { builtin ->
                val raw = if (steadyStateNativeOnly) builtin.steadyStateEffects else builtin.phase0Effects
                effects.addAll(librarySummaries.cap(internalName, raw, steadyStateNativeOnly, readOnlySummaries))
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
        if (!steadyStateNativeOnly && !BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(internalName, isolatedBuildToolClassPrefixes)) {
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
        hierarchy.resolveMethodHierarchy(internalName, "<clinit>", "()V")?.takeIf { it.owner == internalName }?.let { enqueueMethod(it, caller) }
        if (!steadyStateNativeOnly && !readOnlySummaries) librarySummaries.markTouched(internalName)
        if (model != null) RtaPassHelpers.applyBuiltinEffects(internalName, steadyStateNativeOnly, readOnlySummaries, librarySummaries, effects)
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
                    if (recordGraphDetails) callEdges.recordDispatchEdge(sig, resolved)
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
        val model =
            if (BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(sig.owner, isolatedBuildToolClassPrefixes)) {
                null
            } else {
                hierarchy.findMethod(sig)
            }
        if (model == null) return
        val isNative = (model.flags().flagsMask() and ClassFile.ACC_NATIVE) != 0
        if (isNative && !jdkIndex.classExists(sig.owner)) handleNativeMethod(sig)
        val skip = RtaPassHelpers.shouldSkipPhase0Body(steadyStateNativeOnly, isNative, sig, phase0SkipClasses, phase0ClinitSkipClasses)
        val code = if (skip) {
            null
        } else {
            syntheticEdges[sig]?.forEach { target ->
                instantiateClass(target, sig)
                hierarchy.methodSignaturesForClass(target).forEach { enqueueMethod(it, sig) }
            }
            model.code().orElse(null)
        } ?: return
        val elements = code.elementList()
        val cursor = MethodLocationCursor()
        currentCursor = cursor
        for (index in elements.indices) {
            val el = elements[index]
            if (el is LineNumber) cursor.lineNumber = el.line()
            inspectElement(sig, elements, index)
            if (el is Instruction) cursor.bytecodeIndex += el.sizeInBytes()
        }
    }

    private fun handleNativeMethod(sig: MethodSignature) {
        nativeMethods.add(sig)
        val jniModel = JniLibraryCatalog.resolveForNativeMethod(sig.toString(), waivers)
        if (jniModel == null) {
            escapeFindings.add(
                RtaCallGraphEngine.EscapeFinding(
                    type = RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE,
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
        when (el) {
            is NewObjectInstruction -> instantiateClass(el.className().asInternalName(), caller)
            is NewReferenceArrayInstruction -> instantiateClass(el.componentType().asInternalName(), caller)
            is NewMultiArrayInstruction -> instantiateClass(el.arrayType().asInternalName(), caller)
            is TypeCheckInstruction -> allowClass(el.type().asInternalName(), caller)
            is FieldInstruction -> handleFieldInstruction(caller, el)
            is ExceptionCatch -> el.catchType().ifPresent { allowClass(it.asInternalName(), caller) }
            is ConstantInstruction -> handleConstantInstruction(caller, el)
            is InvokeDynamicInstruction -> handleInvokeDynamic(caller, el)
            is InvokeInstruction -> handleInvoke(caller, elements, index, el)
            else -> Unit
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
        BytecodeLookupHelpers.classifyMethodHandleEscape(caller, target, reflectiveLookupWrappers)?.let { outcome ->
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
            hierarchy.resolveMethodHierarchy(owner, name, desc)?.let { resolved ->
                if (recordGraphDetails) callEdges.recordDispatchEdge(callee, resolved)
                enqueueMethod(resolved, caller)
            }
        } else {
            dispatchVirtual(owner, callee, caller)
        }
        when (val callback = JdkCallbackDispatches.resolve(callee, elements, index, hierarchy)) {
            is JdkCallbackDispatches.DispatchTarget.Exact -> enqueueMethod(callback.method, caller)
            is JdkCallbackDispatches.DispatchTarget.Virtual -> dispatchVirtual(callback.owner, callback.method, caller)
            null -> Unit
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
        dispatchToInstantiatedSubtypes(owner, callee, caller)
    }

    private fun dispatchToInstantiatedSubtypes(
        owner: String,
        callee: MethodSignature,
        caller: MethodSignature?,
    ) {
        if (owner in instantiatedTypes) {
            hierarchy.resolveMethodHierarchy(owner, callee.name, callee.descriptor)?.let { resolved ->
                if (recordGraphDetails) callEdges.recordDispatchEdge(callee, resolved)
                enqueueMethod(resolved, caller)
            }
        }
        val subtypes = hierarchy.subtypesOf(owner)
        val (candidates, filterSet) =
            if (subtypes.size <= instantiatedTypes.size) subtypes to instantiatedTypes else instantiatedTypes to subtypes
        for (cls in candidates) {
            if (cls in filterSet) {
                hierarchy.resolveMethodHierarchy(cls, callee.name, callee.descriptor)?.let { resolved ->
                    if (recordGraphDetails) callEdges.recordDispatchEdge(callee, resolved)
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
        occurrence: Int,
    ) {
        val isBuiltinFfi =
            callee.owner == "java/lang/foreign/Linker" &&
                callee.name == "downcallHandle" &&
                JniLibraryCatalog.findBuiltinFfi(caller.toString()) != null
        val bci = currentCursor.bytecodeIndex
        val line = currentCursor.lineNumber
        val hint = SinkLiteralExtractor.extract(callee, elements, index)
        if (!isBuiltinFfi) {
            inheritedSinkEffects(callee).takeIf { it.isNotEmpty() }?.let {
                recordEffects(
                    caller,
                    it,
                    sinkCallee = callee,
                    originKind = SinkOriginKind.JDK_CATALOG,
                    bci = bci,
                    lineNumber = line,
                    occurrence = occurrence,
                    argumentHint = hint,
                )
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
                argumentHint = hint,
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
                argumentHint = hint,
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
        val outcome =
            BytecodeLookupHelpers.classifyEscapeCallSite(
                caller = caller,
                elements = elements,
                index = index,
                callee = callee,
                hierarchy = hierarchy,
                exemptReflectiveBootstrapOwners = exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers = reflectiveLookupWrappers,
            ) ?: return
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
                escapeFindings.add(
                    RtaCallGraphEngine.EscapeFinding(
                        type = outcome.type,
                        caller = caller,
                        detail = outcome.detail,
                        isApplicationCode = caller.owner in appClasses,
                        targetsJdkSinkClass = outcome.targetsJdkSinkClass,
                    ),
                )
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
        val waiver = waivers.waivers.firstOrNull { it.escapeKind == escapeKind && it.caller == callerStr } ?: return
        val fx =
            if (steadyStateNativeOnly) {
                waiver.steadyStateEffects ?: waiver.declaredEffects
            } else {
                waiver.declaredEffects
            }
        recordEffects(
            caller,
            fx,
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
    ) {
        val effective =
            if (bypassSummaryCap) {
                fx
            } else {
                librarySummaries.cap(caller.owner, fx, steadyStateNativeOnly, readOnlySummaries)
            }
        val capped = if (bypassSummaryCap) emptySet() else fx.filter { it !in effective }.toSet()
        if (sinkCallee != null && (effective.isNotEmpty() || capped.isNotEmpty())) {
            rawSinkSites.add(RawSinkSite(caller, sinkCallee, bci, lineNumber, occurrence, originKind, fx, effective, capped, argumentHint))
        }
        if (effective.isNotEmpty()) {
            effects.addAll(effective)
            methodEffects.computeIfAbsent(caller) { sortedSetOf() }.addAll(effective)
        }
    }
}

private fun MutableMap<MethodSignature, MutableSet<MethodSignature>>.recordDispatchEdge(
    declaredCallee: MethodSignature,
    resolvedTarget: MethodSignature,
) {
    if (resolvedTarget != declaredCallee) {
        computeIfAbsent(declaredCallee) { LinkedHashSet() }.add(resolvedTarget)
    }
}
