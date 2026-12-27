package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SinkOriginKind
import io.mazewall.sbob.core.StaticHoleArgument
import io.mazewall.sbob.schema.EscapeKind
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
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DirectMethodHandleDesc.Kind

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
    private val excludeRootDispatchOwners: Set<String> = emptySet(),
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
    private val disableBuiltinSuppressions = ctx.disableBuiltinSuppressions
    private val classToLibraryJar = ctx.classToLibraryJar
    private val libraryOriginsByJar = ctx.libraryOriginsByJar
    private val visited = HashSet<MethodSignature>()
    private val queue = ArrayDeque<MethodSignature>()
    private val closure = RtaPassHelpers.ClassClosureQueues()
    private val witnessParents = LinkedHashMap<MethodSignature, MethodSignature?>()
    private val callEdges = LinkedHashMap<MethodSignature, MutableSet<MethodSignature>>()
    private val reachableClasses = sortedSetOf<String>()
    private val triggeredConditions = HashSet<String>()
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
    private val constantCallbacks =
        RtaPassHelpers.ConstantDescCallbacks(
            allowClass = ::allowClass,
            initializeClass = ::initializeClass,
            allowDescriptorTypes = ::allowDescriptorTypes,
            handleMethodHandle = ::handleDirectMethodHandleArg,
            recordLambdaHost = { lambdaHosts.add(it) },
            recordDynamicEscape = { caller, detail -> escapeFindings.add(RtaPassHelpers.dynamicLookupFinding(caller, detail, appClasses)) },
        )

    fun run(roots: Set<MethodSignature>): RtaPassOutput {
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
        for (root in roots) {
            if (dispatchRootVirtually) {
                seedVirtualRoot(root, hierarchy, recordGraphDetails, callEdges, ::enqueueMethod) { owner, sig, caller ->
                    dispatchVirtual(owner, sig, caller, excludeRootDispatchOwners)
                }
            } else {
                enqueueMethod(root, null)
            }
        }
        drainClassWorklists()
        while (queue.isNotEmpty()) {
            analyzeMethod(queue.removeFirst())
            drainClassWorklists()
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
            if (recordWitnessParents) witnessParents.putIfAbsent(sig, caller)
            queue.addLast(sig)
        }
    }

    private fun allowClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        closure.enqueueAllow(rawName, caller)
        drainClassWorklists()
    }

    private fun initializeClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
        closure.enqueueInit(rawName, caller)
        drainClassWorklists()
    }

    private fun instantiateClass(
        rawName: String,
        caller: MethodSignature?,
    ) {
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
        model?.superclass()?.ifPresent { closure.enqueueInit(it.asInternalName(), caller) }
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
        for (ancestor in hierarchy.supertypesPlusSelf(internalName)) {
            val pending = virtualWaitlist[ancestor] ?: continue
            for ((sig, waitCaller) in pending) {
                dispatchResolvedTarget(internalName, sig, waitCaller, bci = 0, lineNumber = null)
            }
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
            if (hierarchy.modelOf(jniTarget) != null) {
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
        val cursor = MethodLocationCursor()
        currentCursor = cursor
        for (index in elements.indices) {
            val el = elements[index]
            if (el is LineNumber) cursor.lineNumber = el.line()
            inspectElement(sig, elements, index)
            if (el is Instruction) cursor.bytecodeIndex += el.sizeInBytes()
            drainClassWorklists()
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
                if (hierarchy.modelOf(target) != null) {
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

    private fun handleInvokeDynamic(
        caller: MethodSignature,
        el: InvokeDynamicInstruction,
    ) {
        allowDescriptorTypes(el.typeSymbol().descriptorString(), caller)
        val bsm = el.bootstrapMethod()
        val bsmOwner = BytecodeLookupHelpers.descriptorToInternal(bsm.owner().descriptorString())
        if (bsmOwner in BytecodeLookupHelpers.bootstrapHiddenHostOwners) {
            lambdaHosts.add(caller.owner)
        }
        handleDirectMethodHandleArg(caller, bsm)
        if (!RtaPassHelpers.isStandardBootstrapOwner(bsmOwner)) {
            val detail = "Dynamic invokedynamic bootstrap method $bsmOwner#${bsm.methodName()} in $caller"
            escapeFindings.add(RtaPassHelpers.dynamicLookupFinding(caller, detail, appClasses))
        }
        if (bsmOwner == "java/lang/invoke/LambdaMetafactory") {
            val retType = el.typeSymbol().returnType()
            if (!retType.isPrimitive) instantiateClass(retType.descriptorString(), caller)
        }
        for (arg in el.bootstrapArgs()) {
            RtaPassHelpers.inspectConstantDesc(caller, arg, constantCallbacks)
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
                hierarchy.resolveMethodHierarchy(owner, target.name, target.descriptor)?.let { resolved ->
                    if (recordGraphDetails) callEdges.recordDispatchEdge(target, resolved)
                    enqueueMethod(resolved, caller)
                }
            }
            Kind.VIRTUAL, Kind.INTERFACE_VIRTUAL -> {
                allowClass(owner, caller)
                checkMethodHandleSinkAndEscapes(caller, target)
                dispatchVirtual(owner, target, caller)
                hierarchy.resolveMethodHierarchy(owner, target.name, target.descriptor)?.let { resolved ->
                    if (recordGraphDetails) callEdges.recordDispatchEdge(target, resolved)
                    enqueueMethod(resolved, caller)
                }
                dispatchCallbacks(caller, target, emptyList(), -1)
            }
            Kind.STATIC, Kind.INTERFACE_STATIC, Kind.SPECIAL, Kind.INTERFACE_SPECIAL -> {
                checkMethodHandleSinkAndEscapes(caller, target)
                hierarchy.resolveMethodHierarchy(owner, target.name, target.descriptor)?.let { resolved ->
                    if (recordGraphDetails) callEdges.recordDispatchEdge(target, resolved)
                    enqueueMethod(resolved, caller)
                }
                dispatchCallbacks(caller, target, emptyList(), -1)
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
            !disableBuiltinSuppressions &&
                target.owner == "java/lang/foreign/Linker" &&
                target.name == "downcallHandle" &&
                JniLibraryCatalog.findBuiltinFfi(caller.toString(), appClasses, classToLibraryJar) != null
        val bci = currentCursor.bytecodeIndex
        val line = currentCursor.lineNumber
        if (!isBuiltinFfi) {
            inheritedSinkEffects(target).takeIf { it.isNotEmpty() }?.let {
                recordEffects(caller, it, sinkCallee = target, originKind = SinkOriginKind.JDK_METHOD_HANDLE, bci = bci, lineNumber = line)
            }
        }
        if (RtaPassHelpers.isInheritedConfigurableOpenChannel(target, hierarchy) ||
            RtaPassHelpers.isInheritedConfigurableRandomAccessFile(target, hierarchy)
        ) {
            recordEffects(
                caller,
                setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                sinkCallee = target,
                originKind = SinkOriginKind.JDK_METHOD_HANDLE,
                bci = bci,
                lineNumber = line,
            )
        }
        BytecodeLookupHelpers
            .classifyMethodHandleEscape(
                caller,
                target,
                reflectiveLookupWrappers,
                hierarchy,
                disableBuiltinSuppressions,
                appClasses,
                classToLibraryJar,
            )?.let { applyEscapeOutcome(caller, it, target) }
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
            appToLibraryEdges.add(AppLibraryBoundaryEdge(caller, callee, currentCursor.bytecodeIndex, currentCursor.lineNumber, occ))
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
        dispatchCallbacks(caller, callee, elements, index)
    }

    private fun dispatchCallbacks(
        caller: MethodSignature,
        callee: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
    ) {
        for (callback in JdkCallbackDispatches.resolveAll(callee, elements, index, hierarchy)) {
            when (callback) {
                is JdkCallbackDispatches.DispatchTarget.Exact -> enqueueMethod(callback.method, caller)
                is JdkCallbackDispatches.DispatchTarget.Virtual -> dispatchVirtual(callback.owner, callback.method, caller)
            }
        }
    }

    private fun dispatchVirtual(
        owner: String,
        callee: MethodSignature,
        caller: MethodSignature?,
        excludedSubtypes: Set<String> = emptySet(),
    ) {
        val directFlags = hierarchy.findMethod(callee)?.flags()?.flagsMask() ?: 0
        if ((directFlags and ClassFile.ACC_PRIVATE) != 0) {
            // JEP 181 / JVMS §5.4.3.3: invokevirtual on a private method binds directly to callee.
            enqueueMethod(callee, caller)
            return
        }
        val waitForOwner = virtualWaitlist.computeIfAbsent(owner) { LinkedHashMap() }
        if (waitForOwner.containsKey(callee)) {
            if (recordGraphDetails && caller != null) {
                callEdges.computeIfAbsent(caller) { LinkedHashSet() }.add(callee)
            }
            return
        }
        waitForOwner[callee] = caller
        if (owner in instantiatedTypes) {
            dispatchResolvedTarget(owner, callee, caller, currentCursor.bytecodeIndex, currentCursor.lineNumber)
        }
        RtaPassHelpers.dispatchVirtualSubtypes(owner, hierarchy, instantiatedTypes, excludedSubtypes) { effective ->
            dispatchResolvedTarget(effective, callee, caller, currentCursor.bytecodeIndex, currentCursor.lineNumber)
        }
    }

    private fun dispatchResolvedTarget(
        cls: String,
        declared: MethodSignature,
        waitCaller: MethodSignature?,
        bci: Int,
        lineNumber: Int?,
    ) {
        val resolved = hierarchy.resolveMethodHierarchy(cls, declared.name, declared.descriptor)
        if (resolved != null) {
            if (recordGraphDetails) callEdges.recordDispatchEdge(declared, resolved)
            enqueueMethod(resolved, waitCaller)
        }
        val resolvedModel = resolved?.let { hierarchy.modelOf(it.owner) }
        val resolvedFlags = resolved?.let { hierarchy.findMethod(it)?.flags()?.flagsMask() } ?: 0
        val isConcreteClassOverride =
            resolved != null &&
                (resolvedFlags and ClassFile.ACC_ABSTRACT) == 0 &&
                ((resolvedModel?.flags()?.flagsMask() ?: 0) and ClassFile.ACC_INTERFACE) == 0
        if (!isConcreteClassOverride && inheritedSinkEffects(declared).isEmpty()) {
            val subtypeSig = MethodSignature(cls, declared.name, declared.descriptor)
            val fx =
                inheritedSinkEffects(subtypeSig).ifEmpty {
                    if (RtaPassHelpers.isInheritedConfigurableOpenChannel(subtypeSig, hierarchy) ||
                        RtaPassHelpers.isInheritedConfigurableRandomAccessFile(subtypeSig, hierarchy)
                    ) {
                        setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
                    } else {
                        emptySet()
                    }
                }
            if (fx.isNotEmpty()) {
                val targetCaller = waitCaller ?: subtypeSig
                recordEffects(targetCaller, fx, sinkCallee = subtypeSig, bci = bci, lineNumber = lineNumber)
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
            !disableBuiltinSuppressions &&
                callee.owner == "java/lang/foreign/Linker" &&
                callee.name == "downcallHandle" &&
                JniLibraryCatalog.findBuiltinFfi(caller.toString(), appClasses, classToLibraryJar) != null
        val bci = currentCursor.bytecodeIndex
        val line = currentCursor.lineNumber
        val hint = SinkLiteralExtractor.extract(callee, elements, index)
        if (!isBuiltinFfi) {
            inheritedSinkEffects(callee).takeIf { it.isNotEmpty() }?.let {
                recordEffects(caller, it, sinkCallee = callee, bci = bci, lineNumber = line, occurrence = occurrence, argumentHint = hint)
            }
        }
        if (RtaPassHelpers.isInheritedConfigurableOpenChannel(callee, hierarchy)) {
            val fx = BytecodeLookupHelpers.classifyChannelOpenEffects(elements, index)
            recordEffects(caller, fx, sinkCallee = callee, bci = bci, lineNumber = line, occurrence = occurrence, argumentHint = hint)
        }
        if (RtaPassHelpers.isInheritedConfigurableRandomAccessFile(callee, hierarchy)) {
            val fx = BytecodeLookupHelpers.classifyRandomAccessFileMode(elements, index)
            recordEffects(caller, fx, sinkCallee = callee, bci = bci, lineNumber = line, occurrence = occurrence, argumentHint = hint)
        }
        val collectedTuples = LinkedHashSet<List<String>>()
        StaticProxyTupleExtractor.collectIfProxyCall(callee, elements, index, hierarchy, collectedTuples)
        for (tuple in collectedTuples) {
            proxyTuples.add(tuple)
            tuple.forEach { allowClass(it, caller) }
        }
        BytecodeLookupHelpers
            .classifyEscapeCallSite(
                caller,
                elements,
                index,
                callee,
                hierarchy,
                exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers,
                disableBuiltinSuppressions,
                appClasses,
                classToLibraryJar,
            )?.let { applyEscapeOutcome(caller, it, callee) }
    }

    private fun inheritedSinkEffects(callee: MethodSignature): Set<JvmEffect> =
        sinkMemo.getOrPut(callee) {
            val direct = SinkCatalog.effectsForExactCall(callee)
            if (direct.isNotEmpty() || callee.name == "<init>") direct else BytecodeLookupHelpers.walkSupertypesForSink(callee, hierarchy)
        }

    private fun applyEscapeOutcome(
        caller: MethodSignature,
        outcome: BytecodeLookupHelpers.EscapeCallOutcome,
        callee: MethodSignature,
    ) {
        when (outcome) {
            is BytecodeLookupHelpers.EscapeCallOutcome.InstantiateTarget -> instantiateClass(outcome.internalName, caller)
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
                val waiverKind = outcome.waiverKind ?: return
                val waiver = waivers.waivers.firstOrNull { it.escapeKind == waiverKind && it.caller == caller.toString() } ?: return
                val fx = if (steadyStateNativeOnly) waiver.steadyStateEffects ?: waiver.declaredEffects else waiver.declaredEffects
                val kind = if (waiverKind == EscapeKind.FFI_DOWNCALL) SinkOriginKind.FFI_DOWNCALL else SinkOriginKind.JDK_CATALOG
                recordEffects(caller, fx, bypassSummaryCap = true, sinkCallee = callee, originKind = kind)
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
        argumentHint: StaticHoleArgument = StaticHoleArgument.Unresolved,
    ) {
        val effective =
            if (bypassSummaryCap) fx else librarySummaries.cap(caller.owner, fx, steadyStateNativeOnly, readOnlySummaries)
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
