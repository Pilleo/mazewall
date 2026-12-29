package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SinkOriginKind
import io.mazewall.sbob.core.StaticHoleArgument
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeElement
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DirectMethodHandleDesc.Kind

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal class RtaInvocationDispatcher(
    private val runner: RtaPassRunner,
) {
    fun handleInvokeDynamic(
        caller: MethodSignature,
        el: InvokeDynamicInstruction,
    ) {
        runner.allowDescriptorTypes(el.typeSymbol().descriptorString(), caller)
        val bsm = el.bootstrapMethod()
        val bsmOwner = BytecodeLookupHelpers.descriptorToInternal(bsm.owner().descriptorString())
        if (bsmOwner in BytecodeLookupHelpers.bootstrapHiddenHostOwners) {
            runner.lambdaHosts.add(caller.owner)
        }
        handleDirectMethodHandleArg(caller, bsm)
        if (!RtaPassHelpers.isStandardBootstrapOwner(bsmOwner)) {
            val detail = "Dynamic invokedynamic bootstrap method $bsmOwner#${bsm.methodName()} in $caller"
            runner.escapeFindings.add(RtaPassHelpers.dynamicLookupFinding(caller, detail, runner.appClasses))
        }
        if (bsmOwner == "java/lang/invoke/LambdaMetafactory") {
            val retType = el.typeSymbol().returnType()
            if (!retType.isPrimitive) runner.instantiateClass(retType.descriptorString(), caller)
        }
        for (arg in el.bootstrapArgs()) {
            RtaPassHelpers.inspectConstantDesc(caller, arg, runner.constantCallbacks)
        }
    }

    fun handleDirectMethodHandleArg(
        caller: MethodSignature,
        arg: DirectMethodHandleDesc,
    ) {
        runner.allowDescriptorTypes(arg.lookupDescriptor(), caller)
        val owner = BytecodeLookupHelpers.descriptorToInternal(arg.owner().descriptorString())
        val target = MethodSignature(owner, arg.methodName(), arg.lookupDescriptor())
        when (checkNotNull(arg.kind())) {
            Kind.CONSTRUCTOR -> {
                runner.instantiateClass(owner, caller)
                checkMethodHandleSinkAndEscapes(caller, target)
                runner.hierarchy.resolveMethodHierarchy(owner, target.name, target.descriptor)?.let { resolved ->
                    if (runner.recordGraphDetails) runner.callEdges.recordDispatchEdge(target, resolved)
                    runner.enqueueMethod(resolved, caller)
                }
            }
            Kind.VIRTUAL, Kind.INTERFACE_VIRTUAL -> {
                runner.allowClass(owner, caller)
                checkMethodHandleSinkAndEscapes(caller, target)
                dispatchVirtual(owner, target, caller)
                runner.hierarchy.resolveMethodHierarchy(owner, target.name, target.descriptor)?.let { resolved ->
                    if (runner.recordGraphDetails) runner.callEdges.recordDispatchEdge(target, resolved)
                    runner.enqueueMethod(resolved, caller)
                }
                dispatchCallbacks(caller, target, emptyList(), -1)
            }
            Kind.STATIC, Kind.INTERFACE_STATIC, Kind.SPECIAL, Kind.INTERFACE_SPECIAL -> {
                checkMethodHandleSinkAndEscapes(caller, target)
                runner.hierarchy.resolveMethodHierarchy(owner, target.name, target.descriptor)?.let { resolved ->
                    if (runner.recordGraphDetails) runner.callEdges.recordDispatchEdge(target, resolved)
                    runner.enqueueMethod(resolved, caller)
                }
                dispatchCallbacks(caller, target, emptyList(), -1)
            }
            Kind.STATIC_GETTER, Kind.STATIC_SETTER -> runner.initializeClass(owner, caller)
            Kind.GETTER, Kind.SETTER -> runner.allowClass(owner, caller)
        }
    }

    private fun checkMethodHandleSinkAndEscapes(
        caller: MethodSignature,
        target: MethodSignature,
    ) {
        val isBuiltinFfi =
            !runner.disableBuiltinSuppressions &&
                target.owner == "java/lang/foreign/Linker" &&
                target.name == "downcallHandle" &&
                JniLibraryCatalog.findBuiltinFfi(caller.toString(), runner.appClasses, runner.classToLibraryJar) != null
        val bci = runner.currentCursor.bytecodeIndex
        val line = runner.currentCursor.lineNumber
        if (!isBuiltinFfi) {
            inheritedSinkEffects(target).takeIf { it.isNotEmpty() }?.let {
                recordEffects(caller, it, sinkCallee = target, originKind = SinkOriginKind.JDK_METHOD_HANDLE, bci = bci, lineNumber = line)
            }
        }
        if (RtaPassHelpers.isInheritedConfigurableOpenChannel(target, runner.hierarchy, runner.hierarchy.sinkCatalog) ||
            RtaPassHelpers.isInheritedConfigurableRandomAccessFile(target, runner.hierarchy, runner.hierarchy.sinkCatalog)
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
                runner.reflectiveLookupWrappers,
                runner.hierarchy,
                runner.disableBuiltinSuppressions,
                runner.appClasses,
                runner.classToLibraryJar,
            )?.let { applyEscapeOutcome(caller, it, target) }
    }

    fun handleInvoke(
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
            runner.initializeClass(owner, caller)
        } else {
            runner.allowClass(owner, caller)
        }
        runner.allowDescriptorTypes(desc, caller)
        val occ = runner.currentCursor.nextOccurrence(callee)
        if (caller.owner in runner.appClasses && !runner.jdkIndex.classExists(owner) && owner !in runner.appClasses) {
            runner.appToLibraryEdges.add(AppLibraryBoundaryEdge(caller, callee, runner.currentCursor.bytecodeIndex, runner.currentCursor.lineNumber, occ))
        }
        checkSinkAndEscapes(caller, elements, index, callee, occ)
        if (el.opcode().name == "INVOKESTATIC" || el.opcode().name == "INVOKESPECIAL") {
            runner.hierarchy.resolveMethodHierarchy(owner, name, desc)?.let { resolved ->
                if (runner.recordGraphDetails) runner.callEdges.recordDispatchEdge(callee, resolved)
                runner.enqueueMethod(resolved, caller)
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
        for (callback in JdkCallbackDispatches.resolveAll(callee, elements, index, runner.hierarchy)) {
            when (callback) {
                is JdkCallbackDispatches.DispatchTarget.Exact -> runner.enqueueMethod(callback.method, caller)
                is JdkCallbackDispatches.DispatchTarget.Virtual -> dispatchVirtual(callback.owner, callback.method, caller)
            }
        }
    }

    fun dispatchVirtual(
        owner: String,
        callee: MethodSignature,
        caller: MethodSignature?,
        excludedSubtypes: Set<String> = emptySet(),
    ) {
        val directFlags = runner.hierarchy
            .findMethod(callee)
            ?.flags()
            ?.flagsMask() ?: 0
        if ((directFlags and ClassFile.ACC_PRIVATE) != 0) {
            // JEP 181 / JVMS §5.4.3.3: invokevirtual on a private method binds directly to callee.
            runner.enqueueMethod(callee, caller)
            return
        }
        val waitForOwner = runner.virtualWaitlist.computeIfAbsent(owner) { LinkedHashMap() }
        if (waitForOwner.containsKey(callee)) {
            if (runner.recordGraphDetails && caller != null) {
                runner.callEdges.computeIfAbsent(caller) { LinkedHashSet() }.add(callee)
            }
            return
        }
        waitForOwner[callee] = caller
        if (owner in runner.instantiatedTypes) {
            dispatchResolvedTarget(owner, callee, caller, runner.currentCursor.bytecodeIndex, runner.currentCursor.lineNumber)
        }
        RtaPassHelpers.dispatchVirtualSubtypes(owner, runner.hierarchy, runner.instantiatedTypes, excludedSubtypes) { effective ->
            dispatchResolvedTarget(effective, callee, caller, runner.currentCursor.bytecodeIndex, runner.currentCursor.lineNumber)
        }
    }

    fun dispatchResolvedTarget(
        cls: String,
        declared: MethodSignature,
        waitCaller: MethodSignature?,
        bci: Int,
        lineNumber: Int?,
    ) {
        val resolved = runner.hierarchy.resolveMethodHierarchy(cls, declared.name, declared.descriptor)
        if (resolved != null) {
            if (runner.recordGraphDetails) runner.callEdges.recordDispatchEdge(declared, resolved)
            runner.enqueueMethod(resolved, waitCaller)
        }
        val resolvedModel = resolved?.let { runner.hierarchy.modelOf(it.owner) }
        val resolvedFlags = resolved?.let {
            runner.hierarchy
            .findMethod(it)
            ?.flags()
            ?.flagsMask()
        } ?: 0
        val isConcreteClassOverride =
            resolved != null &&
                (resolvedFlags and ClassFile.ACC_ABSTRACT) == 0 &&
                ((resolvedModel?.flags()?.flagsMask() ?: 0) and ClassFile.ACC_INTERFACE) == 0
        val subtypeSig = MethodSignature(cls, declared.name, declared.descriptor)
        val declaredEffects = inheritedSinkEffects(declared)
        val fx =
            if (!isConcreteClassOverride && declaredEffects.isEmpty()) {
                inheritedSinkEffects(subtypeSig).ifEmpty {
                    if (RtaPassHelpers.isInheritedConfigurableOpenChannel(subtypeSig, runner.hierarchy, runner.hierarchy.sinkCatalog) ||
                        RtaPassHelpers.isInheritedConfigurableRandomAccessFile(subtypeSig, runner.hierarchy, runner.hierarchy.sinkCatalog)
                    ) {
                        setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
                    } else {
                        emptySet()
                    }
                }
            } else {
                inheritedSinkEffects(subtypeSig) - declaredEffects
            }
        if (fx.isNotEmpty()) {
            val targetCaller = waitCaller ?: subtypeSig
            recordEffects(targetCaller, fx, sinkCallee = subtypeSig, bci = bci, lineNumber = lineNumber)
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
            !runner.disableBuiltinSuppressions &&
                callee.owner == "java/lang/foreign/Linker" &&
                callee.name == "downcallHandle" &&
                JniLibraryCatalog.findBuiltinFfi(caller.toString(), runner.appClasses, runner.classToLibraryJar) != null
        val bci = runner.currentCursor.bytecodeIndex
        val line = runner.currentCursor.lineNumber
        val hint = SinkLiteralExtractor.extract(callee, elements, index)
        if (!isBuiltinFfi) {
            inheritedSinkEffects(callee).takeIf { it.isNotEmpty() }?.let {
                recordEffects(caller, it, sinkCallee = callee, bci = bci, lineNumber = line, occurrence = occurrence, argumentHint = hint)
            }
        }
        if (RtaPassHelpers.isInheritedConfigurableOpenChannel(callee, runner.hierarchy, runner.hierarchy.sinkCatalog)) {
            val fx = BytecodeLookupHelpers.classifyChannelOpenEffects(elements, index, runner.hierarchy.sinkCatalog)
            recordEffects(caller, fx, sinkCallee = callee, bci = bci, lineNumber = line, occurrence = occurrence, argumentHint = hint)
        }
        if (RtaPassHelpers.isInheritedConfigurableRandomAccessFile(callee, runner.hierarchy, runner.hierarchy.sinkCatalog)) {
            val fx = BytecodeLookupHelpers.classifyRandomAccessFileMode(elements, index)
            recordEffects(caller, fx, sinkCallee = callee, bci = bci, lineNumber = line, occurrence = occurrence, argumentHint = hint)
        }
        val collectedTuples = LinkedHashSet<List<String>>()
        StaticProxyTupleExtractor.collectIfProxyCall(callee, elements, index, runner.hierarchy, collectedTuples)
        for (tuple in collectedTuples) {
            runner.proxyTuples.add(tuple)
            tuple.forEach { runner.allowClass(it, caller) }
        }
        BytecodeLookupHelpers
            .classifyEscapeCallSite(
                caller,
                elements,
                index,
                callee,
                runner.hierarchy,
                runner.exemptReflectiveBootstrapOwners,
                runner.reflectiveLookupWrappers,
                runner.disableBuiltinSuppressions,
                runner.appClasses,
                runner.classToLibraryJar,
            )?.let { applyEscapeOutcome(caller, it, callee) }
    }

    private fun inheritedSinkEffects(callee: MethodSignature): Set<JvmEffect> =
        runner.sinkMemo.getOrPut(callee) {
            val direct = runner.hierarchy.sinkCatalog.effectsForExactCall(callee)
            if (callee.name == "<init>") {
                direct
            } else {
                val inherited = BytecodeLookupHelpers.walkSupertypesForSink(callee, runner.hierarchy, runner.hierarchy.sinkCatalog)
                when {
                    inherited.isEmpty() -> direct
                    direct.isEmpty() -> inherited
                    else -> direct + inherited
                }
            }
        }

    private fun applyEscapeOutcome(
        caller: MethodSignature,
        outcome: BytecodeLookupHelpers.EscapeCallOutcome,
        callee: MethodSignature,
    ) {
        when (outcome) {
            is BytecodeLookupHelpers.EscapeCallOutcome.InstantiateTarget -> runner.instantiateClass(outcome.internalName, caller)
            is BytecodeLookupHelpers.EscapeCallOutcome.BuiltinFfi ->
                recordEffects(
                    caller,
                    if (runner.steadyStateNativeOnly) outcome.model.steadyStateEffects else outcome.model.phase0Effects,
                    sinkCallee = callee,
                    originKind = SinkOriginKind.FFI_DOWNCALL,
                    bci = runner.currentCursor.bytecodeIndex,
                    lineNumber = runner.currentCursor.lineNumber,
                )
            is BytecodeLookupHelpers.EscapeCallOutcome.UnboundEscape -> {
                runner.escapeFindings.add(
                    RtaCallGraphEngine.EscapeFinding(
                        type = outcome.type,
                        caller = caller,
                        detail = outcome.detail,
                        isApplicationCode = caller.owner in runner.appClasses,
                        targetsJdkSinkClass = outcome.targetsJdkSinkClass,
                    ),
                )
                val waiverKind = outcome.waiverKind ?: return
                val waiver = runner.waivers.waivers.firstOrNull { it.escapeKind == waiverKind && it.caller == caller.toString() } ?: return
                val fx = if (runner.steadyStateNativeOnly) waiver.steadyStateEffects ?: waiver.declaredEffects else waiver.declaredEffects
                val kind = if (waiverKind == EscapeKind.FFI_DOWNCALL) SinkOriginKind.FFI_DOWNCALL else SinkOriginKind.JDK_CATALOG
                recordEffects(caller, fx, bypassSummaryCap = true, sinkCallee = callee, originKind = kind)
            }
        }
    }

    fun recordEffects(
        caller: MethodSignature,
        fx: Set<JvmEffect>,
        bypassSummaryCap: Boolean = false,
        sinkCallee: MethodSignature? = null,
        originKind: SinkOriginKind = SinkOriginKind.JDK_CATALOG,
        bci: Int = runner.currentCursor.bytecodeIndex,
        lineNumber: Int? = runner.currentCursor.lineNumber,
        occurrence: Int = 0,
        argumentHint: StaticHoleArgument = StaticHoleArgument.Unresolved,
    ) {
        val effective =
            if (bypassSummaryCap) fx else runner.librarySummaries.cap(caller.owner, fx, runner.steadyStateNativeOnly, runner.readOnlySummaries)
        val capped = if (bypassSummaryCap) emptySet() else fx.filter { it !in effective }.toSet()
        if (sinkCallee != null && (effective.isNotEmpty() || capped.isNotEmpty())) {
            runner.rawSinkSites.add(RawSinkSite(caller, sinkCallee, bci, lineNumber, occurrence, originKind, fx, effective, capped, argumentHint))
        }
        if (effective.isNotEmpty()) {
            runner.effects.addAll(effective)
            runner.methodEffects.computeIfAbsent(caller) { sortedSetOf() }.addAll(effective)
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
