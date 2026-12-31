package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.XrayRiskFlag
import dev.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LineNumber
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Raw uncapped single-pass per-artifact analyzer with hybrid Multi-Release handling,
 * sound `<clinit>` effect traversal, strict reflection sweep, and cross-JAR high-impact refs.
 */
internal object XrayBytecodeSweeper {
    class SweepContext(
        val ownedClasses: Set<String>,
        val jdkIndex: JdkRuntimeIndex,
        val hierarchy: HierarchyIndex,
        val prefix: String,
        val outcome: RtaCallGraphEngine.AnalysisOutcome,
        val acc: XrayArtifactAnalyzer.ArtifactAccumulator,
        val sliceUrlContext: XrayUrlSinkClassifier.SliceUrlContext? = null,
        val sinkCatalog: SinkCatalogTable = hierarchy.sinkCatalog,
        var currentLine: Int? = null,
        val sliceUrlContextProvider: (() -> XrayUrlSinkClassifier.SliceUrlContext)? = null,
    )

    fun sweepBytecodeSignals(
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        ownedClasses: Set<String>,
        jdkIndex: JdkRuntimeIndex,
        prefix: String,
        acc: XrayArtifactAnalyzer.ArtifactAccumulator,
        sliceUrlContext: XrayUrlSinkClassifier.SliceUrlContext? = null,
        sinkCatalog: SinkCatalogTable = outcome.classHierarchy.sinkCatalog,
        sliceUrlContextProvider: (() -> XrayUrlSinkClassifier.SliceUrlContext)? = null,
    ) {
        val ctx =
            SweepContext(
                ownedClasses,
                jdkIndex,
                outcome.classHierarchy,
                prefix,
                outcome,
                acc,
                sliceUrlContext,
                sinkCatalog,
                sliceUrlContextProvider = sliceUrlContextProvider,
            )
        for (caller in outcome.callGraph.phaseAMethods) {
            ctx.currentLine = null
            val elements = ctx.hierarchy
                .findMethod(caller)
                ?.code()
                ?.orElse(null)
                ?.elementList() ?: continue
            for (index in elements.indices) {
                val el = elements[index]
                if (el is LineNumber) ctx.currentLine = el.line().takeIf { it > 0 }
                inspectSweepElement(caller, elements, index, ctx)
            }
        }
    }

    private fun inspectSweepElement(
        caller: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        ctx: SweepContext,
    ) {
        when (val el = elements[index]) {
            is InvokeInstruction -> {
                val owner = el.owner().asInternalName()
                val name = el.name().stringValue()
                recordExternalRef(owner, ctx)
                recordEnvAndSysPropSignals(owner, name, el.typeSymbol().descriptorString(), isMethodHandle = false, ctx.acc)
                inspectReflectionInvoke(caller, el, elements, index, ctx)
            }
            is InvokeDynamicInstruction -> inspectInvokeDynamic(caller, el, ctx)
            is ConstantInstruction -> inspectConstant(caller, el, ctx)
            is FieldInstruction -> {
                val owner = el.owner().asInternalName()
                recordExternalRef(owner, ctx)
                if (owner in XrayArtifactAnalyzer.unsafeOwners) ctx.acc.reflectionWitnesses.add("UNSAFE: $caller -> $owner.${el.name().stringValue()}")
            }
            is NewObjectInstruction -> {
                val owner = el.className().asInternalName()
                recordExternalRef(owner, ctx)
                if (owner == "java/net/URLClassLoader") {
                    ctx.acc.hasDynamicDefine = true
                    ctx.acc.reflectionWitnesses.add("URL_CLASS_LOADER: $caller")
                    ctx.acc.addWitness(
                        category = XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name,
                        caller = caller.toString(),
                        detail = "Constructs URLClassLoader",
                        callChain = ctx.outcome.callGraph.witnessPath(caller),
                        tagPrefix = ctx.prefix,
                        sourceFile = ctx.hierarchy.sourceFileOf(caller.owner),
                        lineNumber = ctx.currentLine,
                    )
                }
            }
            is TypeCheckInstruction -> recordExternalRef(el.type().asInternalName(), ctx)
            else -> Unit
        }
    }

    private fun inspectInvokeDynamic(
        caller: MethodSignature,
        el: InvokeDynamicInstruction,
        ctx: SweepContext,
    ) {
        recordMethodTypeExternalRefs(el.typeSymbol(), ctx)
        val bsm = el.bootstrapMethod()
        val bsmOwner = BytecodeLookupHelpers.descriptorToInternal(bsm.owner().descriptorString())
        if (bsmOwner !in XrayArtifactAnalyzer.standardIndyBsmOwners) {
            ctx.acc.reflectionWitnesses.add("CUSTOM_INDY_BSM: $caller -> $bsmOwner#${bsm.methodName()}")
        }
        inspectMethodHandleDesc(caller, bsm, ctx, insideCondy = false)
        for (arg in el.bootstrapArgs()) {
            inspectConstantDesc(caller, arg, ctx, depth = 0, visited = HashSet(), insideCondy = false)
        }
    }

    private fun inspectConstant(
        caller: MethodSignature,
        el: ConstantInstruction,
        ctx: SweepContext,
    ) {
        val value: ConstantDesc? = el.constantValue()
        if (value != null) {
            inspectConstantDesc(caller, value, ctx, depth = 0, visited = HashSet(), insideCondy = false)
        }
    }

    private fun inspectConstantDesc(
        caller: MethodSignature,
        value: ConstantDesc,
        ctx: SweepContext,
        depth: Int,
        visited: MutableSet<DynamicConstantDesc<*>>,
        insideCondy: Boolean,
    ) {
        if (value is DynamicConstantDesc<*>) {
            inspectDynamicConstantDesc(caller, value, ctx, depth, visited)
        } else if (value is DirectMethodHandleDesc) {
            inspectMethodHandleDesc(caller, value, ctx, insideCondy)
        }
        if (value is ClassDesc && !value.isPrimitive) {
            recordExternalRef(value.descriptorString(), ctx)
        } else if (value is MethodTypeDesc) {
            recordMethodTypeExternalRefs(value, ctx)
        }
    }

    private fun inspectDynamicConstantDesc(
        caller: MethodSignature,
        condy: DynamicConstantDesc<*>,
        ctx: SweepContext,
        depth: Int,
        visited: MutableSet<DynamicConstantDesc<*>>,
    ) {
        if (depth > XrayArtifactAnalyzer.MAX_CONDY_DEPTH || !visited.add(condy)) return
        if (!condy.constantType().isPrimitive) {
            recordExternalRef(condy.constantType().descriptorString(), ctx)
        }
        val bsm = condy.bootstrapMethod()
        val bsmOwner = BytecodeLookupHelpers.descriptorToInternal(bsm.owner().descriptorString())
        if (bsmOwner != "java/lang/invoke/ConstantBootstraps" || bsm.methodName() == "invoke") {
            ctx.acc.reflectionWitnesses.add("CONDY_DYNAMIC_BSM: $caller -> $bsmOwner#${bsm.methodName()}")
        }
        inspectMethodHandleDesc(caller, bsm, ctx, insideCondy = true)
        for (arg in condy.bootstrapArgsList()) {
            inspectConstantDesc(caller, arg, ctx, depth + 1, visited, insideCondy = true)
        }
    }

    private fun inspectMethodHandleDesc(
        caller: MethodSignature,
        mh: DirectMethodHandleDesc,
        ctx: SweepContext,
        insideCondy: Boolean = false,
    ) {
        val owner = BytecodeLookupHelpers.descriptorToInternal(mh.owner().descriptorString())
        recordExternalRef(owner, ctx)
        val name = mh.methodName()
        val isFieldKind = mh.kind() in XrayArtifactAnalyzer.fieldHandleKinds
        if (!isFieldKind) {
            recordEnvAndSysPropSignals(owner, name, mh.lookupDescriptor(), isMethodHandle = true, ctx.acc)
            if (insideCondy) recordCondySinkEffects(caller, owner, name, mh.lookupDescriptor(), ctx)
        }
        val simpleTag = if (isFieldKind) null else reflectionInvokeTag(owner, name)
        when {
            simpleTag != null -> ctx.acc.reflectionWitnesses.add("$simpleTag: $caller")
            owner in XrayArtifactAnalyzer.unsafeOwners -> ctx.acc.reflectionWitnesses.add("UNSAFE: $caller -> $owner#$name")
            owner == "java/net/URLClassLoader" && (mh.kind() == DirectMethodHandleDesc.Kind.CONSTRUCTOR || name == "<init>" || name == "newInstance") -> {
                ctx.acc.hasDynamicDefine = true
                ctx.acc.reflectionWitnesses.add("URL_CLASS_LOADER: $caller")
                ctx.acc.addWitness(
                    XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name,
                    caller.toString(),
                    "References java/net/URLClassLoader#$name via MethodHandle",
                    ctx.outcome.callGraph.witnessPath(caller),
                    ctx.prefix,
                    ctx.hierarchy.sourceFileOf(caller.owner),
                    ctx.currentLine,
                )
            }
            !isFieldKind && "$owner#$name" in XrayArtifactAnalyzer.externalClassLookupTargets ->
                ctx.acc.reflectionWitnesses.add("DYNAMIC_CLASS_LOOKUP_MH: $caller -> $owner#$name")
        }
    }

    private fun recordCondySinkEffects(
        caller: MethodSignature,
        owner: String,
        name: String,
        lookupDesc: String,
        ctx: SweepContext,
    ) {
        val sig = MethodSignature(owner, name, lookupDesc)
        val filterResult =
            XrayUrlSinkClassifier.filterXrayEffects(
                caller = caller,
                sinkCallee = sig,
                rawEffects = ctx.sinkCatalog.effectsForExactCall(sig),
                hierarchy = ctx.hierarchy,
                sliceContext = ctx.sliceUrlContext,
                isCondy = true,
                sliceContextProvider = ctx.sliceUrlContextProvider,
            )
        if (filterResult.verdict == XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM) {
            ctx.acc.ambiguousExternalUrlWitnesses.add("$caller -> $sig")
        }
        val effects = filterResult.effects
        if (effects.isEmpty()) return
        val chain = ctx.outcome.callGraph.witnessPath(caller)
        val sourceFile = ctx.hierarchy.sourceFileOf(caller.owner)
        for (fx in effects) {
            ctx.acc.effects.add(fx)
            ctx.acc.addWitness(fx.name, caller.toString(), "condy -> $owner#$name", chain, ctx.prefix, sourceFile, ctx.currentLine)
            if (caller.name == "<clinit>" && fx in XrayArtifactAnalyzer.clinitHighImpactEffects) {
                ctx.acc.clinitEffects.add(fx)
                ctx.acc.addWitness(
                    XrayRiskFlag.CLINIT_OS_SINK.name,
                    caller.toString(),
                    "<clinit> condy reaches $fx via $owner#$name",
                    chain,
                    ctx.prefix,
                    sourceFile,
                    ctx.currentLine,
                )
            }
        }
        if (JvmEffect.JVM_EFFECT_FFI_DOWNCALL in effects || JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in effects) {
            ctx.acc.nativeWitnesses.add("CONDY_NATIVE: $caller -> $owner#$name")
        }
    }

    private fun recordEnvAndSysPropSignals(
        owner: String,
        name: String,
        descriptor: String,
        isMethodHandle: Boolean,
        acc: XrayArtifactAnalyzer.ArtifactAccumulator,
    ) {
        val key = "$owner#$name"
        if (key in XrayArtifactAnalyzer.fullEnvTargets) acc.readsFullEnv = true
        if (key in XrayArtifactAnalyzer.fullSysPropTargets) acc.readsFullSysProps = true
        if (key in XrayArtifactAnalyzer.dynamicSysPropTargets) acc.hasDynamicSysProp = true
        if (!isMethodHandle) return
        if (key == "java/lang/System#getenv") {
            if (descriptor == "()Ljava/util/Map;") acc.readsFullEnv = true else acc.hasDynamicEnv = true
        } else if (key == "java/lang/System#getProperties") {
            acc.readsFullSysProps = true
        } else if (key in XrayArtifactAnalyzer.mhDynamicSysPropTargets) {
            acc.hasDynamicSysProp = true
        }
    }

    private fun recordMethodTypeExternalRefs(
        mt: MethodTypeDesc,
        ctx: SweepContext,
    ) {
        if (!mt.returnType().isPrimitive) recordExternalRef(mt.returnType().descriptorString(), ctx)
        for (p in mt.parameterList()) {
            if (!p.isPrimitive) recordExternalRef(p.descriptorString(), ctx)
        }
    }

    private fun inspectReflectionInvoke(
        caller: MethodSignature,
        el: InvokeInstruction,
        elements: List<CodeElement>,
        index: Int,
        ctx: SweepContext,
    ) {
        val owner = el.owner().asInternalName()
        val name = el.name().stringValue()
        val simpleTag = reflectionInvokeTag(owner, name)
        when {
            simpleTag != null -> ctx.acc.reflectionWitnesses.add("$simpleTag: $caller")
            owner in XrayArtifactAnalyzer.unsafeOwners -> ctx.acc.reflectionWitnesses.add("UNSAFE: $caller -> $owner#$name")
            owner == "java/net/URLClassLoader" && (name == "<init>" || name == "newInstance") -> {
                ctx.acc.hasDynamicDefine = true
                ctx.acc.reflectionWitnesses.add("URL_CLASS_LOADER: $caller")
                ctx.acc.addWitness(
                    XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name,
                    caller.toString(),
                    "Uses java/net/URLClassLoader#$name",
                    ctx.outcome.callGraph.witnessPath(caller),
                    ctx.prefix,
                    ctx.hierarchy.sourceFileOf(caller.owner),
                    ctx.currentLine,
                )
            }
            "$owner#$name" in XrayArtifactAnalyzer.externalClassLookupTargets -> {
                val rawTarget =
                    if (owner == "java/lang/Class") {
                        BytecodeLookupHelpers.resolveForNameConstant(el.typeSymbol().descriptorString(), elements, index)
                    } else {
                        BytecodeLookupHelpers.findImmediateConstantString(elements, index)
                    }
                val target = rawTarget?.replace('.', '/')
                if (target != null && !ctx.hierarchy.hasClass(target)) {
                    ctx.acc.reflectionWitnesses.add("CLASS_FOR_NAME_EXTERNAL: $caller -> $target")
                } else if (target == null && owner == "java/lang/ClassLoader") {
                    ctx.acc.reflectionWitnesses.add("DYNAMIC_CLASS_LOAD: $caller -> $owner#$name")
                }
            }
        }
    }

    private fun reflectionInvokeTag(
        owner: String,
        name: String,
    ): String? =
        when {
            owner == "java/lang/reflect/Method" && name == "invoke" -> "METHOD_INVOKE"
            owner == "java/lang/reflect/Constructor" && name == "newInstance" -> "CONSTRUCTOR_NEW_INSTANCE"
            owner == "java/lang/Class" && name == "newInstance" -> "CLASS_NEW_INSTANCE"
            owner == "javax/script/ScriptEngine" && name == "eval" -> "SCRIPT_ENGINE_EVAL"
            owner == "java/util/ServiceLoader" && (name == "load" || name == "loadInstalled") -> "SERVICE_LOADER"
            else -> null
        }

    private fun recordExternalRef(
        rawOwner: String,
        ctx: SweepContext,
    ) {
        val owner = ClassStructureTypeExtractor.stripArrayComponent(rawOwner) ?: return
        if (owner !in ctx.ownedClasses && !ctx.jdkIndex.classExists(owner)) ctx.acc.externalClassRefs.add(owner)
    }
}
