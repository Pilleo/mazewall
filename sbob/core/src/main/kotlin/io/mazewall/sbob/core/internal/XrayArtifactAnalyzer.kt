package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.DependencyXrayOptions
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.core.XrayArtifactReport
import io.mazewall.sbob.core.XrayArtifactRole
import io.mazewall.sbob.core.XrayCompleteness
import io.mazewall.sbob.core.XrayGuaranteeGap
import io.mazewall.sbob.core.XrayGuaranteeGapCode
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayImageContext
import io.mazewall.sbob.core.XrayReport
import io.mazewall.sbob.core.XrayRiskFlag
import io.mazewall.sbob.core.XrayWitness
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodTypeDesc
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Raw uncapped single-pass per-artifact analyzer with hybrid Multi-Release handling,
 * sound `<clinit>` effect traversal, strict reflection sweep, and cross-JAR high-impact refs.
 */
internal object XrayArtifactAnalyzer {
    private const val BASE_JAVA_FEATURE = 8
    private const val MAX_SAMPLE_WITNESSES = 5
    private const val MAX_ENV_WITNESS_NAMES = 3
    private const val MAX_CONDY_DEPTH = 16

    private val highImpactEffects =
        setOf(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
            JvmEffect.JVM_EFFECT_IO_URING,
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
        )
    private val clinitHighImpactEffects = highImpactEffects
    private val exfilSinkEffects =
        setOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            JvmEffect.JVM_EFFECT_PROCESS_EXEC,
        )
    private val buildAgentRoles =
        setOf(
            XrayArtifactRole.ANNOTATION_PROCESSOR,
            XrayArtifactRole.GRADLE_PLUGIN,
            XrayArtifactRole.MAVEN_PLUGIN,
            XrayArtifactRole.JVM_AGENT,
        )
    private val buildAgentEffects = highImpactEffects - JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE
    private val unsafeOwners = setOf("sun/misc/Unsafe", "jdk/internal/misc/Unsafe")
    private val standardIndyBsmOwners =
        setOf(
            "java/lang/invoke/LambdaMetafactory",
            "java/lang/invoke/StringConcatFactory",
            "java/lang/runtime/ObjectMethods",
            "java/lang/runtime/SwitchBootstraps",
        )
    private val fullEnvTargets = setOf("java/lang/ProcessBuilder#environment")
    private val fullSysPropTargets =
        setOf("java/lang/management/RuntimeMXBean#getSystemProperties", "java/lang/System#setProperties")
    private val dynamicSysPropTargets =
        setOf("java/lang/System#setProperty", "java/lang/System#clearProperty")
    private val mhDynamicSysPropTargets =
        setOf(
            "java/lang/System#getProperty",
            "java/lang/Boolean#getBoolean",
            "java/lang/Integer#getInteger",
            "java/lang/Long#getLong",
        )
    private val externalClassLookupTargets =
        setOf(
            "java/lang/Class#forName",
            "java/lang/ClassLoader#loadClass",
            "java/lang/invoke/MethodHandles\$Lookup#findClass",
        )
    private val fieldHandleKinds =
        setOf(
            DirectMethodHandleDesc.Kind.GETTER,
            DirectMethodHandleDesc.Kind.SETTER,
            DirectMethodHandleDesc.Kind.STATIC_GETTER,
            DirectMethodHandleDesc.Kind.STATIC_SETTER,
        )

    private class SweepContext(
        val ownedClasses: Set<String>,
        val jdkIndex: JdkRuntimeIndex,
        val hierarchy: HierarchyIndex,
        val prefix: String,
        val outcome: RtaCallGraphEngine.AnalysisOutcome,
        val acc: ArtifactAccumulator,
    )

    private class ArtifactAccumulator(
        val unit: XrayArtifactLoader.LoadedArtifactUnit,
        val maxWitnessesPerCategory: Int,
    ) {
        val effects = sortedSetOf<JvmEffect>()
        val clinitEffects = sortedSetOf<JvmEffect>()
        val envVars = TreeSet<String>()
        var readsFullEnv = false
        var hasDynamicEnv = false
        val sysProps = TreeSet<String>()
        var readsFullSysProps = false
        var hasDynamicSysProp = false
        var requiresNativeAccess = false
        val reflectionWitnesses = TreeSet<String>()
        var hasDynamicDefine = false
        val nativeWitnesses = TreeSet<String>()
        val externalClassRefs = HashSet<String>()
        val ownedClasses = HashSet<String>()
        val witnessesByCategory = TreeMap<String, MutableList<XrayWitness>>()
        val seenWitnessKeys = HashSet<String>()

        fun addWitness(
            category: String,
            caller: String,
            detail: String,
            callChain: List<String>,
            tagPrefix: String = "",
        ) {
            val list = witnessesByCategory.computeIfAbsent(category) { mutableListOf() }
            if (list.size >= maxWitnessesPerCategory) return
            if (seenWitnessKeys.add("$category|$caller|$detail")) {
                list.add(XrayWitness(category = category, caller = caller, detail = "$tagPrefix$detail", callChain = callChain))
            }
        }
    }

    private data class AnalyzedEntry(
        val report: XrayArtifactReport,
        val ownedClasses: Set<String>,
        val externalRefs: Set<String>,
        val isHighImpact: Boolean,
    )

    fun analyze(
        subjectName: String,
        loadResult: XrayArtifactLoader.LoadResult,
        imageContext: XrayImageContext?,
        options: DependencyXrayOptions,
        jdkIndex: JdkRuntimeIndex,
    ): XrayReport {
        val hostFeature = Runtime.version().feature()
        val pinnedTarget =
            when {
                options.targetJdkHome != null -> jdkIndex.featureVersion
                imageContext?.detectedJdkFeature != null -> minOf(imageContext.detectedJdkFeature, hostFeature)
                else -> null
            }
        val allGaps = mutableListOf<XrayGuaranteeGap>().apply { addAll(loadResult.globalGaps) }
        val analyzed = loadResult.units.map { analyzeUnit(it, pinnedTarget, options.maxWitnessesPerCategory, jdkIndex, allGaps) }
        val finalizedReports = applyCrossJarPass(analyzed, allGaps)
        if (imageContext != null) {
            val shellNote = if (imageContext.shellWrappedEntrypoint) " and shell-wrapped ENTRYPOINT/CMD" else ""
            allGaps.add(
                XrayGuaranteeGap(
                    XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED,
                    XrayGuaranteeGapSeverity.LIMITATION,
                    "<image>",
                    "Container image contains ${imageContext.nonJvmFileCount} non-JVM regular file(s)$shellNote.",
                    "Shell scripts, OS binaries, native daemons, Python/Node/Go code, and runtime-downloaded JARs are outside JVM bytecode visibility.",
                ),
            )
        }
        val sortedGaps = allGaps.sortedWith(compareByDescending<XrayGuaranteeGap> { it.severity.ordinal }.thenBy { it.code.name }.thenBy { it.subject }.thenBy { it.why })
        val unanalyzedCount = sortedGaps.count { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        val completeness = if (sortedGaps.any { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }) XrayCompleteness.PARTIAL_UNVERIFIED else XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS
        return XrayReport(subjectName, completeness, imageContext, finalizedReports.sortedBy { it.id }, unanalyzedCount, sortedGaps)
    }

    private fun analyzeUnit(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        pinnedTarget: Int?,
        maxWitnesses: Int,
        jdkIndex: JdkRuntimeIndex,
        allGaps: MutableList<XrayGuaranteeGap>,
    ): AnalyzedEntry {
        val acc = ArtifactAccumulator(unit, maxWitnesses)
        for ((tagPrefix, sliceUniverse) in selectSlices(unit, pinnedTarget)) analyzeSlice(sliceUniverse, tagPrefix, jdkIndex, acc)
        val riskFlags = computeRiskFlags(unit, acc)
        val unitGaps = buildUnitGaps(unit, riskFlags, acc)
        allGaps.addAll(unitGaps)
        val bundledNative =
            unit.universe.nativeLibraryEntries
                .map { it.entryPath }
                .sorted()
        val isHighImpact = acc.effects.any { it in highImpactEffects } || acc.readsFullEnv || acc.hasDynamicEnv || bundledNative.isNotEmpty()
        return AnalyzedEntry(buildArtifactReport(unit, acc, riskFlags, unitGaps, bundledNative), acc.ownedClasses, acc.externalClassRefs, isHighImpact)
    }

    private fun selectSlices(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        pinnedTarget: Int?,
    ): List<Pair<String?, SnapshotUniverse>> =
        when {
            !unit.isMultiRelease || unit.applicableMrVersions.isEmpty() -> listOf(null to unit.universe)
            pinnedTarget != null -> listOf(null to unit.universe.withMultiReleaseTarget(pinnedTarget))
            else ->
                buildList {
                    add(null to unit.universe.withMultiReleaseTarget(BASE_JAVA_FEATURE))
                    unit.applicableMrVersions.sorted().forEach { ver -> add("[MR v$ver] " to unit.universe.withMultiReleaseTarget(ver)) }
                }
        }

    private fun buildUnitGaps(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        riskFlags: Set<XrayRiskFlag>,
        acc: ArtifactAccumulator,
    ): List<XrayGuaranteeGap> {
        val unitGaps = unit.initialGaps.toMutableList()
        if (XrayRiskFlag.NATIVE_OR_FFI_CODE in riskFlags) {
            unit.universe.nativeLibraryEntries.forEach { acc.nativeWitnesses.add(it.entryPath) }
            unitGaps.add(
                XrayGuaranteeGap(
                    code = XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE,
                    severity = XrayGuaranteeGapSeverity.LIMITATION,
                    subject = unit.id,
                    why = "Artifact bundles native binaries or declares non-JDK native/FFM downcall methods.",
                    whatCannotBeGuaranteed = "Syscalls executed inside native machine code cannot be verified from JVM bytecode.",
                    sampleWitnesses = acc.nativeWitnesses.take(MAX_SAMPLE_WITNESSES),
                ),
            )
        }
        if (acc.reflectionWitnesses.isNotEmpty() || acc.hasDynamicDefine) {
            unitGaps.add(
                XrayGuaranteeGap(
                    code = XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH,
                    severity = XrayGuaranteeGapSeverity.LIMITATION,
                    subject = unit.id,
                    why = "Reachable reflection, MethodHandles, dynamic class loading, Unsafe, ScriptEngine, or ServiceLoader usage detected.",
                    whatCannotBeGuaranteed = "Dynamically resolved classes, methods, or OS sinks cannot be guaranteed statically.",
                    sampleWitnesses = acc.reflectionWitnesses.take(MAX_SAMPLE_WITNESSES),
                ),
            )
        }
        val reasons =
            buildList {
                if (acc.readsFullEnv) add("System.getenv()")
                if (acc.hasDynamicEnv) add("non-literal env key")
                if (acc.readsFullSysProps) add("System.getProperties()")
                if (acc.hasDynamicSysProp) add("non-literal system property key")
            }
        if (reasons.isNotEmpty()) {
            unitGaps.add(
                XrayGuaranteeGap(
                    code = XrayGuaranteeGapCode.UNRESOLVED_ENV_OR_SYSPROP,
                    severity = XrayGuaranteeGapSeverity.LIMITATION,
                    subject = unit.id,
                    why = "Dynamic or full-map configuration read(s): ${reasons.joinToString(", ")}.",
                    whatCannotBeGuaranteed = "Exact environment variable or system property secret names accessed cannot be enumerated statically.",
                ),
            )
        }
        return unitGaps
    }

    private fun buildArtifactReport(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        acc: ArtifactAccumulator,
        riskFlags: Set<XrayRiskFlag>,
        unitGaps: List<XrayGuaranteeGap>,
        bundledNative: List<String>,
    ): XrayArtifactReport =
        XrayArtifactReport(
            id = unit.id,
            version = unit.version,
            sha256 = unit.sha256,
            location = unit.location,
            embeddedCoordinates = unit.embeddedCoordinates.sorted(),
            roles = unit.roles.sortedBy { it.ordinal },
            effects = acc.effects.sortedBy { it.ordinal },
            clinitEffects = acc.clinitEffects.sortedBy { it.ordinal },
            envVars = acc.envVars.toList(),
            readsFullEnv = acc.readsFullEnv,
            hasDynamicEnv = acc.hasDynamicEnv,
            systemProperties = acc.sysProps.toList(),
            readsFullSysProps = acc.readsFullSysProps,
            hasDynamicSysProp = acc.hasDynamicSysProp,
            requiresNativeAccess = acc.requiresNativeAccess,
            bundledNativeLibraries = bundledNative,
            riskFlags = riskFlags.sortedBy { it.ordinal },
            guaranteeGapCodes = unitGaps.map { it.code }.distinct().sortedBy { it.ordinal },
            witnesses = acc.witnessesByCategory.values.flatten(),
        )

    private fun analyzeSlice(
        sliceUniverse: SnapshotUniverse,
        tagPrefix: String?,
        jdkIndex: JdkRuntimeIndex,
        acc: ArtifactAccumulator,
    ) {
        val prefix = tagPrefix.orEmpty()
        val outcome = RtaCallGraphEngine.analyzeSinglePassRaw(sliceUniverse, jdkIndex)
        val envScan = EnvAndRuntimeContractScanner.scan(sliceUniverse, outcome)
        acc.ownedClasses.addAll(sliceUniverse.allClassNames)
        acc.effects.addAll(outcome.phaseAEffects)
        val contract = envScan.environmentContract
        acc.envVars.addAll(contract.appEnvVars)
        acc.envVars.addAll(contract.libraryEnvVars)
        acc.readsFullEnv = acc.readsFullEnv || contract.readsFullEnvironmentMap
        acc.hasDynamicEnv = acc.hasDynamicEnv || contract.hasUnresolvedEnvLookup
        acc.sysProps.addAll(contract.appSystemProperties)
        acc.sysProps.addAll(contract.librarySystemProperties)
        acc.readsFullSysProps = acc.readsFullSysProps || contract.readsFullSystemProperties
        acc.hasDynamicSysProp = acc.hasDynamicSysProp || contract.hasUnresolvedSystemPropertyLookup
        acc.requiresNativeAccess = acc.requiresNativeAccess || envScan.requiresNativeAccess

        recordSliceFindings(outcome, prefix, acc)
        val clinitOutput = RtaCallGraphEngine.analyzeClinitRaw(outcome.classHierarchy, sliceUniverse, jdkIndex)
        collectClinitEffects(clinitOutput, prefix, acc)
        sweepBytecodeSignals(outcome, sliceUniverse.allClassNames, jdkIndex, prefix, acc)
    }

    private fun recordSliceFindings(
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        prefix: String,
        acc: ArtifactAccumulator,
    ) {
        outcome.callGraph.nativeMethods.forEach { nativeSig ->
            acc.nativeWitnesses.add(nativeSig.toString())
            acc.addWitness(XrayRiskFlag.NATIVE_OR_FFI_CODE.name, nativeSig.toString(), "Non-JDK ACC_NATIVE method", listOf(nativeSig.toString()), prefix)
        }
        outcome.phaseASinkSites.forEach { site ->
            val chain = outcome.callGraph.witnessPath(site.caller)
            site.effectiveEffects.forEach { fx -> acc.addWitness(fx.name, site.caller.toString(), site.callee.toString(), chain, prefix) }
        }
        outcome.escapeFindings.forEach { finding -> recordEscapeFinding(finding, outcome, prefix, acc) }
    }

    private fun recordEscapeFinding(
        finding: RtaCallGraphEngine.EscapeFinding,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        prefix: String,
        acc: ArtifactAccumulator,
    ) {
        when (finding.type) {
            RtaCallGraphEngine.EscapeType.DYNAMIC_DEFINE_CLASS -> {
                acc.hasDynamicDefine = true
                acc.reflectionWitnesses.add("${finding.type.name}: ${finding.caller}")
                acc.addWitness(XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name, finding.caller.toString(), finding.detail, outcome.callGraph.witnessPath(finding.caller), prefix)
            }
            RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
            RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP,
            RtaCallGraphEngine.EscapeType.DYNAMIC_EVAL_OR_JNDI,
            RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING,
            -> acc.reflectionWitnesses.add("${finding.type.name}: ${finding.caller}")
            RtaCallGraphEngine.EscapeType.FFI_DOWNCALL -> {
                acc.nativeWitnesses.add("FFI_DOWNCALL: ${finding.caller}")
                acc.addWitness(XrayRiskFlag.NATIVE_OR_FFI_CODE.name, finding.caller.toString(), finding.detail, outcome.callGraph.witnessPath(finding.caller), prefix)
            }
            RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE -> {
                if (finding.caller.toString() !in acc.nativeWitnesses) {
                    acc.nativeWitnesses.add("UNMODELED_NATIVE: ${finding.caller}")
                }
            }
        }
    }

    private fun collectClinitEffects(
        clinitOutput: RtaPassOutput?,
        prefix: String,
        acc: ArtifactAccumulator,
    ) {
        if (clinitOutput == null) return
        val parents = HashMap<MethodSignature, MethodSignature?>()
        val queue = ArrayDeque<MethodSignature>()
        clinitOutput.visitedMethods
            .filter { it.name == "<clinit>" && it.descriptor == "()V" }
            .forEach { clinit ->
                parents[clinit] = null
                queue.addLast(clinit)
            }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            recordClinitMethodEffects(cur, clinitOutput.methodEffects, parents, prefix, acc)
            for (callee in clinitOutput.callEdges[cur].orEmpty()) {
                if (!parents.containsKey(callee)) {
                    parents[callee] = cur
                    queue.addLast(callee)
                }
            }
        }
        // Fallback for methods enqueued with caller = null during <clinit> pass (e.g., JBoss Logging companions).
        for (sig in clinitOutput.methodEffects.keys) {
            if (!parents.containsKey(sig)) {
                recordClinitMethodEffects(sig, clinitOutput.methodEffects, parents, prefix, acc)
            }
        }
    }

    private fun recordClinitMethodEffects(
        cur: MethodSignature,
        methodEffects: Map<MethodSignature, Set<JvmEffect>>,
        parents: Map<MethodSignature, MethodSignature?>,
        prefix: String,
        acc: ArtifactAccumulator,
    ) {
        val chain = reconstructChain(cur, parents)
        methodEffects[cur]
            .orEmpty()
            .filter { it in clinitHighImpactEffects }
            .forEach { fx ->
                acc.clinitEffects.add(fx)
                acc.addWitness(XrayRiskFlag.CLINIT_OS_SINK.name, cur.toString(), "<clinit> reaches $fx", chain, prefix)
            }
    }

    private fun reconstructChain(
        target: MethodSignature,
        parents: Map<MethodSignature, MethodSignature?>,
    ): List<String> {
        val chain = ArrayDeque<String>()
        var cursor: MethodSignature? = target
        val seen = HashSet<MethodSignature>()
        while (cursor != null && seen.add(cursor)) {
            chain.addFirst(cursor.toString())
            cursor = parents[cursor]
        }
        return chain.toList()
    }

    private fun sweepBytecodeSignals(
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        ownedClasses: Set<String>,
        jdkIndex: JdkRuntimeIndex,
        prefix: String,
        acc: ArtifactAccumulator,
    ) {
        val ctx = SweepContext(ownedClasses, jdkIndex, outcome.classHierarchy, prefix, outcome, acc)
        for (caller in outcome.callGraph.phaseAMethods) {
            val elements = ctx.hierarchy
                .findMethod(caller)
                ?.code()
                ?.orElse(null)
                ?.elementList() ?: continue
            for (index in elements.indices) {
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
                if (owner in unsafeOwners) ctx.acc.reflectionWitnesses.add("UNSAFE: $caller -> $owner.${el.name().stringValue()}")
            }
            is NewObjectInstruction -> {
                val owner = el.className().asInternalName()
                recordExternalRef(owner, ctx)
                if (owner == "java/net/URLClassLoader") {
                    ctx.acc.hasDynamicDefine = true
                    ctx.acc.reflectionWitnesses.add("URL_CLASS_LOADER: $caller")
                    ctx.acc.addWitness(XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name, caller.toString(), "Constructs URLClassLoader", ctx.outcome.callGraph.witnessPath(caller), ctx.prefix)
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
        if (bsmOwner !in standardIndyBsmOwners) {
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
        if (depth > MAX_CONDY_DEPTH || !visited.add(condy)) return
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
        val isFieldKind = mh.kind() in fieldHandleKinds
        if (!isFieldKind) {
            recordEnvAndSysPropSignals(owner, name, mh.lookupDescriptor(), isMethodHandle = true, ctx.acc)
            if (insideCondy) recordCondySinkEffects(caller, owner, name, mh.lookupDescriptor(), ctx)
        }
        val simpleTag = if (isFieldKind) null else reflectionInvokeTag(owner, name)
        when {
            simpleTag != null -> ctx.acc.reflectionWitnesses.add("$simpleTag: $caller")
            owner in unsafeOwners -> ctx.acc.reflectionWitnesses.add("UNSAFE: $caller -> $owner#$name")
            owner == "java/net/URLClassLoader" && (mh.kind() == DirectMethodHandleDesc.Kind.CONSTRUCTOR || name == "<init>" || name == "newInstance") -> {
                ctx.acc.hasDynamicDefine = true
                ctx.acc.reflectionWitnesses.add("URL_CLASS_LOADER: $caller")
                ctx.acc.addWitness(
                    XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name,
                    caller.toString(),
                    "References java/net/URLClassLoader#$name via MethodHandle",
                    ctx.outcome.callGraph.witnessPath(caller),
                    ctx.prefix,
                )
            }
            !isFieldKind && "$owner#$name" in externalClassLookupTargets ->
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
        val effects = SinkCatalog.effectsForExactCall(sig)
        if (effects.isEmpty()) return
        val chain = ctx.outcome.callGraph.witnessPath(caller)
        for (fx in effects) {
            ctx.acc.effects.add(fx)
            ctx.acc.addWitness(fx.name, caller.toString(), "condy -> $owner#$name", chain, ctx.prefix)
            if (caller.name == "<clinit>" && fx in clinitHighImpactEffects) {
                ctx.acc.clinitEffects.add(fx)
                ctx.acc.addWitness(XrayRiskFlag.CLINIT_OS_SINK.name, caller.toString(), "<clinit> condy reaches $fx via $owner#$name", chain, ctx.prefix)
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
        acc: ArtifactAccumulator,
    ) {
        val key = "$owner#$name"
        if (key in fullEnvTargets) acc.readsFullEnv = true
        if (key in fullSysPropTargets) acc.readsFullSysProps = true
        if (key in dynamicSysPropTargets) acc.hasDynamicSysProp = true
        if (!isMethodHandle) return
        if (key == "java/lang/System#getenv") {
            if (descriptor == "()Ljava/util/Map;") acc.readsFullEnv = true else acc.hasDynamicEnv = true
        } else if (key == "java/lang/System#getProperties") {
            acc.readsFullSysProps = true
        } else if (key in mhDynamicSysPropTargets) {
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
            owner in unsafeOwners -> ctx.acc.reflectionWitnesses.add("UNSAFE: $caller -> $owner#$name")
            owner == "java/net/URLClassLoader" && (name == "<init>" || name == "newInstance") -> {
                ctx.acc.hasDynamicDefine = true
                ctx.acc.reflectionWitnesses.add("URL_CLASS_LOADER: $caller")
                ctx.acc.addWitness(XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name, caller.toString(), "Uses java/net/URLClassLoader#$name", ctx.outcome.callGraph.witnessPath(caller), ctx.prefix)
            }
            "$owner#$name" in externalClassLookupTargets -> {
                val rawTarget =
                    if (owner == "java/lang/Class") {
                        BytecodeLookupHelpers.resolveForNameConstant(el.typeSymbol().descriptorString(), elements, index)
                    } else {
                        BytecodeLookupHelpers.findImmediateConstantString(elements, index)
                    }
                val target = rawTarget?.replace('.', '/')
                if (target != null && ctx.hierarchy.modelOf(target) == null) {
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

    private fun computeRiskFlags(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        acc: ArtifactAccumulator,
    ): Set<XrayRiskFlag> {
        val flags = TreeSet<XrayRiskFlag>()
        if (acc.clinitEffects.isNotEmpty()) flags.add(XrayRiskFlag.CLINIT_OS_SINK)
        val readsAnyEnv = acc.envVars.isNotEmpty() || acc.readsFullEnv || acc.hasDynamicEnv
        if (readsAnyEnv && acc.effects.any { it in exfilSinkEffects }) {
            flags.add(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR)
            val envLabel =
                if (acc.readsFullEnv) {
                    "full map"
                } else {
                    acc.envVars
                        .take(MAX_ENV_WITNESS_NAMES)
                        .joinToString(",")
                        .ifEmpty { "dynamic key" }
                }
            acc.addWitness(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name, unit.id, "Reads environment ($envLabel) and reaches ${acc.effects.filter { it in exfilSinkEffects }}", emptyList())
        }
        if (unit.roles.any { it in buildAgentRoles } && (acc.readsFullEnv || acc.effects.any { it in buildAgentEffects })) {
            flags.add(XrayRiskFlag.BUILD_OR_AGENT_OS_HOOK)
            acc.addWitness(
                XrayRiskFlag.BUILD_OR_AGENT_OS_HOOK.name,
                unit.id,
                "Roles ${unit.roles.filter { it in buildAgentRoles }} combined with OS effects ${acc.effects.filter { it in buildAgentEffects }} (readsFullEnv=${acc.readsFullEnv})",
                emptyList(),
            )
        }
        val hasNative = unit.universe.nativeLibraryEntries.isNotEmpty() || acc.nativeWitnesses.isNotEmpty()
        if (hasNative || JvmEffect.JVM_EFFECT_FFI_DOWNCALL in acc.effects || JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in acc.effects) {
            flags.add(XrayRiskFlag.NATIVE_OR_FFI_CODE)
        }
        if (acc.hasDynamicDefine) flags.add(XrayRiskFlag.DYNAMIC_CLASS_DEFINE)
        return flags
    }

    private fun applyCrossJarPass(
        analyzed: List<AnalyzedEntry>,
        allGaps: MutableList<XrayGuaranteeGap>,
    ): List<XrayArtifactReport> {
        val classToOwners = HashMap<String, MutableSet<String>>()
        val highImpactIds = analyzed.filter { it.isHighImpact }.mapTo(HashSet()) { it.report.id }
        analyzed.forEach { entry -> entry.ownedClasses.forEach { cls -> classToOwners.computeIfAbsent(cls) { HashSet() }.add(entry.report.id) } }
        val updated = analyzed.map { entry -> entry.report.copy(referencedHighImpactArtifacts = resolveHighImpactRefs(entry, classToOwners, highImpactIds)) }
        if (updated.size >= 2) {
            val referencingCount = updated.count { it.referencedHighImpactArtifacts.isNotEmpty() }
            allGaps.add(
                XrayGuaranteeGap(
                    XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
                    XrayGuaranteeGapSeverity.LIMITATION,
                    "<scan>",
                    "Each artifact is analyzed against the JDK in isolation ($referencingCount of ${updated.size} artifacts directly reference other high-impact I/O artifacts).",
                    "Reflective or interface-only calls from one JAR into another JAR's I/O APIs are not traced.",
                ),
            )
        }
        return updated
    }

    private fun resolveHighImpactRefs(
        entry: AnalyzedEntry,
        classToOwners: Map<String, Set<String>>,
        highImpactIds: Set<String>,
    ): List<String> =
        entry.externalRefs
            .asSequence()
            .flatMap { ext -> classToOwners[ext].orEmpty().asSequence() }
            .filter { ownerId -> ownerId != entry.report.id && ownerId in highImpactIds }
            .toSortedSet()
            .toList()
}
