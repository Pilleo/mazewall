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
import java.lang.constant.DirectMethodHandleDesc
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
    private val clinitHighImpactEffects =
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
        )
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
    private val buildAgentEffects =
        setOf(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
            JvmEffect.JVM_EFFECT_IO_URING,
        )
    private val unsafeOwners = setOf("sun/misc/Unsafe", "jdk/internal/misc/Unsafe")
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
            allGaps.add(nonJvmContentGap(imageContext))
        }
        val sortedGaps =
            allGaps.sortedWith(
                compareByDescending<XrayGuaranteeGap> { it.severity.ordinal }
                    .thenBy { it.code.name }
                    .thenBy { it.subject }
                    .thenBy { it.why },
            )
        val unanalyzedCount = sortedGaps.count { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        val completeness =
            if (sortedGaps.any { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }) {
                XrayCompleteness.PARTIAL_UNVERIFIED
            } else {
                XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS
            }
        return XrayReport(subjectName, completeness, imageContext, finalizedReports.sortedBy { it.id }, unanalyzedCount, sortedGaps)
    }

    private fun nonJvmContentGap(imageContext: XrayImageContext): XrayGuaranteeGap {
        val shellNote = if (imageContext.shellWrappedEntrypoint) " and shell-wrapped ENTRYPOINT/CMD" else ""
        return XrayGuaranteeGap(
            code = XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED,
            severity = XrayGuaranteeGapSeverity.LIMITATION,
            subject = "<image>",
            why = "Container image contains ${imageContext.nonJvmFileCount} non-JVM regular file(s)$shellNote.",
            whatCannotBeGuaranteed = "Shell scripts, OS binaries, native daemons, Python/Node/Go code, and runtime-downloaded JARs are outside JVM bytecode visibility.",
        )
    }

    private fun analyzeUnit(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        pinnedTarget: Int?,
        maxWitnesses: Int,
        jdkIndex: JdkRuntimeIndex,
        allGaps: MutableList<XrayGuaranteeGap>,
    ): AnalyzedEntry {
        val acc = ArtifactAccumulator(unit, maxWitnesses)
        for ((tagPrefix, sliceUniverse) in selectSlices(unit, pinnedTarget)) {
            analyzeSlice(sliceUniverse, tagPrefix, jdkIndex, acc)
        }
        val riskFlags = computeRiskFlags(unit, acc)
        val unitGaps = buildUnitGaps(unit, riskFlags, acc)
        allGaps.addAll(unitGaps)
        val bundledNative = unit.universe.nativeLibraryEntries
            .map { it.entryPath }
            .sorted()
        val isHighImpact =
            acc.effects.any { it in highImpactEffects } || acc.readsFullEnv || acc.hasDynamicEnv || bundledNative.isNotEmpty()
        val report = buildArtifactReport(unit, acc, riskFlags, unitGaps, bundledNative)
        return AnalyzedEntry(report, acc.ownedClasses, acc.externalClassRefs, isHighImpact)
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
        unresolvedEnvReasons(acc).takeIf { it.isNotEmpty() }?.let { reasons ->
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

    private fun unresolvedEnvReasons(acc: ArtifactAccumulator): List<String> =
        buildList {
            if (acc.readsFullEnv) add("System.getenv()")
            if (acc.hasDynamicEnv) add("non-literal env key")
            if (acc.readsFullSysProps) add("System.getProperties()")
            if (acc.hasDynamicSysProp) add("non-literal system property key")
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
            RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING,
            -> acc.reflectionWitnesses.add("${finding.type.name}: ${finding.caller}")
            RtaCallGraphEngine.EscapeType.FFI_DOWNCALL -> {
                acc.nativeWitnesses.add("FFI_DOWNCALL: ${finding.caller}")
                acc.addWitness(XrayRiskFlag.NATIVE_OR_FFI_CODE.name, finding.caller.toString(), finding.detail, outcome.callGraph.witnessPath(finding.caller), prefix)
            }
            RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE -> acc.nativeWitnesses.add("UNMODELED_NATIVE: ${finding.caller}")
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
                recordExternalRef(el.owner().asInternalName(), ctx)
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
        inspectMethodHandleDesc(caller, el.bootstrapMethod(), ctx)
        for (arg in el.bootstrapArgs()) {
            when {
                arg is DirectMethodHandleDesc -> inspectMethodHandleDesc(caller, arg, ctx)
                arg is ClassDesc && !arg.isPrimitive -> recordExternalRef(arg.descriptorString(), ctx)
                arg is MethodTypeDesc -> recordMethodTypeExternalRefs(arg, ctx)
            }
        }
    }

    private fun inspectConstant(
        caller: MethodSignature,
        el: ConstantInstruction,
        ctx: SweepContext,
    ) {
        val value = el.constantValue()
        when {
            value is DirectMethodHandleDesc -> inspectMethodHandleDesc(caller, value, ctx)
            value is ClassDesc && !value.isPrimitive -> recordExternalRef(value.descriptorString(), ctx)
            value is MethodTypeDesc -> recordMethodTypeExternalRefs(value, ctx)
        }
    }

    private fun inspectMethodHandleDesc(
        caller: MethodSignature,
        mh: DirectMethodHandleDesc,
        ctx: SweepContext,
    ) {
        val owner = BytecodeLookupHelpers.descriptorToInternal(mh.owner().descriptorString())
        recordExternalRef(owner, ctx)
        val name = mh.methodName()
        val isFieldKind = mh.kind() in fieldHandleKinds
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
            !isFieldKind && isExternalClassLookup(owner, name) ->
                ctx.acc.reflectionWitnesses.add("DYNAMIC_CLASS_LOOKUP_MH: $caller -> $owner#$name")
        }
    }

    private fun recordMethodTypeExternalRefs(
        mt: MethodTypeDesc,
        ctx: SweepContext,
    ) {
        if (!mt.returnType().isPrimitive) {
            recordExternalRef(mt.returnType().descriptorString(), ctx)
        }
        for (p in mt.parameterList()) {
            if (!p.isPrimitive) {
                recordExternalRef(p.descriptorString(), ctx)
            }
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
            isExternalClassLookup(owner, name) -> {
                val rawTarget =
                    if (owner == "java/lang/Class") {
                        BytecodeLookupHelpers.resolveForNameConstant(el.typeSymbol().descriptorString(), elements, index)
                    } else {
                        BytecodeLookupHelpers.findImmediateConstantString(elements, index)
                    }
                val target = rawTarget?.replace('.', '/')
                if (target != null && ctx.hierarchy.modelOf(target) == null) {
                    ctx.acc.reflectionWitnesses.add("CLASS_FOR_NAME_EXTERNAL: $caller -> $target")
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
            owner == "javax/script/ScriptEngine" && name == "eval" -> "SCRIPT_ENGINE_EVAL"
            owner == "java/util/ServiceLoader" && name == "load" -> "SERVICE_LOADER"
            else -> null
        }

    private fun isExternalClassLookup(
        owner: String,
        name: String,
    ): Boolean =
        (owner == "java/lang/Class" && name == "forName") ||
            (owner == "java/lang/invoke/MethodHandles\$Lookup" && name == "findClass")

    private fun recordExternalRef(
        rawOwner: String,
        ctx: SweepContext,
    ) {
        val owner = ClassStructureTypeExtractor.stripArrayComponent(rawOwner) ?: return
        if (owner !in ctx.ownedClasses && !ctx.jdkIndex.classExists(owner)) {
            ctx.acc.externalClassRefs.add(owner)
        }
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
            val envLabel = if (acc.readsFullEnv) {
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
        if (unit.universe.nativeLibraryEntries.isNotEmpty() || acc.nativeWitnesses.isNotEmpty() || JvmEffect.JVM_EFFECT_FFI_DOWNCALL in acc.effects) {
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
        analyzed.forEach { entry ->
            entry.ownedClasses.forEach { cls -> classToOwners.computeIfAbsent(cls) { HashSet() }.add(entry.report.id) }
        }
        val updated = analyzed.map { entry -> entry.report.copy(referencedHighImpactArtifacts = resolveHighImpactRefs(entry, classToOwners, highImpactIds)) }
        if (updated.size >= 2) {
            val referencingCount = updated.count { it.referencedHighImpactArtifacts.isNotEmpty() }
            allGaps.add(
                XrayGuaranteeGap(
                    code = XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
                    severity = XrayGuaranteeGapSeverity.LIMITATION,
                    subject = "<scan>",
                    why = "Each artifact is analyzed against the JDK in isolation ($referencingCount of ${updated.size} artifacts directly reference other high-impact I/O artifacts).",
                    whatCannotBeGuaranteed = "Reflective or interface-only calls from one JAR into another JAR's I/O APIs are not traced.",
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
