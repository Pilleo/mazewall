package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.XrayArtifactReport
import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayImageContext
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayRiskFlag
import dev.mazewall.sbob.core.XrayWitness
import dev.mazewall.sbob.schema.JvmEffect
import java.lang.constant.DirectMethodHandleDesc
import java.util.TreeMap
import java.util.TreeSet
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Raw uncapped single-pass per-artifact analyzer with hybrid Multi-Release handling,
 * sound `<clinit>` effect traversal, strict reflection sweep, and cross-JAR high-impact refs.
 */
internal object XrayArtifactAnalyzer {
    private const val BASE_JAVA_FEATURE = 8
    private const val MAX_SAMPLE_WITNESSES = 5
    private const val MAX_ENV_WITNESS_NAMES = 3
    private const val MAX_AUTO_PARALLELISM = 4
    private const val MIN_PARALLEL_UNITS = 4
    internal const val MAX_CONDY_DEPTH = 16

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
    internal val clinitHighImpactEffects = highImpactEffects
    private val netExfilSinkEffects =
        setOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )
    private val buildAgentRoles =
        setOf(
            XrayArtifactRole.ANNOTATION_PROCESSOR,
            XrayArtifactRole.GRADLE_PLUGIN,
            XrayArtifactRole.MAVEN_PLUGIN,
            XrayArtifactRole.JVM_AGENT,
        )
    private val buildAgentEffects = highImpactEffects - JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE
    internal val unsafeOwners = setOf("sun/misc/Unsafe", "jdk/internal/misc/Unsafe")
    internal val standardIndyBsmOwners =
        setOf(
            "java/lang/invoke/LambdaMetafactory",
            "java/lang/invoke/StringConcatFactory",
            "java/lang/runtime/ObjectMethods",
            "java/lang/runtime/SwitchBootstraps",
        )
    internal val fullEnvTargets = setOf("java/lang/ProcessBuilder#environment")
    internal val fullSysPropTargets =
        setOf("java/lang/management/RuntimeMXBean#getSystemProperties", "java/lang/System#setProperties")
    internal val dynamicSysPropTargets =
        setOf("java/lang/System#setProperty", "java/lang/System#clearProperty")
    internal val mhDynamicSysPropTargets =
        setOf(
            "java/lang/System#getProperty",
            "java/lang/Boolean#getBoolean",
            "java/lang/Integer#getInteger",
            "java/lang/Long#getLong",
        )
    internal val externalClassLookupTargets =
        setOf(
            "java/lang/Class#forName",
            "java/lang/ClassLoader#loadClass",
            "java/lang/invoke/MethodHandles\$Lookup#findClass",
        )
    internal val fieldHandleKinds =
        setOf(
            DirectMethodHandleDesc.Kind.GETTER,
            DirectMethodHandleDesc.Kind.SETTER,
            DirectMethodHandleDesc.Kind.STATIC_GETTER,
            DirectMethodHandleDesc.Kind.STATIC_SETTER,
        )

    internal class ArtifactAccumulator(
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
        val ambiguousExternalUrlWitnesses = TreeSet<String>()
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
            sourceFile: String? = null,
            lineNumber: Int? = null,
        ) {
            val list = witnessesByCategory.computeIfAbsent(category) { mutableListOf() }
            if (list.size >= maxWitnessesPerCategory) return
            if (seenWitnessKeys.add("$category\u0000$caller\u0000$detail")) {
                list.add(
                    XrayWitness(
                        category = category,
                        caller = caller,
                        detail = "$tagPrefix$detail",
                        callChain = callChain,
                        sourceFile = sourceFile,
                        lineNumber = lineNumber?.takeIf { it > 0 },
                    ),
                )
            }
        }
    }

    internal data class AnalyzedEntry(
        val report: XrayArtifactReport,
        val ownedClasses: Set<String>,
        val externalRefs: Set<String>,
        val isHighImpact: Boolean,
    )

    private data class AnalyzedUnitOutcome(
        val entry: AnalyzedEntry,
        val gaps: List<XrayGuaranteeGap>,
    )

    internal fun resolveWorkerCount(
        requestedParallelism: Int,
        unitCount: Int,
        availableProcessors: Int = Runtime.getRuntime().availableProcessors(),
    ): Int {
        if (unitCount < MIN_PARALLEL_UNITS) return 1
        val desired =
            if (requestedParallelism <= 0) {
                minOf(MAX_AUTO_PARALLELISM, availableProcessors.coerceAtLeast(1))
            } else {
                requestedParallelism
            }
        return desired.coerceIn(1, unitCount)
    }

    fun analyze(
        subjectName: String,
        loadResult: XrayArtifactLoader.LoadResult,
        imageContext: XrayImageContext?,
        options: DependencyXrayOptions,
        jdkIndex: JdkRuntimeIndex,
    ): XrayReport {
        val sinkCatalog = SinkCatalog.withExtraSinks(options.extraSinksPaths)
        val hostFeature = Runtime.version().feature()
        val pinnedTarget =
            when {
                options.targetJdkHome != null -> jdkIndex.featureVersion
                imageContext?.detectedJdkFeature != null -> minOf(imageContext.detectedJdkFeature, hostFeature)
                else -> null
            }
        val allGaps = mutableListOf<XrayGuaranteeGap>().apply { addAll(loadResult.globalGaps) }
        val unitOutcomes = analyzeUnits(loadResult.units, pinnedTarget, options, jdkIndex, sinkCatalog)
        unitOutcomes.forEach { allGaps.addAll(it.gaps) }
        val analyzed = unitOutcomes.map { it.entry }
        val divergence = XrayDuplicateClassChecker.check(loadResult.units, pinnedTarget)
        divergence.gap?.let(allGaps::add)
        val finalizedReports = applyCrossJarPass(analyzed, divergence.collidingUnitIds, allGaps)
        val reachabilityResult = XrayAppReachabilityPass.apply(finalizedReports, loadResult.units, pinnedTarget, options, jdkIndex, sinkCatalog)
        reachabilityResult.gap?.let(allGaps::add)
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
        return XrayReport(
            subjectName = subjectName,
            completeness = completeness,
            imageContext = imageContext,
            artifacts = reachabilityResult.artifacts.sortedBy { it.id },
            unanalyzedArtifactCount = unanalyzedCount,
            guaranteeGaps = sortedGaps,
            analyzerVersion = SbobAnalyzerVersion.version,
            catalogSha256 = sinkCatalog.catalogSha256,
            appPackagePrefixes = reachabilityResult.normalizedAppPrefixes,
        )
    }

    private fun analyzeUnits(
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        pinnedTarget: Int?,
        options: DependencyXrayOptions,
        jdkIndex: JdkRuntimeIndex,
        sinkCatalog: SinkCatalogTable,
    ): List<AnalyzedUnitOutcome> {
        val workers = resolveWorkerCount(options.parallelism, units.size)
        if (workers <= 1) {
            return units.map { analyzeUnit(it, pinnedTarget, options.maxWitnessesPerCategory, jdkIndex, sinkCatalog) }
        }
        val executor =
            Executors.newFixedThreadPool(
                workers,
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("mazewall-xray-worker-", 0)
                    .factory(),
            )
        return try {
            val futures =
                units.map { unit ->
                    executor.submit(
                        Callable {
                            analyzeUnit(unit, pinnedTarget, options.maxWitnessesPerCategory, jdkIndex, sinkCatalog)
                        },
                    )
                }
            futures.map { future ->
                try {
                    future.get()
                } catch (ex: ExecutionException) {
                    when (val cause = ex.cause) {
                        is Error -> throw cause
                        is RuntimeException -> throw cause
                        else -> throw IllegalStateException("X-Ray artifact analysis failed", cause ?: ex)
                    }
                } catch (ex: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw IllegalStateException("X-Ray parallel artifact analysis interrupted", ex)
                }
            }
        } finally {
            executor.shutdownNow()
        }
    }

    private fun analyzeUnit(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        pinnedTarget: Int?,
        maxWitnesses: Int,
        jdkIndex: JdkRuntimeIndex,
        sinkCatalog: SinkCatalogTable,
    ): AnalyzedUnitOutcome {
        val acc = ArtifactAccumulator(unit, maxWitnesses)
        for ((tagPrefix, sliceUniverse) in selectSlices(unit, pinnedTarget)) analyzeSlice(sliceUniverse, tagPrefix, jdkIndex, sinkCatalog, acc)
        val riskFlags = computeRiskFlags(unit, acc)
        val unitGaps = buildUnitGaps(unit, riskFlags, acc)
        val bundledNative =
            unit.universe.nativeLibraryEntries
                .map { it.entryPath }
                .sorted()
        val isHighImpact = acc.effects.any { it in highImpactEffects } || acc.readsFullEnv || acc.hasDynamicEnv || bundledNative.isNotEmpty()
        return AnalyzedUnitOutcome(
            entry = AnalyzedEntry(buildArtifactReport(unit, acc, riskFlags, unitGaps, bundledNative), acc.ownedClasses, acc.externalClassRefs, isHighImpact),
            gaps = unitGaps,
        )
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
        if (acc.ambiguousExternalUrlWitnesses.isNotEmpty()) {
            unitGaps.add(
                XrayGuaranteeGap(
                    code = XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
                    severity = XrayGuaranteeGapSeverity.LIMITATION,
                    subject = unit.id,
                    why = "Artifact invokes java.net.URL read sink(s) on caller-supplied URL value(s) without constructing a network URL internally.",
                    whatCannotBeGuaranteed = "Outbound network connections can still occur if an external caller passes an http(s)/ftp/ws URL at runtime.",
                    sampleWitnesses = acc.ambiguousExternalUrlWitnesses.take(MAX_SAMPLE_WITNESSES),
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
        sinkCatalog: SinkCatalogTable,
        acc: ArtifactAccumulator,
    ) {
        val prefix = tagPrefix.orEmpty()
        val outcome =
            RtaCallGraphEngine.analyzeSinglePassRaw(
                universe = sliceUniverse,
                jdkIndex = jdkIndex,
                sinkCatalog = sinkCatalog,
                recordGraphDetails = false,
                sortVisitedMethods = false,
            )
        val envScan = EnvAndRuntimeContractScanner.scan(sliceUniverse, outcome)
        val clinitOutput = RtaCallGraphEngine.analyzeClinitRaw(outcome.classHierarchy, sliceUniverse, jdkIndex, recordGraphDetails = false)
        val lazySliceUrlContext =
            lazy(LazyThreadSafetyMode.NONE) {
                buildLazySliceUrlContext(sliceUniverse, jdkIndex, sinkCatalog, outcome.classHierarchy)
            }
        val sliceUrlContextProvider: () -> XrayUrlSinkClassifier.SliceUrlContext = { lazySliceUrlContext.value }
        acc.ownedClasses.addAll(sliceUniverse.allClassNames)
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

        recordSliceFindings(outcome, prefix, acc, sliceUrlContextProvider)
        collectClinitEffects(clinitOutput, outcome.classHierarchy, prefix, acc, sliceUrlContextProvider)
        XrayBytecodeSweeper.sweepBytecodeSignals(
            outcome = outcome,
            ownedClasses = sliceUniverse.allClassNames,
            jdkIndex = jdkIndex,
            prefix = prefix,
            acc = acc,
            sinkCatalog = sinkCatalog,
            sliceUrlContextProvider = sliceUrlContextProvider,
        )
    }

    private fun buildLazySliceUrlContext(
        sliceUniverse: SnapshotUniverse,
        jdkIndex: JdkRuntimeIndex,
        sinkCatalog: SinkCatalogTable,
        hierarchy: HierarchyIndex,
    ): XrayUrlSinkClassifier.SliceUrlContext {
        val graphOutcome =
            RtaCallGraphEngine.analyzeSinglePassRaw(
                universe = sliceUniverse,
                jdkIndex = jdkIndex,
                sinkCatalog = sinkCatalog,
                hierarchy = hierarchy,
                recordGraphDetails = true,
                sortVisitedMethods = false,
            )
        val graphClinit =
            RtaCallGraphEngine.analyzeClinitRaw(
                hierarchy = hierarchy,
                universe = sliceUniverse,
                jdkIndex = jdkIndex,
                recordGraphDetails = true,
            )
        val allSliceMethods =
            if (graphClinit != null) graphOutcome.callGraph.phaseAMethods + graphClinit.visitedMethods else graphOutcome.callGraph.phaseAMethods
        val mergedEdges =
            if (graphClinit != null) {
                HashMap<MethodSignature, MutableSet<MethodSignature>>().apply {
                    graphOutcome.callGraph.callEdges.forEach { (k, v) -> computeIfAbsent(k) { HashSet() }.addAll(v) }
                    graphClinit.callEdges.forEach { (k, v) -> computeIfAbsent(k) { HashSet() }.addAll(v) }
                }
            } else {
                graphOutcome.callGraph.callEdges
            }
        return XrayUrlSinkClassifier.buildSliceContext(allSliceMethods, mergedEdges, hierarchy)
    }

    private fun recordSliceFindings(
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        prefix: String,
        acc: ArtifactAccumulator,
        sliceUrlContextProvider: () -> XrayUrlSinkClassifier.SliceUrlContext,
    ) {
        outcome.callGraph.nativeMethods.forEach { nativeSig ->
            acc.nativeWitnesses.add(nativeSig.toString())
            acc.addWitness(
                category = XrayRiskFlag.NATIVE_OR_FFI_CODE.name,
                caller = nativeSig.toString(),
                detail = "Non-JDK ACC_NATIVE method",
                callChain = listOf(nativeSig.toString()),
                tagPrefix = prefix,
                sourceFile = outcome.classHierarchy.sourceFileOf(nativeSig.owner),
            )
        }
        val rawSiteEffects = HashSet<JvmEffect>()
        outcome.phaseASinkSites.forEach { site ->
            rawSiteEffects.addAll(site.effectiveEffects)
            val result =
                XrayUrlSinkClassifier.filterXrayEffects(
                    caller = site.caller,
                    sinkCallee = site.callee,
                    rawEffects = site.effectiveEffects,
                    hierarchy = outcome.classHierarchy,
                    isCondy = site.originKind == SinkOriginKind.JDK_METHOD_HANDLE,
                    sliceContextProvider = sliceUrlContextProvider,
                )
            if (result.verdict == XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM) {
                acc.ambiguousExternalUrlWitnesses.add("${site.caller} -> ${site.callee}")
            }
            val filtered = result.effects
            acc.effects.addAll(filtered)
            val chain = outcome.callGraph.witnessPath(site.caller)
            val sourceFile = outcome.classHierarchy.sourceFileOf(site.caller.owner)
            filtered.forEach { fx ->
                acc.addWitness(fx.name, site.caller.toString(), site.callee.toString(), chain, prefix, sourceFile, site.lineNumber)
            }
        }
        outcome.phaseAEffects.filterTo(acc.effects) { it !in rawSiteEffects }
        outcome.escapeFindings.forEach { finding -> recordEscapeFinding(finding, outcome, prefix, acc) }
    }

    private fun recordEscapeFinding(
        finding: RtaCallGraphEngine.EscapeFinding,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        prefix: String,
        acc: ArtifactAccumulator,
    ) {
        val sourceFile = outcome.classHierarchy.sourceFileOf(finding.caller.owner)
        when (finding.type) {
            RtaCallGraphEngine.EscapeType.DYNAMIC_DEFINE_CLASS -> {
                acc.hasDynamicDefine = true
                acc.reflectionWitnesses.add("${finding.type.name}: ${finding.caller}")
                acc.addWitness(
                    category = XrayRiskFlag.DYNAMIC_CLASS_DEFINE.name,
                    caller = finding.caller.toString(),
                    detail = finding.detail,
                    callChain = outcome.callGraph.witnessPath(finding.caller),
                    tagPrefix = prefix,
                    sourceFile = sourceFile,
                )
            }
            RtaCallGraphEngine.EscapeType.DYNAMIC_CLASS_FOR_NAME,
            RtaCallGraphEngine.EscapeType.DYNAMIC_METHOD_HANDLE_LOOKUP,
            RtaCallGraphEngine.EscapeType.DYNAMIC_EVAL_OR_JNDI,
            RtaCallGraphEngine.EscapeType.UNSAFE_JACKSON_TYPING,
            -> acc.reflectionWitnesses.add("${finding.type.name}: ${finding.caller}")
            RtaCallGraphEngine.EscapeType.FFI_DOWNCALL -> {
                acc.nativeWitnesses.add("FFI_DOWNCALL: ${finding.caller}")
                acc.addWitness(
                    category = XrayRiskFlag.NATIVE_OR_FFI_CODE.name,
                    caller = finding.caller.toString(),
                    detail = finding.detail,
                    callChain = outcome.callGraph.witnessPath(finding.caller),
                    tagPrefix = prefix,
                    sourceFile = sourceFile,
                )
            }
            RtaCallGraphEngine.EscapeType.UNMODELED_NATIVE -> {
                if (finding.caller.toString() !in acc.nativeWitnesses) {
                    acc.nativeWitnesses.add("UNMODELED_NATIVE: ${finding.caller}")
                }
            }
        }
    }

    private fun computeRiskFlags(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        acc: ArtifactAccumulator,
    ): Set<XrayRiskFlag> {
        val flags = TreeSet<XrayRiskFlag>()
        if (acc.clinitEffects.isNotEmpty()) flags.add(XrayRiskFlag.CLINIT_OS_SINK)
        addEnvRiskFlags(unit, acc, flags)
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

    private fun addEnvRiskFlags(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        acc: ArtifactAccumulator,
        flags: MutableSet<XrayRiskFlag>,
    ) {
        val readsAnyEnv = acc.envVars.isNotEmpty() || acc.readsFullEnv || acc.hasDynamicEnv
        if (!readsAnyEnv) return
        val envLabel =
            if (acc.readsFullEnv) {
                "full map"
            } else {
                acc.envVars
                    .take(MAX_ENV_WITNESS_NAMES)
                    .joinToString(",")
                    .ifEmpty { "dynamic key" }
            }
        val netSinks = acc.effects.filter { it in netExfilSinkEffects }
        if (netSinks.isNotEmpty()) {
            flags.add(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR)
            acc.addWitness(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name, unit.id, "Reads environment ($envLabel) and reaches $netSinks", emptyList())
        }
        if (JvmEffect.JVM_EFFECT_PROCESS_EXEC in acc.effects) {
            flags.add(XrayRiskFlag.ENV_AND_EXEC_PAIR)
            acc.addWitness(
                XrayRiskFlag.ENV_AND_EXEC_PAIR.name,
                unit.id,
                "Reads environment ($envLabel) and reaches [${JvmEffect.JVM_EFFECT_PROCESS_EXEC}]",
                emptyList(),
            )
        }
    }

    internal fun reconstructChain(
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
}

private data class FilteredClinitEffects(
    val effectsByCaller: Map<MethodSignature, Set<JvmEffect>>,
    val linesByCallerEffect: Map<Pair<MethodSignature, JvmEffect>, Int>,
)

private fun collectClinitEffects(
    clinitOutput: RtaPassOutput?,
    hierarchy: HierarchyIndex,
    prefix: String,
    acc: XrayArtifactAnalyzer.ArtifactAccumulator,
    sliceUrlContextProvider: () -> XrayUrlSinkClassifier.SliceUrlContext,
) {
    if (clinitOutput == null) return
    val filteredClinit = filterClinitMethodEffects(clinitOutput, hierarchy, acc, sliceUrlContextProvider)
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
        recordClinitMethodEffects(cur, filteredClinit, hierarchy, parents, prefix, acc)
        for (callee in clinitOutput.callEdges[cur].orEmpty()) {
            if (!parents.containsKey(callee)) {
                parents[callee] = cur
                queue.addLast(callee)
            }
        }
    }
    // Fallback for methods reached without callEdges (recordGraphDetails = false) or enqueued with caller = null.
    val fallbackParents = if (clinitOutput.callEdges.isEmpty()) clinitOutput.witnessParents else parents
    for (sig in filteredClinit.effectsByCaller.keys) {
        if (!parents.containsKey(sig)) {
            recordClinitMethodEffects(sig, filteredClinit, hierarchy, fallbackParents, prefix, acc)
        }
    }
}

private fun filterClinitMethodEffects(
    clinitOutput: RtaPassOutput,
    hierarchy: HierarchyIndex,
    acc: XrayArtifactAnalyzer.ArtifactAccumulator,
    sliceUrlContextProvider: () -> XrayUrlSinkClassifier.SliceUrlContext,
): FilteredClinitEffects {
    val rawByCaller = HashMap<MethodSignature, MutableSet<JvmEffect>>()
    val filteredByCaller = HashMap<MethodSignature, MutableSet<JvmEffect>>()
    val linesByCallerEffect = HashMap<Pair<MethodSignature, JvmEffect>, Int>()
    for (site in clinitOutput.rawSinkSites) {
        rawByCaller.computeIfAbsent(site.caller) { HashSet() }.addAll(site.effectiveEffects)
        val result =
            XrayUrlSinkClassifier.filterXrayEffects(
                caller = site.caller,
                sinkCallee = site.callee,
                rawEffects = site.effectiveEffects,
                hierarchy = hierarchy,
                isCondy = site.originKind == SinkOriginKind.JDK_METHOD_HANDLE,
                sliceContextProvider = sliceUrlContextProvider,
            )
        if (result.verdict == XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM) {
            acc.ambiguousExternalUrlWitnesses.add("${site.caller} -> ${site.callee}")
        }
        val filtered = result.effects
        if (filtered.isNotEmpty()) {
            filteredByCaller.computeIfAbsent(site.caller) { sortedSetOf() }.addAll(filtered)
            site.lineNumber?.takeIf { it > 0 }?.let { line ->
                filtered.forEach { fx -> linesByCallerEffect.merge(site.caller to fx, line, ::minOf) }
            }
        }
    }
    for ((caller, effects) in clinitOutput.methodEffects) {
        val rawSiteEffects = rawByCaller[caller].orEmpty()
        val nonSite = effects.filter { it !in rawSiteEffects }
        if (nonSite.isNotEmpty()) {
            filteredByCaller.computeIfAbsent(caller) { sortedSetOf() }.addAll(nonSite)
        }
    }
    return FilteredClinitEffects(filteredByCaller, linesByCallerEffect)
}

private fun recordClinitMethodEffects(
    cur: MethodSignature,
    filteredClinit: FilteredClinitEffects,
    hierarchy: HierarchyIndex,
    parents: Map<MethodSignature, MethodSignature?>,
    prefix: String,
    acc: XrayArtifactAnalyzer.ArtifactAccumulator,
) {
    val chain = XrayArtifactAnalyzer.reconstructChain(cur, parents)
    val sourceFile = hierarchy.sourceFileOf(cur.owner)
    filteredClinit.effectsByCaller[cur]
        .orEmpty()
        .filter { it in XrayArtifactAnalyzer.clinitHighImpactEffects }
        .forEach { fx ->
            acc.clinitEffects.add(fx)
            acc.addWitness(
                category = XrayRiskFlag.CLINIT_OS_SINK.name,
                caller = cur.toString(),
                detail = "<clinit> reaches $fx",
                callChain = chain,
                tagPrefix = prefix,
                sourceFile = sourceFile,
                lineNumber = filteredClinit.linesByCallerEffect[cur to fx],
            )
        }
}

private fun applyCrossJarPass(
    analyzed: List<XrayArtifactAnalyzer.AnalyzedEntry>,
    collidingUnitIds: Set<String>,
    allGaps: MutableList<XrayGuaranteeGap>,
): List<XrayArtifactReport> {
    val classToOwners = HashMap<String, MutableSet<String>>()
    val highImpactIds = analyzed.filter { it.isHighImpact }.mapTo(HashSet()) { it.report.id }
    analyzed.forEach { entry -> entry.ownedClasses.forEach { cls -> classToOwners.computeIfAbsent(cls) { HashSet() }.add(entry.report.id) } }
    val updated =
        analyzed.map { entry ->
            val refs = resolveHighImpactRefs(entry, classToOwners, highImpactIds)
            val gapCodes =
                if (entry.report.id in collidingUnitIds) {
                    (entry.report.guaranteeGapCodes + XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE)
                        .distinct()
                        .sortedBy { it.ordinal }
                } else {
                    entry.report.guaranteeGapCodes
                }
            entry.report.copy(
                referencedHighImpactArtifacts = refs,
                guaranteeGapCodes = gapCodes,
            )
        }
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
    entry: XrayArtifactAnalyzer.AnalyzedEntry,
    classToOwners: Map<String, Set<String>>,
    highImpactIds: Set<String>,
): List<String> =
    entry.externalRefs
        .asSequence()
        .flatMap { ext -> classToOwners[ext].orEmpty().asSequence() }
        .filter { ownerId -> ownerId != entry.report.id && ownerId in highImpactIds }
        .toSortedSet()
        .toList()
