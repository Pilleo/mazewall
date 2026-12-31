package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.EffectWitness
import dev.mazewall.sbob.core.ExplanationWindow
import dev.mazewall.sbob.core.GeneratorResult
import dev.mazewall.sbob.core.LibraryJarOrigin
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SbobExplainReport
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.UnsummarizedLibraryReport
import dev.mazewall.sbob.schema.JvmEffect
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md

internal object SbobExplainBuilder {
    private data class MethodOrigin(
        val label: String,
        val jarName: String?,
        val matchedSummaryId: String?,
    )

    private data class ExplainContext(
        val appClasses: Set<String>,
        val classToJar: Map<String, String>,
        val librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        val reachableClasses: Set<String>,
        val logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        val maxWitnessesPerEffect: Int,
        val hierarchy: HierarchyIndex,
    )

    fun build(
        universe: ClasspathUniverse,
        result: GeneratorResult,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        maxWitnessesPerEffect: Int,
        envAndRuntime: EnvAndRuntimeContractScanner.ScanResult? = null,
        scopeSuitability: List<dev.mazewall.sbob.core.ScopeTargetAssessment> = emptyList(),
    ): SbobExplainReport {
        val snapshot = universe as? SnapshotUniverse
        val classToJar = snapshot?.classToLibraryJar.orEmpty()
        val ctx =
            ExplainContext(
                appClasses = universe.appClassNames,
                classToJar = classToJar,
                librarySummaries = librarySummaries,
                reachableClasses = outcome.callGraph.reachableClasses,
                logging = logging,
                maxWitnessesPerEffect = maxWitnessesPerEffect,
                hierarchy = outcome.classHierarchy,
            )
        val startupWitnesses =
            collectStartupWitnesses(ctx, outcome)
        val steadyWitnesses =
            collectSteadyStateWitnesses(ctx, outcome)
        val unsummarized =
            collectUnsummarizedLibraries(snapshot, outcome, librarySummaries)
        val profile = result.jvmProfile
        val fx = profile.processEffects
        return SbobExplainReport(
            jarName = universe.jarName,
            profileName = result.baseProfile.metadata.name,
            canonicalContentSha256 = result.canonicalContentSha256,
            requiredEffects = fx.required,
            absentAndDeniedEffects = fx.absentAndDenied,
            steadyStateDroppedEffects = fx.steadyStatePostStartupDrop,
            steadyStateRetainedEffects = outcome.phaseBEffects.sortedBy { it.ordinal },
            effectWitnesses = startupWitnesses + steadyWitnesses,
            appliedLibrarySummaries = profile.audit.appliedLibrarySummaries,
            unsummarizedLibraries = unsummarized,
            appliedWaiverIds = profile.audit.appliedWaivers.map { it.id },
            boundedLibraryEscapeCount = profile.audit.boundedLibraryEscapes.size,
            ioSurface = buildIoSurface(result, outcome, envAndRuntime),
            scopeSuitability = scopeSuitability,
        )
    }

    private fun buildIoSurface(
        result: GeneratorResult,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        envAndRuntime: EnvAndRuntimeContractScanner.ScanResult?,
    ): dev.mazewall.sbob.core.SbobIoSurface {
        val profile = result.jvmProfile
        val inboundEndpoints =
            result.baseProfile.spec.endpoints
                .map { ep -> "${ep.methods.joinToString("|")} ${ep.endpoint}".trim() }
                .sorted()
        val inputEffects =
            setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
            )
        val outputEffects =
            setOf(
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                JvmEffect.JVM_EFFECT_PROCESS_EXEC,
                JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
                JvmEffect.JVM_EFFECT_IO_URING,
            )
        return dev.mazewall.sbob.core.SbobIoSurface(
            inboundEndpoints = inboundEndpoints,
            environmentReads = envAndRuntime?.environmentReads.orEmpty(),
            systemPropertyReads = envAndRuntime?.systemPropertyReads.orEmpty(),
            inputChannels = collectIoChannels(outcome.phaseASinkSites, inputEffects),
            outputChannels = collectIoChannels(outcome.phaseASinkSites, outputEffects),
            bundledNativeLibraries = profile.nativeLibraries.bundledLoadAllowed
                .map { it.entryPath }
                .sorted(),
            runtimeSummary =
                dev.mazewall.sbob.core.SbobRuntimeSummary(
                    minClassfileMajor = envAndRuntime?.minClassfileMajor ?: profile.runtimeInvariants.minClassfileMajor,
                    maxClassfileMajor = envAndRuntime?.maxClassfileMajor ?: profile.runtimeInvariants.maxClassfileMajor,
                    requiresPreviewFeatures = envAndRuntime?.requiresPreviewFeatures ?: profile.runtimeInvariants.requiresPreviewFeatures,
                    requiresNativeAccess = envAndRuntime?.requiresNativeAccess ?: profile.runtimeInvariants.requiresNativeAccess,
                    appJdkModules = profile.jdkModules.appJdkModules,
                    jlinkModules = profile.jdkModules.jlinkModules,
                ),
        )
    }

    private fun collectIoChannels(
        sinkSites: List<RawSinkSite>,
        domainEffects: Set<JvmEffect>,
    ): List<dev.mazewall.sbob.core.DiscoveredIoChannel> {
        val literalsByEffect = TreeMap<JvmEffect, TreeSet<String>>()
        val unresolvedByEffect = TreeMap<JvmEffect, Int>()
        val callersByEffect = TreeMap<JvmEffect, TreeSet<String>>()
        for (site in sinkSites) {
            val matching = site.effectiveEffects.filter { it in domainEffects }
            for (fx in matching) {
                val hint = site.argumentHint
                if (hint is dev.mazewall.sbob.core.StaticHoleArgument.StaticLiteral) {
                    literalsByEffect.computeIfAbsent(fx) { TreeSet() }.add(hint.value)
                } else {
                    unresolvedByEffect[fx] = (unresolvedByEffect[fx] ?: 0) + 1
                }
                callersByEffect.computeIfAbsent(fx) { TreeSet() }.add(site.caller.toString())
            }
        }
        val allEffects = (literalsByEffect.keys + unresolvedByEffect.keys + callersByEffect.keys).sortedBy { it.ordinal }
        return allEffects.map { fx ->
            dev.mazewall.sbob.core.DiscoveredIoChannel(
                effect = fx,
                literalTargets = literalsByEffect[fx].orEmpty().toList(),
                unresolvedCallsiteCount = unresolvedByEffect[fx] ?: 0,
                sampleCallers = callersByEffect[fx].orEmpty().take(MAX_IO_SAMPLE_CALLERS),
            )
        }
    }

    private const val MAX_IO_SAMPLE_CALLERS = 5

    private fun collectStartupWitnesses(
        ctx: ExplainContext,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): List<EffectWitness> {
        val callGraph = outcome.callGraph
        val out = mutableListOf<EffectWitness>()
        for (effect in outcome.phaseAEffects.sortedBy { it.ordinal }) {
            val emitters =
                callGraph.phaseAMethods
                    .filter { method -> effect in callGraph.methodEffects(method) }
            val witnesses =
                buildWitnessesForEffect(
                    ctx = ctx,
                    effect = effect,
                    phase = ExplanationWindow.STARTUP_CEILING,
                    emitters = emitters,
                    sinkSites = outcome.phaseASinkSites,
                    chainLookup = callGraph::witnessPath,
                )
            out.addAll(witnesses)
        }
        return out
    }

    private fun collectSteadyStateWitnesses(
        ctx: ExplainContext,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): List<EffectWitness> {
        val out = mutableListOf<EffectWitness>()
        val phaseBMethods = outcome.phaseBMethodEffects.keys.sorted()
        for (effect in outcome.phaseBEffects.sortedBy { it.ordinal }) {
            val emitters =
                phaseBMethods.filter { method -> effect in outcome.phaseBMethodEffects[method].orEmpty() }
            val witnesses =
                buildWitnessesForEffect(
                    ctx = ctx,
                    effect = effect,
                    phase = ExplanationWindow.STEADY_STATE,
                    emitters = emitters,
                    sinkSites = outcome.phaseBSinkSites,
                    chainLookup = { target -> reconstructWitness(target, outcome.phaseBWitnessParents) },
                )
            out.addAll(witnesses)
        }
        return out
    }

    private fun buildWitnessesForEffect(
        ctx: ExplainContext,
        effect: JvmEffect,
        phase: ExplanationWindow,
        emitters: List<MethodSignature>,
        sinkSites: List<RawSinkSite>,
        chainLookup: (MethodSignature) -> List<String>,
    ): List<EffectWitness> {
        val sitesByCaller = sinkSites.groupBy { it.caller }
        val candidates =
            emitters
                .map { method ->
                    val chain = chainLookup(method)
                    val origin = resolveOrigin(method.owner, ctx)
                    val lineNumber =
                        sitesByCaller[method]
                            .orEmpty()
                            .filter { effect in it.effectiveEffects && (it.lineNumber ?: 0) > 0 }
                            .minWithOrNull(compareBy({ it.lineNumber }, { it.bytecodeIndex }))
                            ?.lineNumber
                    EffectWitness(
                        effect = effect,
                        phase = phase,
                        emitterMethod = method.toString(),
                        origin = origin.label,
                        matchedSummaryId = origin.matchedSummaryId,
                        witnessChain = chain.ifEmpty { listOf(method.toString()) },
                        sourceFile = ctx.hierarchy.sourceFileOf(method.owner),
                        lineNumber = lineNumber,
                    )
                }.sortedWith(compareBy({ it.witnessChain.size }, { it.emitterMethod }))
                .take(ctx.maxWitnessesPerEffect)
        if (candidates.isNotEmpty()) {
            return candidates
        }
        return listOfNotNull(syntheticWitnessFor(effect, phase, ctx, sinkSites))
    }

    private fun syntheticWitnessFor(
        effect: JvmEffect,
        phase: ExplanationWindow,
        ctx: ExplainContext,
        sinkSites: List<RawSinkSite>,
    ): EffectWitness? =
        syntheticLoggingWitness(effect, phase, ctx)
            ?: syntheticBuiltinJniWitness(effect, phase, ctx)
            ?: syntheticBuiltinFfiWitness(effect, phase, ctx)
            ?: syntheticNettyNioWitness(effect, phase, ctx)
            ?: syntheticSinkSiteWitness(effect, phase, ctx, sinkSites)

    private fun syntheticLoggingWitness(
        effect: JvmEffect,
        phase: ExplanationWindow,
        ctx: ExplainContext,
    ): EffectWitness? =
        if (ctx.logging.usesFileAppender && effect == JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE) {
            EffectWitness(
                effect = effect,
                phase = phase,
                emitterMethod = "synthetic:logging-config",
                origin = "logging-config",
                matchedSummaryId = null,
                witnessChain = listOf("synthetic:logging-config"),
            )
        } else {
            null
        }

    private fun syntheticBuiltinJniWitness(
        effect: JvmEffect,
        phase: ExplanationWindow,
        ctx: ExplainContext,
    ): EffectWitness? =
        ctx.reachableClasses.sorted().firstNotNullOfOrNull { cls ->
            val model = JniLibraryCatalog.findBuiltinForClass(cls) ?: return@firstNotNullOfOrNull null
            val fx = if (phase == ExplanationWindow.STEADY_STATE) model.steadyStateEffects else model.phase0Effects
            if (effect in fx) {
                val origin = resolveOrigin(cls, ctx)
                val label = "synthetic:jni-builtin:${model.catalogId}"
                EffectWitness(effect, phase, label, origin.label, origin.matchedSummaryId, listOf(label))
            } else {
                null
            }
        }

    private fun syntheticBuiltinFfiWitness(
        effect: JvmEffect,
        phase: ExplanationWindow,
        ctx: ExplainContext,
    ): EffectWitness? =
        ctx.reachableClasses.sorted().firstNotNullOfOrNull { cls ->
            val model = JniLibraryCatalog.builtinFfiModels.firstOrNull { it.callerSignature.substringBefore('#') == cls }
                ?: return@firstNotNullOfOrNull null
            val fx = if (phase == ExplanationWindow.STEADY_STATE) model.steadyStateEffects else model.phase0Effects
            if (effect in fx) {
                val origin = resolveOrigin(cls, ctx)
                val label = "synthetic:ffi-builtin:${model.catalogId}"
                EffectWitness(effect, phase, label, origin.label, origin.matchedSummaryId, listOf(label))
            } else {
                null
            }
        }

    private fun syntheticNettyNioWitness(
        effect: JvmEffect,
        phase: ExplanationWindow,
        ctx: ExplainContext,
    ): EffectWitness? {
        val nioHandler = "io/netty/channel/nio/NioIoHandler"
        val matched =
            phase == ExplanationWindow.STEADY_STATE &&
                effect == JvmEffect.JVM_EFFECT_NET_ACCEPT &&
                nioHandler in ctx.reachableClasses
        return if (matched) {
            val origin = resolveOrigin(nioHandler, ctx)
            val label = "synthetic:netty-nio-steady-state:$nioHandler"
            EffectWitness(effect, phase, label, origin.label, origin.matchedSummaryId, listOf(label))
        } else {
            null
        }
    }

    private fun syntheticSinkSiteWitness(
        effect: JvmEffect,
        phase: ExplanationWindow,
        ctx: ExplainContext,
        sinkSites: List<RawSinkSite>,
    ): EffectWitness? =
        sinkSites
            .filter { effect in it.effectiveEffects }
            .minByOrNull { it.caller.toString() }
            ?.let { site ->
                val origin = resolveOrigin(site.caller.owner, ctx)
                val label = site.caller.toString()
                EffectWitness(
                    effect = effect,
                    phase = phase,
                    emitterMethod = label,
                    origin = origin.label,
                    matchedSummaryId = origin.matchedSummaryId,
                    witnessChain = listOf(label, site.callee.toString()),
                    sourceFile = ctx.hierarchy.sourceFileOf(site.caller.owner),
                    lineNumber = site.lineNumber?.takeIf { it > 0 },
                )
            }

    private fun collectUnsummarizedLibraries(
        snapshot: SnapshotUniverse?,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
    ): List<UnsummarizedLibraryReport> {
        snapshot ?: return emptyList()
        val startupByJar = TreeMap<String, MutableSet<JvmEffect>>()
        val steadyByJar = TreeMap<String, MutableSet<JvmEffect>>()
        for (method in outcome.callGraph.phaseAMethods) {
            val jar = snapshot.classToLibraryJar[method.owner] ?: continue
            if (librarySummaries.summaryIdForJar(jar) != null) continue
            val fx = outcome.callGraph.methodEffects(method)
            if (fx.isNotEmpty()) {
                startupByJar.computeIfAbsent(jar) { TreeSet() }.addAll(fx)
            }
        }
        for ((method, fx) in outcome.phaseBMethodEffects) {
            val jar = snapshot.classToLibraryJar[method.owner] ?: continue
            if (librarySummaries.summaryIdForJar(jar) != null) continue
            if (fx.isNotEmpty()) {
                steadyByJar.computeIfAbsent(jar) { TreeSet() }.addAll(fx)
            }
        }
        val affectedJars = (startupByJar.keys + steadyByJar.keys).toSortedSet()
        return affectedJars.map { jarName ->
            val origin = snapshot.libraryOriginsByJar[jarName]
            val primaryCoords = origin?.let(LibraryCapabilityResolver::primaryMavenCoords).orEmpty()
            val manifestNames = origin?.manifestModuleNames?.sorted().orEmpty()
            UnsummarizedLibraryReport(
                jarName = jarName,
                mavenCoords = primaryCoords,
                manifestModuleNames = manifestNames,
                emittedStartupEffects = startupByJar[jarName].orEmpty().sortedBy { it.ordinal },
                emittedSteadyStateEffects = steadyByJar[jarName].orEmpty().sortedBy { it.ordinal },
                suggestedModule = suggestModule(jarName, origin, primaryCoords, manifestNames),
            )
        }
    }

    private fun suggestModule(
        jarName: String,
        origin: LibraryJarOrigin?,
        primaryCoords: List<String>,
        manifestNames: List<String>,
    ): String {
        primaryCoords.firstOrNull()?.let { return it }
        manifestNames.firstOrNull()?.let { return "$it:*" }
        val stem =
            origin?.jarName?.removeSuffix(".jar") ?: jarName.removeSuffix(".jar")
        val cleaned = stem.replace(TRAILING_VERSION_REGEX, "")
        return "unknown:$cleaned"
    }

    private fun resolveOrigin(
        internalClassName: String,
        ctx: ExplainContext,
    ): MethodOrigin {
        if (internalClassName in ctx.appClasses) {
            return MethodOrigin("application", null, null)
        }
        val jar = ctx.classToJar[internalClassName]
        return if (jar != null) {
            MethodOrigin("jar:$jar", jar, ctx.librarySummaries.summaryIdForJar(jar))
        } else {
            MethodOrigin("classpath:$internalClassName", null, null)
        }
    }

    private fun reconstructWitness(
        target: MethodSignature,
        parents: Map<MethodSignature, MethodSignature?>,
    ): List<String> {
        val chain = mutableListOf<String>()
        var current: MethodSignature? = target
        val visited = HashSet<MethodSignature>()
        while (current != null && visited.add(current)) {
            chain.add(current.toString())
            current = parents[current]
        }
        return chain.asReversed()
    }

    private val TRAILING_VERSION_REGEX: Regex = Regex("-[0-9].*$")
}
