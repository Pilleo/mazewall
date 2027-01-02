package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.ContractValidator
import dev.mazewall.sbob.core.internal.EnvAndRuntimeContractScanner
import dev.mazewall.sbob.core.internal.FrameworkAdapterRegistry
import dev.mazewall.sbob.core.internal.FrameworkAnalyzerHooks
import dev.mazewall.sbob.core.internal.JdkModuleClosure
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.LibraryCapabilityResolver
import dev.mazewall.sbob.core.internal.LoggingConfigAnalyzer
import dev.mazewall.sbob.core.internal.ObserveReportIngestor
import dev.mazewall.sbob.core.internal.ReachabilityMetadataParser
import dev.mazewall.sbob.core.internal.ResilienceBytecodeScanner
import dev.mazewall.sbob.core.internal.ResilienceInventoryBuilder
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine
import dev.mazewall.sbob.core.internal.RuntimeProfileProjector
import dev.mazewall.sbob.core.internal.SbobExplainBuilder
import dev.mazewall.sbob.core.internal.ScopeAppIndex
import dev.mazewall.sbob.core.internal.ScopeSuitabilityAnalyzer
import dev.mazewall.sbob.core.internal.ScopeTargetResolver
import dev.mazewall.sbob.core.internal.ScopedAnalysisResult
import dev.mazewall.sbob.core.internal.ScopedEntrypointAnalyzer
import dev.mazewall.sbob.core.internal.SinkSiteManifestBuilder
import dev.mazewall.sbob.core.internal.UniversalEntrypointExtractor
import dev.mazewall.sbob.core.internal.UnsoundnessGuard
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.TriggerType
import java.time.LocalDate
import java.time.ZoneOffset

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/architecture/proposal-sbob-scope-suitability.md
// @ref: docs/decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md

/**
 * Public entry point orchestrating Stages 0–5 of offline SBoB static analysis
 * across plain/shaded/nested-launcher Fat JARs, extracted launchers, and exploded AOT classpaths.
 */
public object SbobGenerator {
    public const val DEFAULT_MAX_WITNESSES_PER_EFFECT: Int = 3

    private data class DetailedAnalysis(
        val resolvedUniverse: ClasspathUniverse,
        val result: GeneratorResult,
        val appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        val reachability: ReachabilityMetadataParser.ParsedMetadata,
        val outcome: RtaCallGraphEngine.AnalysisOutcome,
        val logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        val librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        val envAndRuntime: EnvAndRuntimeContractScanner.ScanResult,
        val appIndex: ScopeAppIndex,
        val scopeAssessments: List<ScopeTargetAssessment>,
        val advisoryBlindSpots: List<String> = emptyList(),
    )

    /** Analyzes [universe] under fail-closed [options] and emits a complete [GeneratorResult]. */
    public fun analyze(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
    ): GeneratorResult =
        JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            analyzeDetailed(
                resolveMultiRelease(universe, jdkIndex, options),
                options,
                jdkIndex,
                enforceScopeSuitability = true,
            ).result
        }

    /** Analyzes [universe] and returns an operator-facing [SbobExplainReport] with witness chains and JAR suggestions. */
    public fun explain(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
        maxWitnessesPerEffect: Int = DEFAULT_MAX_WITNESSES_PER_EFFECT,
        targets: List<String> = emptyList(),
    ): SbobExplainReport {
        requirePositiveWitnessLimit(maxWitnessesPerEffect)
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val detailed =
                analyzeDetailed(
                    resolveMultiRelease(universe, jdkIndex, options),
                    options,
                    jdkIndex,
                    enforceScopeSuitability = false,
                )
            buildExplainReport(detailed, maxWitnessesPerEffect, targets, options, jdkIndex)
        }
    }

    /** Analyzes [universe] and returns a three-tier [SinkSiteManifest] for offline reconciliation. */
    public fun sinkSites(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
    ): SinkSiteManifest =
        JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val detailed =
                analyzeDetailed(
                    resolveMultiRelease(universe, jdkIndex, options),
                    options,
                    jdkIndex,
                    enforceScopeSuitability = false,
                )
            buildSinkSiteManifest(detailed, jdkIndex, options)
        }

    /**
     * Analyzes [universe] and returns an advisory-only [ResilienceInventory] capturing resource
     * close hygiene, transaction boundaries, and concurrency primitives.
     */
    public fun resilienceInventory(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
        existingManifest: SinkSiteManifest? = null,
    ): ResilienceInventory =
        JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val scanner = ResilienceBytecodeScanner()
            val detailed =
                analyzeDetailed(
                    resolveMultiRelease(universe, jdkIndex, options),
                    options,
                    jdkIndex,
                    enforceScopeSuitability = false,
                    resilienceScanner = scanner,
                    advisoryResilienceMode = true,
                )
            ResilienceInventoryBuilder.build(
                universe = detailed.resolvedUniverse,
                profileName = detailed.result.baseProfile.metadata.name,
                canonicalContentSha256 = detailed.result.canonicalContentSha256,
                outcome = detailed.outcome,
                scanner = scanner,
                existingManifest = existingManifest,
                extraBlindSpots = detailed.advisoryBlindSpots,
            )
        }

    /**
     * Runs static analysis once and returns both the operator-facing [SbobExplainReport]
     * and the three-tier [SinkSiteManifest].
     */
    public fun explainWithSinkSites(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
        maxWitnessesPerEffect: Int = DEFAULT_MAX_WITNESSES_PER_EFFECT,
        targets: List<String> = emptyList(),
    ): Pair<SbobExplainReport, SinkSiteManifest> {
        requirePositiveWitnessLimit(maxWitnessesPerEffect)
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val detailed =
                analyzeDetailed(
                    resolveMultiRelease(universe, jdkIndex, options),
                    options,
                    jdkIndex,
                    enforceScopeSuitability = false,
                )
            buildExplainReport(detailed, maxWitnessesPerEffect, targets, options, jdkIndex) to
                buildSinkSiteManifest(detailed, jdkIndex, options)
        }
    }

    private fun requirePositiveWitnessLimit(maxWitnessesPerEffect: Int) {
        if (maxWitnessesPerEffect < 1) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "maxWitnessesPerEffect must be >= 1, got $maxWitnessesPerEffect",
            )
        }
    }

    private fun buildExplainReport(
        detailed: DetailedAnalysis,
        maxWitnessesPerEffect: Int,
        targets: List<String>,
        options: GeneratorOptions,
        jdkIndex: JdkRuntimeIndex,
    ): SbobExplainReport {
        val assessments =
            if (targets.isEmpty()) {
                detailed.scopeAssessments
            } else {
                evaluateExplicitTargets(detailed, targets, options, jdkIndex)
            }
        return SbobExplainBuilder.build(
            universe = detailed.resolvedUniverse,
            result = detailed.result,
            outcome = detailed.outcome,
            logging = detailed.logging,
            librarySummaries = detailed.librarySummaries,
            maxWitnessesPerEffect = maxWitnessesPerEffect,
            envAndRuntime = detailed.envAndRuntime,
            scopeSuitability = assessments,
        )
    }

    private fun evaluateExplicitTargets(
        detailed: DetailedAnalysis,
        targets: List<String>,
        options: GeneratorOptions,
        jdkIndex: JdkRuntimeIndex,
    ): List<ScopeTargetAssessment> {
        val outcome = detailed.outcome
        val resolvedTargets =
            ScopeTargetResolver.resolveTargets(
                rawSelectors = targets,
                universe = detailed.resolvedUniverse,
                hierarchy = outcome.classHierarchy,
                passAMethods = outcome.callGraph.phaseAMethods,
                appIndex = detailed.appIndex,
            )
        val explicitScopesByMethod =
            detailed.appGraph.scopedCandidates
                .filter { it.triggerType == TriggerType.SBOB_SCOPE }
                .associateBy { it.method }
        val syntheticEdges = UniversalEntrypointExtractor.buildSyntheticReflectionMap(detailed.appGraph, options.waivers)
        val hooks =
            FrameworkAnalyzerHooks(
                isolatedBuildToolClassPrefixes = detailed.appGraph.isolatedBuildToolClassPrefixes,
                exemptReflectiveBootstrapOwners = detailed.appGraph.exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers = detailed.appGraph.reflectiveLookupWrappers,
            )
        return resolvedTargets.map { target ->
            val slice =
                RtaCallGraphEngine.sliceLocalSubgraphDetailed(
                    entrypoint = target.method,
                    hierarchy = outcome.classHierarchy,
                    jdkIndex = jdkIndex,
                    reachability = detailed.reachability,
                    processInstantiated = outcome.callGraph.instantiatedTypes,
                    waivers = options.waivers,
                    librarySummaries = detailed.librarySummaries,
                    syntheticEdges = syntheticEdges,
                    frameworkHooks = hooks,
                    options =
                        RtaCallGraphEngine.SliceOptions(
                            phase0SkipClasses = outcome.phase0SplitClasses,
                            phase0ClinitSkipClasses = outcome.phase0ClinitSkipClasses,
                            recordLocalCallEdges = true,
                            dispatchRootVirtually = true,
                            appClasses = detailed.resolvedUniverse.appClassNames,
                            classToLibraryJar = (detailed.resolvedUniverse as? SnapshotUniverse)?.classToLibraryJar.orEmpty(),
                            libraryOriginsByJar = (detailed.resolvedUniverse as? SnapshotUniverse)?.libraryOriginsByJar.orEmpty(),
                            excludeRootDispatchOwners = detailed.appGraph.syntheticGlueClasses,
                        ),
                )
            val candidate = explicitScopesByMethod[target.method]
            ScopeSuitabilityAnalyzer
                .evaluate(
                method = target.method,
                slice = slice,
                outcome = outcome,
                appIndex = detailed.appIndex,
                waivers = options.waivers,
                isExplicitScope = candidate != null,
                scopeId = candidate?.id,
                isReachable = target.isReachable,
            ).assessment
        }
    }

    private fun buildSinkSiteManifest(
        detailed: DetailedAnalysis,
        jdkIndex: JdkRuntimeIndex,
        options: GeneratorOptions,
    ): SinkSiteManifest =
        SinkSiteManifestBuilder.build(
            universe = detailed.resolvedUniverse,
            result = detailed.result,
            appGraph = detailed.appGraph,
            outcome = detailed.outcome,
            jdkIndex = jdkIndex,
            reachability = detailed.reachability,
            waivers = options.waivers,
            librarySummaries = detailed.librarySummaries,
        )

    private fun resolveMultiRelease(
        universe: ClasspathUniverse,
        jdkIndex: JdkRuntimeIndex,
        options: GeneratorOptions,
    ): ClasspathUniverse =
        (universe as? SnapshotUniverse)
            ?.withMultiReleaseTarget(jdkIndex.featureVersion)
            ?.withAppPackagePrefixes(options.appPackagePrefixes, options.entryClass)
            ?: universe

    private fun analyzeDetailed(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        jdkIndex: JdkRuntimeIndex,
        enforceScopeSuitability: Boolean,
        resilienceScanner: ResilienceBytecodeScanner? = null,
        advisoryResilienceMode: Boolean = false,
    ): DetailedAnalysis =
        FrameworkAdapterRegistry.load(options).use { loaded ->
            val advisoryBlindSpots = mutableListOf<String>()
            val adapter = loaded.matchingAdapter(universe, options)
            val contribution =
                ContractValidator.validateAndExtract(
                    universe = universe,
                    options = options,
                    jdkIndex = jdkIndex,
                    adapter = adapter,
                    advisoryResilienceMode = advisoryResilienceMode,
                    advisoryBlindSpots = advisoryBlindSpots,
                )
            val reachability =
                ObserveReportIngestor.merge(
                    ReachabilityMetadataParser.parse(universe, options.metadataRepos),
                    options.observeReports,
                )
            val initialSummaries = LibraryCapabilityResolver.resolve(universe, options.metadataRepos, options.libraryCapabilities)
            val appGraph = UniversalEntrypointExtractor.extract(universe, contribution)
            val logging = LoggingConfigAnalyzer.analyze(universe, contribution.additionalLoggingXmlPaths)

            val (librarySummaries, rawRtaOutcome) =
                runRtaWithNarrowing(universe, jdkIndex, appGraph, reachability, logging, options, initialSummaries, resilienceScanner)

            val baseAudit =
                UnsoundnessGuard.verify(
                    findings = rawRtaOutcome.escapeFindings,
                    appGraph = appGraph,
                    reachability = reachability,
                    callGraph = rawRtaOutcome.callGraph,
                    waivers = options.waivers,
                    options =
                        UnsoundnessGuard.VerifyOptions(
                            explicitReferenceDate = options.referenceDateUtc,
                            strictLibraryClassLoading = options.strictLibraryClassLoading,
                            allowAdvisoryEscapes = advisoryResilienceMode,
                            appClasses = universe.appClassNames,
                            classToLibraryJar = (universe as? SnapshotUniverse)?.classToLibraryJar.orEmpty(),
                            hierarchy = rawRtaOutcome.classHierarchy,
                        ),
                )
            if (advisoryResilienceMode) {
                recordAdvisoryEscapes(advisoryBlindSpots, baseAudit.boundedLibraryEscapes)
            }

            val appIndex = ScopeAppIndex.build(universe, rawRtaOutcome)
            val scopedResult =
                ScopedEntrypointAnalyzer.analyze(
                    appGraph = appGraph,
                    outcome = rawRtaOutcome,
                    jdkIndex = jdkIndex,
                    reachability = reachability,
                    waivers = options.waivers,
                    librarySummaries = librarySummaries,
                    universe = universe,
                    appIndex = appIndex,
                    enforceSuitability = enforceScopeSuitability,
                )
            val rtaOutcome = mergeScopeEffects(rawRtaOutcome, scopedResult)
            val verifiedAudit = mergeScopeWaivers(baseAudit, scopedResult, options)

            val jdkModules =
                JdkModuleClosure.compute(
                    reachableClasses = rtaOutcome.callGraph.reachableClasses,
                    hierarchy = rtaOutcome.classHierarchy,
                    jdkIndex = jdkIndex,
                    layout = options.packagingLayout,
                    phaseAMethods = rtaOutcome.callGraph.phaseAMethods,
                )

            val envAndRuntime = EnvAndRuntimeContractScanner.scan(universe, rtaOutcome)

            val result =
                RuntimeProfileProjector.project(
                    universe = universe,
                    options = options,
                    contribution = contribution,
                    jdkIndex = jdkIndex,
                    appGraph = appGraph,
                    outcome = rtaOutcome,
                    audit = verifiedAudit,
                    scopedEntrypoints = scopedResult.entrypoints,
                    jdkModules = jdkModules,
                    extras =
                        RuntimeProfileProjector.ProjectionExtras(
                            appliedLibrarySummaries = librarySummaries.toAppliedAuditList(),
                            envAndRuntime = envAndRuntime,
                        ),
                )
            DetailedAnalysis(
                resolvedUniverse = universe,
                result = result,
                appGraph = appGraph,
                reachability = reachability,
                outcome = rtaOutcome,
                logging = logging,
                librarySummaries = librarySummaries,
                envAndRuntime = envAndRuntime,
                appIndex = appIndex,
                scopeAssessments = scopedResult.scopeAssessments,
                advisoryBlindSpots = advisoryBlindSpots,
            )
        }

    private fun recordAdvisoryEscapes(
        advisoryBlindSpots: MutableList<String>,
        escapes: List<String>,
    ) {
        for (escape in escapes) {
            if (escape.startsWith("UNMODELED_NATIVE_METHOD:")) {
                advisoryBlindSpots.add(escape)
            } else {
                advisoryBlindSpots.add("Unbound reflection or escape recorded as advisory blind spot: $escape")
            }
        }
    }

    private fun runRtaWithNarrowing(
        universe: ClasspathUniverse,
        jdkIndex: JdkRuntimeIndex,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        options: GeneratorOptions,
        initialSummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        resilienceScanner: ResilienceBytecodeScanner? = null,
    ): Pair<LibraryCapabilityResolver.ResolvedLibrarySummaries, RtaCallGraphEngine.AnalysisOutcome> {
        val initialOutcome =
            RtaCallGraphEngine.analyze(
                universe = universe,
                jdkIndex = jdkIndex,
                appGraph = appGraph,
                reachability = reachability,
                logging = logging,
                waivers = options.waivers,
                librarySummaries = initialSummaries,
                resilienceScanner = resilienceScanner,
            )
        val narrowedSummaries = LibraryCapabilityResolver.narrowByReachedEntrypoints(universe, initialSummaries, initialOutcome)
        val librarySummaries = narrowedSummaries ?: initialSummaries
        val outcome =
            if (narrowedSummaries != null) {
                RtaCallGraphEngine.analyze(
                    universe = universe,
                    jdkIndex = jdkIndex,
                    appGraph = appGraph,
                    reachability = reachability,
                    logging = logging,
                    waivers = options.waivers,
                    librarySummaries = narrowedSummaries,
                    resilienceScanner = resilienceScanner,
                )
            } else {
                initialOutcome
            }
        return librarySummaries to outcome
    }

    private fun mergeScopeEffects(
        rawOutcome: RtaCallGraphEngine.AnalysisOutcome,
        scopedResult: ScopedAnalysisResult,
    ): RtaCallGraphEngine.AnalysisOutcome =
        if (scopedResult.extraProcessEffects.isEmpty() && scopedResult.extraSteadyStateEffects.isEmpty()) {
            rawOutcome
        } else {
            val mergedPhaseB = rawOutcome.phaseBEffects + scopedResult.extraSteadyStateEffects
            val mergedPhaseA = rawOutcome.phaseAEffects + scopedResult.extraProcessEffects + mergedPhaseB
            rawOutcome.copy(
                phaseAEffects = mergedPhaseA,
                phaseBEffects = mergedPhaseB,
            )
        }

    private fun mergeScopeWaivers(
        baseAudit: UnsoundnessGuard.VerifiedAudit,
        scopedResult: ScopedAnalysisResult,
        options: GeneratorOptions,
    ): UnsoundnessGuard.VerifiedAudit {
        if (scopedResult.appliedScopeWaivers.isEmpty()) {
            return baseAudit
        }
        val merged = (baseAudit.appliedWaivers + scopedResult.appliedScopeWaivers).associateBy { it.id }.values.sortedBy { it.id }
        val refDate =
            baseAudit.effectiveReferenceDateUtc
                ?: (options.referenceDateUtc ?: LocalDate.now(ZoneOffset.UTC)).toString()
        return baseAudit.copy(appliedWaivers = merged, effectiveReferenceDateUtc = refDate)
    }
}
