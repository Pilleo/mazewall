package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.ContractValidator
import io.mazewall.sbob.core.internal.EnvAndRuntimeContractScanner
import io.mazewall.sbob.core.internal.FrameworkAdapterRegistry
import io.mazewall.sbob.core.internal.JdkModuleClosure
import io.mazewall.sbob.core.internal.JdkRuntimeIndex
import io.mazewall.sbob.core.internal.LibraryCapabilityResolver
import io.mazewall.sbob.core.internal.LoggingConfigAnalyzer
import io.mazewall.sbob.core.internal.ObserveReportIngestor
import io.mazewall.sbob.core.internal.ReachabilityMetadataParser
import io.mazewall.sbob.core.internal.RtaCallGraphEngine
import io.mazewall.sbob.core.internal.RuntimeProfileProjector
import io.mazewall.sbob.core.internal.SbobExplainBuilder
import io.mazewall.sbob.core.internal.ScopedEntrypointAnalyzer
import io.mazewall.sbob.core.internal.SinkSiteManifestBuilder
import io.mazewall.sbob.core.internal.UniversalEntrypointExtractor
import io.mazewall.sbob.core.internal.UnsoundnessGuard
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-006-library-capability-summaries-over-bytecode-heuristics.md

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
    )

    /** Analyzes [universe] under fail-closed [options] and emits a complete [GeneratorResult]. */
    public fun analyze(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
    ): GeneratorResult =
        JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            analyzeDetailed(resolveMultiRelease(universe, jdkIndex, options), options, jdkIndex).result
        }

    /** Analyzes [universe] and returns an operator-facing [SbobExplainReport] with witness chains and JAR suggestions. */
    public fun explain(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
        maxWitnessesPerEffect: Int = DEFAULT_MAX_WITNESSES_PER_EFFECT,
    ): SbobExplainReport {
        requirePositiveWitnessLimit(maxWitnessesPerEffect)
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val detailed = analyzeDetailed(resolveMultiRelease(universe, jdkIndex, options), options, jdkIndex)
            buildExplainReport(detailed, maxWitnessesPerEffect)
        }
    }

    /** Analyzes [universe] and returns a three-tier [SinkSiteManifest] for offline reconciliation. */
    public fun sinkSites(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
    ): SinkSiteManifest =
        JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val detailed = analyzeDetailed(resolveMultiRelease(universe, jdkIndex, options), options, jdkIndex)
            buildSinkSiteManifest(detailed, jdkIndex, options)
        }

    /**
     * Runs static analysis once and returns both the operator-facing [SbobExplainReport]
     * and the three-tier [SinkSiteManifest].
     */
    public fun explainWithSinkSites(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
        maxWitnessesPerEffect: Int = DEFAULT_MAX_WITNESSES_PER_EFFECT,
    ): Pair<SbobExplainReport, SinkSiteManifest> {
        requirePositiveWitnessLimit(maxWitnessesPerEffect)
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val detailed = analyzeDetailed(resolveMultiRelease(universe, jdkIndex, options), options, jdkIndex)
            buildExplainReport(detailed, maxWitnessesPerEffect) to buildSinkSiteManifest(detailed, jdkIndex, options)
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
    ): SbobExplainReport =
        SbobExplainBuilder.build(
            universe = detailed.resolvedUniverse,
            result = detailed.result,
            outcome = detailed.outcome,
            logging = detailed.logging,
            librarySummaries = detailed.librarySummaries,
            maxWitnessesPerEffect = maxWitnessesPerEffect,
            envAndRuntime = detailed.envAndRuntime,
        )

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
    ): DetailedAnalysis =
        FrameworkAdapterRegistry.load(options).use { loaded ->
            val adapter = loaded.matchingAdapter(universe, options)
            val contribution = ContractValidator.validateAndExtract(universe, options, jdkIndex, adapter)
            val reachability =
                ObserveReportIngestor.merge(
                    ReachabilityMetadataParser.parse(universe, options.metadataRepos),
                    options.observeReports,
                )
            val initialSummaries = LibraryCapabilityResolver.resolve(universe, options.metadataRepos, options.libraryCapabilities)
            val appGraph = UniversalEntrypointExtractor.extract(universe, contribution)
            val logging = LoggingConfigAnalyzer.analyze(universe, contribution.additionalLoggingXmlPaths)

            val initialOutcome =
                RtaCallGraphEngine.analyze(
                    universe = universe,
                    jdkIndex = jdkIndex,
                    appGraph = appGraph,
                    reachability = reachability,
                    logging = logging,
                    waivers = options.waivers,
                    librarySummaries = initialSummaries,
                )
            val narrowedSummaries = LibraryCapabilityResolver.narrowByReachedEntrypoints(universe, initialSummaries, initialOutcome)
            val librarySummaries = narrowedSummaries ?: initialSummaries
            val rtaOutcome =
                if (narrowedSummaries != null) {
                    RtaCallGraphEngine.analyze(
                        universe = universe,
                        jdkIndex = jdkIndex,
                        appGraph = appGraph,
                        reachability = reachability,
                        logging = logging,
                        waivers = options.waivers,
                        librarySummaries = narrowedSummaries,
                    )
                } else {
                    initialOutcome
                }

            val verifiedAudit =
                UnsoundnessGuard.verify(
                    findings = rtaOutcome.escapeFindings,
                    appGraph = appGraph,
                    reachability = reachability,
                    callGraph = rtaOutcome.callGraph,
                    waivers = options.waivers,
                    explicitReferenceDate = options.referenceDateUtc,
                    strictLibraryClassLoading = options.strictLibraryClassLoading,
                )

            val scopedEntrypoints =
                ScopedEntrypointAnalyzer.analyze(
                    appGraph = appGraph,
                    outcome = rtaOutcome,
                    jdkIndex = jdkIndex,
                    reachability = reachability,
                    waivers = options.waivers,
                    librarySummaries = librarySummaries,
                )

            val jdkModules =
                JdkModuleClosure.compute(
                    reachableClasses = rtaOutcome.callGraph.reachableClasses,
                    hierarchy = rtaOutcome.classHierarchy,
                    jdkIndex = jdkIndex,
                    layout = options.packagingLayout,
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
                    scopedEntrypoints = scopedEntrypoints,
                    jdkModules = jdkModules,
                    extras =
                        RuntimeProfileProjector.ProjectionExtras(
                            appliedLibrarySummaries = librarySummaries.toAppliedAuditList(),
                            envAndRuntime = envAndRuntime,
                        ),
                )
            DetailedAnalysis(universe, result, appGraph, reachability, rtaOutcome, logging, librarySummaries, envAndRuntime)
        }
}
