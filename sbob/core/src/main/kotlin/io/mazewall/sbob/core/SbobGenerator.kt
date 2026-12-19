package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.AotBeanGraphExtractor
import io.mazewall.sbob.core.internal.ContractValidator
import io.mazewall.sbob.core.internal.JdkModuleClosure
import io.mazewall.sbob.core.internal.JdkRuntimeIndex
import io.mazewall.sbob.core.internal.LibraryCapabilityResolver
import io.mazewall.sbob.core.internal.LoggingConfigAnalyzer
import io.mazewall.sbob.core.internal.ReachabilityMetadataParser
import io.mazewall.sbob.core.internal.RtaCallGraphEngine
import io.mazewall.sbob.core.internal.RuntimeProfileProjector
import io.mazewall.sbob.core.internal.ScopedEntrypointAnalyzer
import io.mazewall.sbob.core.internal.UnsoundnessGuard

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Public entry point orchestrating Stages 0–5 of offline SBoB static analysis
 * across Fat JARs, extracted launchers, and GraalVM Path A classpaths.
 */
public object SbobGenerator {
    /** Analyzes [universe] under fail-closed [options] and emits a complete [GeneratorResult]. */
    public fun analyze(
        universe: ClasspathUniverse,
        options: GeneratorOptions = GeneratorOptions(),
    ): GeneratorResult =
        JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            analyzeResolved(resolveMultiRelease(universe, jdkIndex), options, jdkIndex)
        }

    private fun resolveMultiRelease(
        universe: ClasspathUniverse,
        jdkIndex: JdkRuntimeIndex,
    ): ClasspathUniverse = (universe as? SnapshotUniverse)?.withMultiReleaseTarget(jdkIndex.featureVersion) ?: universe

    private fun analyzeResolved(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        jdkIndex: JdkRuntimeIndex,
    ): GeneratorResult {
            val contract = ContractValidator.validate(universe, options, jdkIndex)
            val reachability = ReachabilityMetadataParser.parse(universe, options.metadataRepos)
            val librarySummaries = LibraryCapabilityResolver.resolve(universe, options.metadataRepos, options.libraryCapabilities)
            val aotGraph = AotBeanGraphExtractor.extract(universe, contract)
            val logging = LoggingConfigAnalyzer.analyze(universe)

            val rtaOutcome =
                RtaCallGraphEngine.analyze(
                    universe = universe,
                    jdkIndex = jdkIndex,
                    aotGraph = aotGraph,
                    reachability = reachability,
                    logging = logging,
                    waivers = options.waivers,
                    librarySummaries = librarySummaries,
                )

            val verifiedAudit =
                UnsoundnessGuard.verify(
                    findings = rtaOutcome.escapeFindings,
                    aotGraph = aotGraph,
                    reachability = reachability,
                    callGraph = rtaOutcome.callGraph,
                    waivers = options.waivers,
                    explicitReferenceDate = options.referenceDateUtc,
                    strictLibraryClassLoading = options.strictLibraryClassLoading,
                )

            val scopedEntrypoints =
                ScopedEntrypointAnalyzer.analyze(
                    aotGraph = aotGraph,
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

            return RuntimeProfileProjector.project(
                universe = universe,
                options = options,
                contract = contract,
                jdkIndex = jdkIndex,
                aotGraph = aotGraph,
                outcome = rtaOutcome,
                audit = verifiedAudit,
                scopedEntrypoints = scopedEntrypoints,
                jdkModules = jdkModules,
                appliedLibrarySummaries = librarySummaries.toAppliedAuditList(),
            )
        }
}
