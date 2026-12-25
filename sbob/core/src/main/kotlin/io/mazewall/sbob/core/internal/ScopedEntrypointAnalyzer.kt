package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExecutionModel
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobWaivers

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Computes scoped local RTA (`T_alloc_scope`) enclaves for `@SbobScope` and
 * adapter-contributed handler entrypoints.
 */
internal object ScopedEntrypointAnalyzer {
    fun analyze(
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        waivers: SbobWaivers,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
    ): List<SbobJvmProfile.ScopedEntrypoint> {
        val reachable = outcome.callGraph.reachableClasses
        val syntheticReflectiveEdges = UniversalEntrypointExtractor.buildSyntheticReflectionMap(appGraph, waivers)
        val seenIds = HashSet<String>()
        val result = mutableListOf<SbobJvmProfile.ScopedEntrypoint>()

        for (candidate in appGraph.scopedCandidates) {
            if (candidate.method.owner !in reachable) {
                continue
            }
            if (!seenIds.add(candidate.id)) {
                continue
            }
            val handlerEffects =
                RtaCallGraphEngine
                    .sliceLocalSubgraph(
                        entrypoint = candidate.method,
                        hierarchy = outcome.classHierarchy,
                        jdkIndex = jdkIndex,
                        reachability = reachability,
                        processInstantiated = outcome.callGraph.instantiatedTypes,
                        waivers = waivers,
                        librarySummaries = librarySummaries,
                        syntheticEdges = syntheticReflectiveEdges,
                        frameworkHooks =
                            FrameworkAnalyzerHooks(
                                isolatedBuildToolClassPrefixes = appGraph.isolatedBuildToolClassPrefixes,
                                exemptReflectiveBootstrapOwners = appGraph.exemptReflectiveBootstrapOwners,
                                reflectiveLookupWrappers = appGraph.reflectiveLookupWrappers,
                            ),
                    ).sortedBy { it.ordinal }

            val envelope =
                resolveEnvelope(candidate.id, handlerEffects, candidate.explicitAllowedEffects)
            val denied = JvmEffect.entries.filter { it !in envelope }
            result.add(
                SbobJvmProfile.ScopedEntrypoint(
                    id = candidate.id,
                    triggerType = candidate.triggerType,
                    executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                    handlerEffects = handlerEffects,
                    envelopeEffects = envelope,
                    deniedEffects = denied,
                ),
            )
        }
        return result.sortedBy { it.id }
    }

    private fun resolveEnvelope(
        id: String,
        handlerEffects: List<JvmEffect>,
        explicitAllowed: Set<JvmEffect>?,
    ): List<JvmEffect> {
        if (explicitAllowed == null) {
            return handlerEffects
        }
        val excess = handlerEffects.filter { it !in explicitAllowed }
        if (excess.isNotEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "@SbobScope('$id') declares allowedEffects=$explicitAllowed but handler reaches $excess",
            )
        }
        return explicitAllowed.sortedBy { it.ordinal }
    }
}
