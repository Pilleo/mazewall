package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.ScopeFindingSeverity
import dev.mazewall.sbob.core.ScopeTargetAssessment
import dev.mazewall.sbob.core.ScopedEntrypointCandidate
import dev.mazewall.sbob.schema.ExecutionModel
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobWaivers
import dev.mazewall.sbob.schema.TriggerType

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal data class ScopedAnalysisResult(
    val entrypoints: List<SbobJvmProfile.ScopedEntrypoint>,
    val scopeAssessments: List<ScopeTargetAssessment> = emptyList(),
    val appliedScopeWaivers: List<SbobJvmProfile.AppliedWaiver> = emptyList(),
    val extraProcessEffects: Set<JvmEffect> = emptySet(),
    val extraSteadyStateEffects: Set<JvmEffect> = emptySet(),
)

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
        universe: ClasspathUniverse? = null,
        appIndex: ScopeAppIndex,
        enforceSuitability: Boolean = true,
    ): ScopedAnalysisResult {
        val reachable = outcome.callGraph.reachableClasses
        val syntheticReflectiveEdges = UniversalEntrypointExtractor.buildSyntheticReflectionMap(appGraph, waivers)
        val appClasses = universe?.appClassNames.orEmpty()
        val hooks =
            FrameworkAnalyzerHooks(
                isolatedBuildToolClassPrefixes = appGraph.isolatedBuildToolClassPrefixes,
                exemptReflectiveBootstrapOwners = appGraph.exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers = appGraph.reflectiveLookupWrappers,
            )
        val sortedCandidates =
            appGraph.scopedCandidates.sortedWith(
                compareBy<ScopedEntrypointCandidate> { it.id }
                    .thenBy { it.triggerType != TriggerType.SBOB_SCOPE }
                    .thenBy { it.method.toString() },
            )
        val uniqueCandidates = deduplicateAndValidateIds(sortedCandidates)
        val evalResults = mutableListOf<ScopeEvaluationResult>()
        val result = mutableListOf<SbobJvmProfile.ScopedEntrypoint>()
        val appliedWaivers = LinkedHashMap<String, SbobJvmProfile.AppliedWaiver>()
        val extraProcessEffects = linkedSetOf<JvmEffect>()
        val extraSteadyEffects = linkedSetOf<JvmEffect>()
        val snapshot = universe as? dev.mazewall.sbob.core.SnapshotUniverse
        val provenance =
            SliceProvenance(
                appClasses = appClasses,
                excludeRootDispatchOwners = appGraph.syntheticGlueClasses,
                classToLibraryJar = snapshot?.classToLibraryJar.orEmpty(),
                libraryOriginsByJar = snapshot?.libraryOriginsByJar.orEmpty(),
            )
        val ctx =
            SliceContext(
                outcome,
                jdkIndex,
                reachability,
                waivers,
                librarySummaries,
                syntheticReflectiveEdges,
                hooks,
                appIndex,
                provenance,
            )

        for (candidate in uniqueCandidates) {
            if (candidate.method.owner !in reachable) continue
            val (entrypoint, eval) = analyzeCandidate(candidate, ctx)
            result.add(entrypoint)
            if (eval != null) {
                evalResults.add(eval)
                eval.appliedWaivers.forEach { appliedWaivers.putIfAbsent(it.id, it) }
                extraProcessEffects.addAll(eval.extraProcessEffects)
                extraSteadyEffects.addAll(eval.extraSteadyStateEffects)
            }
        }
        val mergedSteadyState = outcome.phaseBEffects + extraSteadyEffects
        val assessments =
            evalResults.map { eval ->
                if (extraSteadyEffects.isEmpty()) {
                    eval.assessment
                } else {
                    ScopeSuitabilityAnalyzer.finalizeWithSteadyState(eval, mergedSteadyState).assessment
                }
            }
        val blockingAssessments = assessments.filter { it.hasBlockingError }
        if (enforceSuitability && blockingAssessments.isNotEmpty()) {
            throwBlockingFailure(blockingAssessments)
        }
        return ScopedAnalysisResult(
            entrypoints = result.sortedBy { it.id },
            scopeAssessments = assessments.sortedBy { it.methodSignature },
            appliedScopeWaivers = appliedWaivers.values.sortedBy { it.id },
            extraProcessEffects = extraProcessEffects,
            extraSteadyStateEffects = extraSteadyEffects,
        )
    }

    private class SliceProvenance(
        val appClasses: Set<String>,
        val excludeRootDispatchOwners: Set<String>,
        val classToLibraryJar: Map<String, String>,
        val libraryOriginsByJar: Map<String, dev.mazewall.sbob.core.LibraryJarOrigin>,
    )

    private class SliceContext(
        val outcome: RtaCallGraphEngine.AnalysisOutcome,
        val jdkIndex: JdkRuntimeIndex,
        val reachability: ReachabilityMetadataParser.ParsedMetadata,
        val waivers: SbobWaivers,
        val librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        val syntheticEdges: Map<dev.mazewall.sbob.core.MethodSignature, List<String>>,
        val hooks: FrameworkAnalyzerHooks,
        val appIndex: ScopeAppIndex,
        val provenance: SliceProvenance,
    )

    private fun deduplicateAndValidateIds(sortedCandidates: List<ScopedEntrypointCandidate>): List<ScopedEntrypointCandidate> {
        val seenById = LinkedHashMap<String, ScopedEntrypointCandidate>()
        for (candidate in sortedCandidates) {
            val previous = seenById.putIfAbsent(candidate.id, candidate)
            if (previous != null && previous.method != candidate.method) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Duplicate scoped entrypoint id '${candidate.id}' declared on both ${previous.method} and ${candidate.method}. " +
                        "Each @SbobScope / scoped entrypoint must have a unique id.",
                )
            }
        }
        return seenById.values.toList()
    }

    private fun analyzeCandidate(
        candidate: ScopedEntrypointCandidate,
        ctx: SliceContext,
    ): Pair<SbobJvmProfile.ScopedEntrypoint, ScopeEvaluationResult?> {
        val isExplicitScope = candidate.triggerType == TriggerType.SBOB_SCOPE
        val slice =
            RtaCallGraphEngine.sliceLocalSubgraphDetailed(
                entrypoint = candidate.method,
                hierarchy = ctx.outcome.classHierarchy,
                jdkIndex = ctx.jdkIndex,
                reachability = ctx.reachability,
                processInstantiated = ctx.outcome.callGraph.instantiatedTypes,
                waivers = ctx.waivers,
                librarySummaries = ctx.librarySummaries,
                syntheticEdges = ctx.syntheticEdges,
                frameworkHooks = ctx.hooks,
                options =
                    RtaCallGraphEngine.SliceOptions(
                        phase0SkipClasses = ctx.outcome.phase0SplitClasses,
                        phase0ClinitSkipClasses = ctx.outcome.phase0ClinitSkipClasses,
                        recordLocalCallEdges = isExplicitScope,
                        dispatchRootVirtually = true,
                        appClasses = ctx.provenance.appClasses,
                        excludeRootDispatchOwners = ctx.provenance.excludeRootDispatchOwners,
                        classToLibraryJar = ctx.provenance.classToLibraryJar,
                        libraryOriginsByJar = ctx.provenance.libraryOriginsByJar,
                    ),
            )
        val handlerEffectSet = slice.effects.toMutableSet()
        val eval =
            if (isExplicitScope) {
                ScopeSuitabilityAnalyzer
                    .evaluate(
                        method = candidate.method,
                        slice = slice,
                        outcome = ctx.outcome,
                        appIndex = ctx.appIndex,
                        waivers = ctx.waivers,
                        isExplicitScope = true,
                        scopeId = candidate.id,
                        classToLibraryJar = ctx.provenance.classToLibraryJar,
                        isReachable = true,
                    ).also { handlerEffectSet.addAll(it.extraSteadyStateEffects) }
            } else {
                null
            }
        val handlerEffects = handlerEffectSet.sortedBy { it.ordinal }
        val envelope = resolveEnvelope(candidate.id, handlerEffects, candidate.explicitAllowedEffects)
        val denied = JvmEffect.entries.filter { it !in envelope }
        return SbobJvmProfile.ScopedEntrypoint(
            id = candidate.id,
            triggerType = candidate.triggerType,
            executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
            handlerEffects = handlerEffects,
            envelopeEffects = envelope,
            deniedEffects = denied,
        ) to eval
    }

    private fun throwBlockingFailure(blockingAssessments: List<ScopeTargetAssessment>): Nothing {
        val first = blockingAssessments.first()
        val firstSelector = first.methodSignature.substringBefore('(').replace('/', '.')
        val summaryLines =
            blockingAssessments.joinToString("\n") { assessment ->
                val errors = assessment.findings.filter { it.severity == ScopeFindingSeverity.ERROR }
                val reasons = errors.joinToString("; ") { it.summary }
                "- ${assessment.displaySignature}: $reasons"
            }
        val witnesses =
            blockingAssessments
                .flatMap { assessment ->
                    assessment.findings
                        .filter { it.severity == ScopeFindingSeverity.ERROR }
                        .flatMap { it.witnesses }
                }.distinct()
        throw SbobFailureException(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            "@SbobScope cannot safely sandbox ${blockingAssessments.size} method(s) with a thread enclave:\n" +
                "$summaryLines\n" +
                "Run `sbob explain --target $firstSelector` or `./gradlew explainSbob -Psbob.target=$firstSelector` " +
                "for plain-English details and fix options.",
            witnesses,
        )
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
