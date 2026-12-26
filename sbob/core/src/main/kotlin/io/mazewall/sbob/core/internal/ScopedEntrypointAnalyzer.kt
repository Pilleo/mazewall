package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.ScopeFindingSeverity
import io.mazewall.sbob.core.ScopeTargetAssessment
import io.mazewall.sbob.schema.ExecutionModel
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobWaivers
import io.mazewall.sbob.schema.TriggerType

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
        appIndex: ScopeAppIndex? = null,
        enforceSuitability: Boolean = true,
    ): ScopedAnalysisResult {
        val reachable = outcome.callGraph.reachableClasses
        val syntheticReflectiveEdges = UniversalEntrypointExtractor.buildSyntheticReflectionMap(appGraph, waivers)
        val appClasses = universe?.appClassNames.orEmpty()
        val seenIds = HashSet<String>()
        val result = mutableListOf<SbobJvmProfile.ScopedEntrypoint>()
        val assessments = mutableListOf<ScopeTargetAssessment>()
        val appliedWaivers = LinkedHashMap<String, SbobJvmProfile.AppliedWaiver>()
        val extraProcessEffects = linkedSetOf<JvmEffect>()
        val extraSteadyEffects = linkedSetOf<JvmEffect>()
        val blockingAssessments = mutableListOf<ScopeTargetAssessment>()
        val hooks =
            FrameworkAnalyzerHooks(
                isolatedBuildToolClassPrefixes = appGraph.isolatedBuildToolClassPrefixes,
                exemptReflectiveBootstrapOwners = appGraph.exemptReflectiveBootstrapOwners,
                reflectiveLookupWrappers = appGraph.reflectiveLookupWrappers,
            )

        for (candidate in appGraph.scopedCandidates.sortedBy { it.id }) {
            if (candidate.method.owner !in reachable || !seenIds.add(candidate.id)) {
                continue
            }
            val isExplicitScope = candidate.triggerType == TriggerType.SBOB_SCOPE
            val slice =
                RtaCallGraphEngine.sliceLocalSubgraphDetailed(
                    entrypoint = candidate.method,
                    hierarchy = outcome.classHierarchy,
                    jdkIndex = jdkIndex,
                    reachability = reachability,
                    processInstantiated = outcome.callGraph.instantiatedTypes,
                    waivers = waivers,
                    librarySummaries = librarySummaries,
                    syntheticEdges = syntheticReflectiveEdges,
                    frameworkHooks = hooks,
                    options =
                        RtaCallGraphEngine.SliceOptions(
                            phase0SkipClasses = outcome.phase0SplitClasses,
                            phase0ClinitSkipClasses = outcome.phase0ClinitSkipClasses,
                            recordLocalCallEdges = isExplicitScope,
                            appClasses = appClasses,
                        ),
                )

            val handlerEffectSet = slice.effects.toMutableSet()
            if (isExplicitScope && appIndex != null) {
                val eval =
                    ScopeSuitabilityAnalyzer.evaluate(
                        method = candidate.method,
                        slice = slice,
                        outcome = outcome,
                        appIndex = appIndex,
                        waivers = waivers,
                        isExplicitScope = true,
                        scopeId = candidate.id,
                        isReachable = true,
                    )
                assessments.add(eval.assessment)
                eval.appliedWaivers.forEach { appliedWaivers.putIfAbsent(it.id, it) }
                extraProcessEffects.addAll(eval.extraProcessEffects)
                extraSteadyEffects.addAll(eval.extraSteadyStateEffects)
                handlerEffectSet.addAll(eval.extraSteadyStateEffects)
                if (eval.assessment.hasBlockingError) {
                    blockingAssessments.add(eval.assessment)
                }
            }

            val handlerEffects = handlerEffectSet.sortedBy { it.ordinal }
            val envelope = resolveEnvelope(candidate.id, handlerEffects, candidate.explicitAllowedEffects)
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
            first.findings
                .filter { it.severity == ScopeFindingSeverity.ERROR }
                .flatMap { it.witnesses }
                .distinct()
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
