package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.AdmissionDraftSynthesizer
import io.mazewall.sbob.core.internal.CorridorCompilationAdvisor
import io.mazewall.sbob.core.internal.IgStackEventParser
import io.mazewall.sbob.core.internal.JdkImplicitPlumbingCatalog
import io.mazewall.sbob.core.internal.JvmEnricherDocumentParser
import io.mazewall.sbob.core.internal.KubescapeCrdDocumentParser
import io.mazewall.sbob.core.internal.KubescapeEnrichmentDocumentParser
import io.mazewall.sbob.core.internal.MarkdownSanitizer
import io.mazewall.sbob.core.internal.ProfileDocumentParser
import io.mazewall.sbob.core.internal.RuntimeTraceFormat
import io.mazewall.sbob.core.internal.SinkCatalog
import io.mazewall.sbob.core.internal.SyscallEffectMapper
import io.mazewall.sbob.core.internal.TraceFormatClassifier
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Confidence level attached to a reconciled runtime observation. */
public enum class MatchConfidence {
    OBSERVED,
    INFERRED,
}

/** Observed value binding state for a [SinkSite] (never synthesizes wildcard templates). */
public sealed interface ObservedValueState {
    public data object Unobserved : ObservedValueState

    public data class Observed(
        public val values: List<String>,
        public val witnessKinds: Set<String>,
    ) : ObservedValueState
}

/** Single stack frame supplied to [SinkSiteReconciler] (leaf-first order, matching `StackTraceElement[]`). */
public data class RuntimeStackFrame(
    public val className: String,
    public val methodName: String,
    public val fileName: String? = null,
    public val lineNumber: Int = -1,
    public val bytecodeIndex: Int = -1,
    public val descriptor: String? = null,
)

/** Normalized runtime kernel observation ready for static reconciliation. */
public data class RuntimeObservation(
    public val syscall: String,
    public val effects: Set<JvmEffect>,
    public val resources: List<String>,
    public val stackTrace: List<RuntimeStackFrame>,
)

/** Closed 5-state classification produced by [SinkSiteReconciler]. */
public sealed interface ReconciledObservation {
    public val syscall: String
    public val effects: Set<JvmEffect>
    public val resources: List<String>

    public data class ScopedWitness(
        public val rootId: String,
        public val rootKind: AttributionRootKind,
        public val sinkSiteIds: List<String>,
        public val boundarySiteId: String?,
        public val confidence: MatchConfidence = MatchConfidence.OBSERVED,
        override val syscall: String,
        override val effects: Set<JvmEffect>,
        override val resources: List<String>,
    ) : ReconciledObservation

    public data class SharedAsyncWitness(
        public val sinkSiteIds: List<String>,
        public val boundarySiteId: String?,
        public val candidateRootIds: List<String>,
        public val confidence: MatchConfidence = MatchConfidence.OBSERVED,
        override val syscall: String,
        override val effects: Set<JvmEffect>,
        override val resources: List<String>,
    ) : ReconciledObservation

    public data class UnattributedAmbient(
        public val candidateSinkSiteIds: List<String>,
        public val confidence: MatchConfidence = MatchConfidence.INFERRED,
        override val syscall: String,
        override val effects: Set<JvmEffect>,
        override val resources: List<String>,
    ) : ReconciledObservation

    public data class JdkImplicitPlumbing(
        public val ruleId: String,
        override val syscall: String,
        override val effects: Set<JvmEffect>,
        override val resources: List<String>,
    ) : ReconciledObservation

    public data class OutOfModelEscape(
        public val reason: String,
        override val syscall: String,
        override val effects: Set<JvmEffect>,
        override val resources: List<String>,
        public val topNonJdkFrame: String?,
        public val sinkFrame: String?,
        public val rawStack: List<RuntimeStackFrame>,
    ) : ReconciledObservation
}

/** Per-site runtime binding record emitted inside [SinkSiteReconciliationReport]. */
public data class SinkSiteBinding(
    public val siteId: String,
    public val tier: SinkSiteTier,
    public val callerMethod: String,
    public val sinkCallee: String,
    public val valueState: ObservedValueState,
)

/**
 * Result of reconciling untrusted runtime trace observations against a static [SinkSiteManifest].
 *
 * Always non-governing (`policyEligibility = false`, `governing = false`): runtime evidence
 * can bind observed values or expose out-of-model escapes, never widen static effect ceilings.
 */
public data class SinkSiteReconciliationReport(
    public val jarName: String,
    public val canonicalContentSha256: String,
    public val policyEligibility: Boolean = false,
    public val governing: Boolean = false,
    public val primaryTotalCount: Int,
    public val primaryObservedCount: Int,
    public val primaryInferredOnlyCount: Int,
    public val primaryUnexercisedCount: Int,
    public val siteBindings: List<SinkSiteBinding>,
    public val unexercisedPrimarySites: List<SinkSite>,
    public val observations: List<ReconciledObservation>,
    public val outOfModelEscapes: List<ReconciledObservation.OutOfModelEscape>,
    public val steadyStatePrimaryTotalCount: Int = 0,
    public val steadyStatePrimaryObservedCount: Int = 0,
    public val enforcementAdvice: List<CorridorEnforcementAdvice> = emptyList(),
    public val traceHealthWarnings: List<String> = emptyList(),
) {
    /** Observed primary (Tier 1 + Tier 2) coverage percentage in `[0.0, 100.0]`. */
    public val primaryObservedCoveragePercent: Double
        get() = if (primaryTotalCount == 0) 100.0 else (primaryObservedCount.toDouble() * 100.0) / primaryTotalCount.toDouble()

    /** Observed steady-state (non-`PHASE_A_STARTUP_ONLY`) primary coverage percentage in `[0.0, 100.0]`. */
    public val steadyStateObservedCoveragePercent: Double
        get() =
            if (steadyStatePrimaryTotalCount == 0) {
                100.0
            } else {
                (steadyStatePrimaryObservedCount.toDouble() * 100.0) / steadyStatePrimaryTotalCount.toDouble()
            }

    /** Renders a human-readable reconciliation summary suitable for CLI demos and CI gates. */
    public fun toText(): String =
        buildString {
            appendLine("SBoB Sink-Site Reconciliation Report (policy_eligibility=$policyEligibility, governing=$governing)")
            appendLine("  jarName: ${MarkdownSanitizer.sanitizeTerminal(jarName)}")
            appendLine("  canonicalContentSha256: ${MarkdownSanitizer.sanitizeTerminal(canonicalContentSha256)}")
            appendLine(
                "  primaryCoverage: observed=$primaryObservedCount/$primaryTotalCount " +
                    "(inferredOnly=$primaryInferredOnlyCount, unexercised=$primaryUnexercisedCount)",
            )
            appendLine("  steadyStateCoverage: observed=$steadyStatePrimaryObservedCount/$steadyStatePrimaryTotalCount")
            appendLine(
                "  observations: total=${observations.size} " +
                    "(scoped=${observations.count { it is ReconciledObservation.ScopedWitness }}, " +
                    "sharedAsync=${observations.count { it is ReconciledObservation.SharedAsyncWitness }}, " +
                    "inferredAmbient=${observations.count { it is ReconciledObservation.UnattributedAmbient }}, " +
                    "jdkPlumbing=${observations.count { it is ReconciledObservation.JdkImplicitPlumbing }}, " +
                    "outOfModel=${outOfModelEscapes.size})",
            )
            appendLine()
            if (traceHealthWarnings.isNotEmpty()) {
                appendLine("Trace Health Warnings")
                for (warning in traceHealthWarnings) {
                    appendLine("  - ${MarkdownSanitizer.sanitizeTerminal(warning)}")
                }
                appendLine()
            }
            appendBoundSites(this)
            appendUnexercisedSites(this)
            appendEscapes(this)
            CorridorCompilationAdvisor.appendAdviceText(this, enforcementAdvice)
        }

    /** Renders deterministic pretty-printed JSON without reflection. */
    public fun toJson(): String {
        val root =
            buildJsonObject {
                put("jarName", jarName)
                put("canonicalContentSha256", canonicalContentSha256)
                put("policyEligibility", policyEligibility)
                put("governing", governing)
                put("primaryTotalCount", primaryTotalCount)
                put("primaryObservedCount", primaryObservedCount)
                put("primaryInferredOnlyCount", primaryInferredOnlyCount)
                put("primaryUnexercisedCount", primaryUnexercisedCount)
                put("steadyStatePrimaryTotalCount", steadyStatePrimaryTotalCount)
                put("steadyStatePrimaryObservedCount", steadyStatePrimaryObservedCount)
                put("siteBindings", buildJsonArray { siteBindings.forEach { add(encodeBinding(it)) } })
                put("unexercisedPrimarySiteIds", strArray(unexercisedPrimarySites.map { it.id }))
                put("observations", buildJsonArray { observations.forEach { add(encodeObservation(it)) } })
                put("outOfModelEscapes", buildJsonArray { outOfModelEscapes.forEach { add(encodeObservation(it)) } })
                put("enforcementAdvice", CorridorCompilationAdvisor.encodeAdviceJson(enforcementAdvice))
                put("traceHealthWarnings", strArray(traceHealthWarnings))
            }
        return PRETTY_JSON.encodeToString(JsonObject.serializer(), root)
    }

    private fun appendBoundSites(sb: StringBuilder) {
        val bound = siteBindings.mapNotNull { binding -> (binding.valueState as? ObservedValueState.Observed)?.let { binding to it } }
        sb.appendLine("Bound Primary Sink Sites")
        if (bound.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for ((binding, obs) in bound) {
                val safeId = MarkdownSanitizer.sanitizeTerminal(binding.siteId)
                val safeCaller = MarkdownSanitizer.sanitizeTerminal(binding.callerMethod)
                val safeCallee = MarkdownSanitizer.sanitizeTerminal(binding.sinkCallee)
                val safeValues = obs.values.map(MarkdownSanitizer::sanitizeTerminal)
                sb.appendLine("  - [$safeId] ${binding.tier.name} $safeCaller -> $safeCallee")
                sb.appendLine("    values=$safeValues witnesses=${obs.witnessKinds.sorted()}")
            }
        }
        sb.appendLine()
    }

    private fun appendUnexercisedSites(sb: StringBuilder) {
        sb.appendLine("Unexercised Primary Sink Sites")
        if (unexercisedPrimarySites.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (site in unexercisedPrimarySites) {
                val safeId = MarkdownSanitizer.sanitizeTerminal(site.id)
                val safeCaller = MarkdownSanitizer.sanitizeTerminal(site.callerMethod)
                val safeCallee = MarkdownSanitizer.sanitizeTerminal(site.sinkCallee)
                sb.appendLine("  - [$safeId] ${site.phase.name} $safeCaller -> $safeCallee")
            }
        }
        sb.appendLine()
    }

    private fun appendEscapes(sb: StringBuilder) {
        sb.appendLine("Out-of-Model Escapes / Catalog Gaps")
        if (outOfModelEscapes.isEmpty()) {
            sb.appendLine("  (none)")
            return
        }
        for (escape in outOfModelEscapes) {
            val safeSyscall = MarkdownSanitizer.sanitizeTerminal(escape.syscall)
            val safeResources = escape.resources.map(MarkdownSanitizer::sanitizeTerminal)
            val safeReason = MarkdownSanitizer.sanitizeTerminal(escape.reason)
            sb.appendLine("  - $safeSyscall $safeResources reason=$safeReason")
            escape.topNonJdkFrame?.let { top ->
                val safeTop = MarkdownSanitizer.sanitizeTerminal(top)
                val safeSink = MarkdownSanitizer.sanitizeTerminal(escape.sinkFrame ?: "unknown")
                sb.appendLine("    caller=$safeTop sink=$safeSink")
            }
        }
    }

    private fun encodeBinding(binding: SinkSiteBinding): JsonObject =
        buildJsonObject {
            put("siteId", binding.siteId)
            put("tier", binding.tier.name)
            put("callerMethod", binding.callerMethod)
            put("sinkCallee", binding.sinkCallee)
            when (val state = binding.valueState) {
                ObservedValueState.Unobserved -> put("state", "UNOBSERVED")
                is ObservedValueState.Observed -> {
                    put("state", "OBSERVED")
                    put("values", strArray(state.values))
                    put("witnessKinds", strArray(state.witnessKinds.sorted()))
                }
            }
        }

    private fun encodeObservation(obs: ReconciledObservation): JsonObject =
        buildJsonObject {
            put("syscall", obs.syscall)
            put("effects", buildJsonArray { obs.effects.sortedBy { it.ordinal }.forEach { add(JsonPrimitive(it.name)) } })
            put("resources", strArray(obs.resources))
            when (obs) {
                is ReconciledObservation.ScopedWitness -> {
                    put("kind", "SCOPED_WITNESS")
                    put("confidence", obs.confidence.name)
                    put("rootId", obs.rootId)
                    put("rootKind", obs.rootKind.name)
                    put("sinkSiteIds", strArray(obs.sinkSiteIds))
                    obs.boundarySiteId?.let { put("boundarySiteId", it) }
                }
                is ReconciledObservation.SharedAsyncWitness -> {
                    put("kind", "SHARED_ASYNC_WITNESS")
                    put("confidence", obs.confidence.name)
                    put("sinkSiteIds", strArray(obs.sinkSiteIds))
                    obs.boundarySiteId?.let { put("boundarySiteId", it) }
                    put("candidateRootIds", strArray(obs.candidateRootIds))
                }
                is ReconciledObservation.UnattributedAmbient -> {
                    put("kind", "UNATTRIBUTED_AMBIENT")
                    put("confidence", obs.confidence.name)
                    put("candidateSinkSiteIds", strArray(obs.candidateSinkSiteIds))
                }
                is ReconciledObservation.JdkImplicitPlumbing -> {
                    put("kind", "JDK_IMPLICIT_PLUMBING")
                    put("ruleId", obs.ruleId)
                }
                is ReconciledObservation.OutOfModelEscape -> {
                    put("kind", "OUT_OF_MODEL_ESCAPE")
                    put("reason", obs.reason)
                    obs.topNonJdkFrame?.let { put("topNonJdkFrame", it) }
                    obs.sinkFrame?.let { put("sinkFrame", it) }
                }
            }
        }

    private fun strArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }

    private companion object {
        val PRETTY_JSON: Json = Json { prettyPrint = true }
    }
}

/**
 * Reconciles untrusted runtime trace observations (including `:profiler` `ProfileDocument` JSON)
 * against a static [SinkSiteManifest].
 */
public object SinkSiteReconciler {
    private val jdkPrefixes = listOf("java/", "javax/", "jdk/", "sun/", "com/sun/")
    private val higherOrderDispatchers =
        listOf("java/util/", "java/lang/invoke/", "java/lang/reflect/", "jdk/internal/reflect/")
    private val nativeLibOpenSyscalls = setOf("open", "openat", "openat2")
    private val socketEffects =
        setOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )
    private val knownJdkSinkOwnerMethods: Set<String> =
        (
            SinkCatalog.allEntries.map { "${it.owner}#${it.methodName}" } +
                SinkCatalog.configurableChannelSinks.map { "${it.owner}#${it.name}" } +
                SinkCatalog.configurableRandomAccessFileSinks.map { "${it.owner}#${it.name}" }
        ).toSet()

    /** Parses `:profiler`'s `ProfileDocument` v1 JSON into normalized [RuntimeObservation]s. */
    public fun parseProfileDocumentJson(json: String): List<RuntimeObservation> = ProfileDocumentParser.parse(json)

    /** Parses `mw-jvm-enricher` (`DeltaDocument` or single-shot) JSON into normalized [RuntimeObservation]s. */
    @JvmOverloads
    public fun parseJvmEnricherJson(
        json: String,
        containerName: String? = null,
    ): List<RuntimeObservation> = JvmEnricherDocumentParser.parse(json, containerName)

    /** Parses `mw-kubescape-merge` `EnrichmentDocument` JSON into normalized [RuntimeObservation]s. */
    @JvmOverloads
    public fun parseKubescapeEnrichmentJson(
        json: String,
        containerName: String? = null,
    ): List<RuntimeObservation> = KubescapeEnrichmentDocumentParser.parse(json, containerName)

    /** Parses `mw-ig-enricher` NDJSON or standard `ig -o json` events into normalized [RuntimeObservation]s. */
    @JvmOverloads
    public fun parseIgStackEventsJson(
        json: String,
        containerName: String? = null,
    ): List<RuntimeObservation> = IgStackEventParser.parse(json, containerName)

    /** Parses a native Kubescape `ContainerProfile` or `ApplicationProfile` CRD (YAML or JSON). */
    @JvmOverloads
    public fun parseKubescapeCrdDocument(
        raw: String,
        containerName: String? = null,
    ): List<RuntimeObservation> = KubescapeCrdDocumentParser.parse(raw, containerName)

    /**
     * Classifies and parses any supported runtime trace payload (`ProfileDocument` v1,
     * `mw-jvm-enricher`, `mw-kubescape-merge` `EnrichmentDocument`, `mw-ig-enricher`/`ig -o json`,
     * or native Kubescape `ContainerProfile`/`ApplicationProfile` CRD YAML/JSON),
     * failing closed on blank, malformed, unrecognized, or ambiguous multi-container inputs.
     */
    @JvmOverloads
    public fun parseRuntimeTraceJson(
        json: String,
        containerName: String? = null,
    ): List<RuntimeObservation> {
        val classified = TraceFormatClassifier.classifyWithParsed(json)
        return when (classified.format) {
            RuntimeTraceFormat.PROFILE_DOCUMENT_V1 -> {
                if (!containerName.isNullOrBlank()) {
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "ProfileDocument v1 payload has no container metadata to match --container '$containerName'",
                    )
                }
                classified.rootObject?.let(ProfileDocumentParser::parse) ?: ProfileDocumentParser.parse(json)
            }
            RuntimeTraceFormat.JVM_ENRICHER_OBSERVATIONS ->
                classified.rootObject?.let { JvmEnricherDocumentParser.parse(it, containerName) }
                    ?: JvmEnricherDocumentParser.parse(json, containerName)
            RuntimeTraceFormat.KUBESCAPE_MERGED_ENRICHMENT ->
                classified.rootObject?.let { KubescapeEnrichmentDocumentParser.parse(it, containerName) }
                    ?: KubescapeEnrichmentDocumentParser.parse(json, containerName)
            RuntimeTraceFormat.IG_STACK_EVENTS ->
                classified.igEvents?.let { IgStackEventParser.parse(it, containerName) }
                    ?: IgStackEventParser.parse(json, containerName)
            RuntimeTraceFormat.KUBESCAPE_CONTAINER_PROFILE_CRD -> KubescapeCrdDocumentParser.parse(json, containerName)
        }
    }

    /** Reconciles a `:profiler` `ProfileDocument` v1 JSON payload directly against [manifest]. */
    public fun reconcileProfileDocument(
        manifest: SinkSiteManifest,
        profileDocumentJson: String,
    ): SinkSiteReconciliationReport {
        val parsed = ProfileDocumentParser.parseWithHealth(profileDocumentJson)
        return reconcile(manifest, parsed.observations, parsed.traceHealthWarnings)
    }

    /** Reconciles any supported runtime trace JSON/NDJSON/YAML payload against [manifest]. */
    @JvmOverloads
    public fun reconcileTraceJson(
        manifest: SinkSiteManifest,
        traceJson: String,
        containerName: String? = null,
    ): SinkSiteReconciliationReport {
        val classified = TraceFormatClassifier.classifyWithParsed(traceJson)
        return if (classified.format == RuntimeTraceFormat.PROFILE_DOCUMENT_V1) {
            if (!containerName.isNullOrBlank()) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "ProfileDocument v1 payload has no container metadata to match --container '$containerName'",
                )
            }
            val parsed =
                classified.rootObject?.let(ProfileDocumentParser::parseWithHealth)
                    ?: ProfileDocumentParser.parseWithHealth(traceJson)
            reconcile(manifest, parsed.observations, parsed.traceHealthWarnings)
        } else {
            reconcile(manifest, parseRuntimeTraceJson(traceJson, containerName))
        }
    }

    /** Synthesizes a non-governing SBoB v0.4.0 `admission` fragment draft from observed witnesses in [report]. */
    public fun synthesizeAdmissionDraft(
        report: SinkSiteReconciliationReport,
        name: String,
    ): RuntimeProfileDocument = AdmissionDraftSynthesizer.synthesize(report, name)

    /** Synthesizes a deterministic YAML SBoB v0.4.0 `admission` fragment draft from observed witnesses in [report]. */
    public fun synthesizeAdmissionDraftYaml(
        report: SinkSiteReconciliationReport,
        name: String,
    ): String = AdmissionDraftSynthesizer.synthesizeYaml(report, name)

    /** Reconciles [observations] against [manifest] without ever widening static effect ceilings. */
    @JvmOverloads
    public fun reconcile(
        manifest: SinkSiteManifest,
        observations: List<RuntimeObservation>,
        traceHealthWarnings: List<String> = emptyList(),
    ): SinkSiteReconciliationReport {
        val sitesById = manifest.sinkSites.associateBy { it.id }
        val primarySites = manifest.primaryDenominatorSites
        val rootsByMethodKey = manifest.attributionRoots.groupBy { methodKey(it.method) }
        val sitesByCaller = manifest.sinkSites.groupBy { methodKey(it.callerMethod) }
        val boundaryByCaller =
            manifest.sinkSites
                .filter { it.tier == SinkSiteTier.LIBRARY_BOUNDARY }
                .groupBy { methodKey(it.callerMethod) }
        val hasModeledProcessExec = primarySites.any { JvmEffect.JVM_EFFECT_PROCESS_EXEC in it.effects }

        val observedValuesBySite = LinkedHashMap<String, MutableSet<String>>()
        val witnessKindsBySite = LinkedHashMap<String, MutableSet<String>>()
        val inferredOnlySites = HashSet<String>()
        val reconciled = mutableListOf<ReconciledObservation>()

        for (obs in observations) {
            val result =
                classifyObservation(obs, manifest, rootsByMethodKey, sitesByCaller, boundaryByCaller, hasModeledProcessExec)
            reconciled.add(result)
            recordBindings(result, sitesById, observedValuesBySite, witnessKindsBySite, inferredOnlySites)
        }

        val bindings =
            primarySites.map { site ->
                val values = observedValuesBySite[site.id].orEmpty()
                val kinds = witnessKindsBySite[site.id].orEmpty()
                val state =
                    if (values.isNotEmpty() || kinds.isNotEmpty()) {
                        ObservedValueState.Observed(values.sorted(), kinds.toSortedSet())
                    } else {
                        ObservedValueState.Unobserved
                    }
                SinkSiteBinding(site.id, site.tier, site.callerMethod, site.sinkCallee, state)
            }
        val observedCount = bindings.count { it.valueState is ObservedValueState.Observed }
        val primaryIds = primarySites.map { it.id }.toSet()
        val steadyStateSites = primarySites.filter { it.phase != SinkReachabilityWindow.PHASE_A_STARTUP_ONLY }
        val steadyStateObservedCount =
            steadyStateSites.count { !observedValuesBySite[it.id].isNullOrEmpty() || !witnessKindsBySite[it.id].isNullOrEmpty() }
        val inferredCount =
            inferredOnlySites.count { id ->
                id in primaryIds && observedValuesBySite[id].isNullOrEmpty() && witnessKindsBySite[id].isNullOrEmpty()
            }
        val unexercised = primarySites.filter { observedValuesBySite[it.id].isNullOrEmpty() && witnessKindsBySite[it.id].isNullOrEmpty() }
        val escapes = reconciled.filterIsInstance<ReconciledObservation.OutOfModelEscape>()
        val advice = CorridorCompilationAdvisor.advise(manifest, bindings, reconciled, escapes.isNotEmpty(), traceHealthWarnings)

        return SinkSiteReconciliationReport(
            jarName = manifest.jarName,
            canonicalContentSha256 = manifest.canonicalContentSha256,
            primaryTotalCount = primarySites.size,
            primaryObservedCount = observedCount,
            primaryInferredOnlyCount = inferredCount,
            primaryUnexercisedCount = (unexercised.size - inferredCount).coerceAtLeast(0),
            siteBindings = bindings,
            unexercisedPrimarySites = unexercised,
            observations = reconciled,
            outOfModelEscapes = escapes,
            steadyStatePrimaryTotalCount = steadyStateSites.size,
            steadyStatePrimaryObservedCount = steadyStateObservedCount,
            enforcementAdvice = advice,
            traceHealthWarnings = traceHealthWarnings,
        )
    }

    private fun classifyObservation(
        obs: RuntimeObservation,
        manifest: SinkSiteManifest,
        rootsByMethodKey: Map<String, List<AttributionRoot>>,
        sitesByCaller: Map<String, List<SinkSite>>,
        boundaryByCaller: Map<String, List<SinkSite>>,
        hasModeledProcessExec: Boolean,
    ): ReconciledObservation {
        val nonJdkIndex = obs.stackTrace.indexOfFirst { frame ->
            !isJdkFrame(frame) && !JdkImplicitPlumbingCatalog.isLambdaTrampoline(frame.className)
        }
        val appResult =
            if (nonJdkIndex >= 0) {
                classifyAppOrLibraryFrame(obs, nonJdkIndex, rootsByMethodKey, sitesByCaller, boundaryByCaller)
            } else {
                null
            }
        if (appResult != null && appResult !is ReconciledObservation.OutOfModelEscape) {
            return appResult
        }
        val plumbingRule =
            JdkImplicitPlumbingCatalog.matchRuleId(obs.effects, obs.resources, obs.stackTrace, obs.syscall, hasModeledProcessExec)
        return when {
            plumbingRule != null ->
                ReconciledObservation.JdkImplicitPlumbing(plumbingRule, obs.syscall, obs.effects, obs.resources)
            appResult != null -> appResult
            else -> classifyJdkOnly(obs, manifest.primaryDenominatorSites)
        }
    }

    private fun classifyAppOrLibraryFrame(
        obs: RuntimeObservation,
        nonJdkIndex: Int,
        rootsByMethodKey: Map<String, List<AttributionRoot>>,
        sitesByCaller: Map<String, List<SinkSite>>,
        boundaryByCaller: Map<String, List<SinkSite>>,
    ): ReconciledObservation {
        val callerFrame = obs.stackTrace[nonJdkIndex]
        val callerKey = frameKey(callerFrame)
        val fullCallerSig = fullFrameSignature(callerFrame)
        val sinkFrame = findOutermostSinkFrame(obs.stackTrace, nonJdkIndex)
        val sinkKey = sinkFrame?.let(::frameKey)

        val candidates =
            sitesByCaller[callerKey].orEmpty().let { list ->
                if (fullCallerSig != null) list.filter { it.callerMethod == fullCallerSig } else list
            }
        val matched = matchSites(candidates, sinkFrame, sinkKey, callerFrame, obs)
        val boundarySite = findEnclosingBoundary(obs.stackTrace, nonJdkIndex, matched, boundaryByCaller, obs)

        if (matched.isEmpty() && boundarySite == null) {
            val callerDisplay = fullCallerSig ?: callerKey
            val reason =
                if (candidates.isEmpty()) {
                    "No static SinkSite recorded for caller '$callerDisplay'"
                } else {
                    "Static SinkSite(s) for '$callerDisplay' do not cover effects=${obs.effects} sink='${sinkKey ?: "none"}'"
                }
            return ReconciledObservation.OutOfModelEscape(
                reason = reason,
                syscall = obs.syscall,
                effects = obs.effects,
                resources = obs.resources,
                topNonJdkFrame = callerDisplay,
                sinkFrame = sinkFrame?.let(::fullFrameSignature) ?: sinkKey,
                rawStack = obs.stackTrace,
            )
        }

        val siteIds = (matched.map { it.id } + listOfNotNull(boundarySite?.id)).distinct().sorted()
        val rootOnStack = findRootOnStack(obs.stackTrace, nonJdkIndex, rootsByMethodKey, siteIds.toSet())
        return if (rootOnStack != null) {
            ReconciledObservation.ScopedWitness(
                rootId = rootOnStack.id,
                rootKind = rootOnStack.kind,
                sinkSiteIds = siteIds,
                boundarySiteId = boundarySite?.id,
                syscall = obs.syscall,
                effects = obs.effects,
                resources = obs.resources,
            )
        } else {
            val candidateRoots =
                (matched.flatMap { it.reachableFromRoots } + boundarySite?.reachableFromRoots.orEmpty()).distinct().sorted()
            ReconciledObservation.SharedAsyncWitness(
                sinkSiteIds = siteIds,
                boundarySiteId = boundarySite?.id,
                candidateRootIds = candidateRoots,
                syscall = obs.syscall,
                effects = obs.effects,
                resources = obs.resources,
            )
        }
    }

    private fun classifyJdkOnly(
        obs: RuntimeObservation,
        primarySites: List<SinkSite>,
    ): ReconciledObservation {
        if (obs.stackTrace.isEmpty() || obs.stackTrace.any { JdkImplicitPlumbingCatalog.isLambdaTrampoline(it.className) }) {
            val prefix = if (obs.stackTrace.isEmpty()) "Unattributed/native-only stack" else "Lambda-only stack without caller"
            return ReconciledObservation.OutOfModelEscape(
                reason = "$prefix cannot be reconciled to a static SinkSite (effects=${obs.effects})",
                syscall = obs.syscall,
                effects = obs.effects,
                resources = obs.resources,
                topNonJdkFrame = null,
                sinkFrame = obs.stackTrace.firstOrNull()?.let(::frameKey),
                rawStack = obs.stackTrace,
            )
        }
        val candidates = primarySites.filter { site -> isEffectCompatible(site, obs) }
        return if (candidates.isNotEmpty()) {
            ReconciledObservation.UnattributedAmbient(
                candidateSinkSiteIds = candidates.map { it.id }.sorted(),
                syscall = obs.syscall,
                effects = obs.effects,
                resources = obs.resources,
            )
        } else {
            ReconciledObservation.OutOfModelEscape(
                reason = "JDK-only stack with no static primary SinkSite covering effects=${obs.effects}",
                syscall = obs.syscall,
                effects = obs.effects,
                resources = obs.resources,
                topNonJdkFrame = null,
                sinkFrame = obs.stackTrace.firstOrNull()?.let(::frameKey),
                rawStack = obs.stackTrace,
            )
        }
    }

    private fun isEffectCompatible(
        site: SinkSite,
        obs: RuntimeObservation,
    ): Boolean {
        val lowerSyscall = obs.syscall.lowercase(Locale.ROOT)
        val isNativeLibOpen =
            lowerSyscall in nativeLibOpenSyscalls &&
                obs.effects == setOf(JvmEffect.JVM_EFFECT_FS_READ) &&
                obs.resources.isNotEmpty() &&
                obs.resources.all(SyscallEffectMapper::isSharedObjectPath) &&
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in site.effects
        return when {
            obs.effects.isNotEmpty() -> obs.effects.all { it in site.effects } || isNativeLibOpen
            lowerSyscall == "socketpair" -> JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET in site.effects
            lowerSyscall == "socket" -> site.effects.any { it in socketEffects }
            else -> false
        }
    }

    private fun matchSites(
        candidates: List<SinkSite>,
        sinkFrame: RuntimeStackFrame?,
        sinkKey: String?,
        callerFrame: RuntimeStackFrame,
        obs: RuntimeObservation,
    ): List<SinkSite> {
        val effectCompatible = candidates.filter { site -> isEffectCompatible(site, obs) }
        val fullSinkSig = sinkFrame?.let(::fullFrameSignature)
        val exactSink =
            when {
                sinkKey == null -> emptyList()
                fullSinkSig != null -> effectCompatible.filter { it.sinkCallee == fullSinkSig }
                else -> effectCompatible.filter { methodKey(it.sinkCallee) == sinkKey }
            }
        return when {
            sinkKey == null -> effectCompatible
            exactSink.isNotEmpty() -> narrowExactSink(exactSink, callerFrame)
            else -> {
                val mappedOwners = JdkImplicitPlumbingCatalog.mappedPublicSinkOwners(sinkKey).orEmpty()
                val mappedSites = effectCompatible.filter { site -> methodKey(site.sinkCallee).substringBefore('#') in mappedOwners }
                narrowExactSink(mappedSites, callerFrame)
            }
        }
    }

    private fun narrowExactSink(
        exactSink: List<SinkSite>,
        callerFrame: RuntimeStackFrame,
    ): List<SinkSite> {
        val byBci =
            if (callerFrame.bytecodeIndex >= 0) {
                exactSink.filter { it.bytecodeIndex == callerFrame.bytecodeIndex }.ifEmpty { exactSink }
            } else {
                exactSink
            }
        return if (callerFrame.lineNumber > 0) {
            byBci.filter { it.lineNumber == callerFrame.lineNumber }.ifEmpty { byBci }
        } else {
            byBci
        }
    }

    private fun findOutermostSinkFrame(
        stack: List<RuntimeStackFrame>,
        nonJdkIndex: Int,
    ): RuntimeStackFrame? {
        if (nonJdkIndex == 0) return null
        val immediate = stack[nonJdkIndex - 1]
        val immClass = normalizeClass(immediate.className)
        val shouldSkip =
            JdkImplicitPlumbingCatalog.isLambdaTrampoline(immediate.className) ||
                higherOrderDispatchers.any(immClass::startsWith)
        if (!shouldSkip) {
            return immediate
        }
        val frames = ((nonJdkIndex - 1) downTo 0).map { stack[it] }
        return frames.firstOrNull { frameKey(it) in knownJdkSinkOwnerMethods }
            ?: frames.firstOrNull { JdkImplicitPlumbingCatalog.mappedPublicSinkOwners(frameKey(it)) != null }
            ?: immediate
    }

    private fun findEnclosingBoundary(
        stack: List<RuntimeStackFrame>,
        startIndex: Int,
        matched: List<SinkSite>,
        boundaryByCaller: Map<String, List<SinkSite>>,
        obs: RuntimeObservation,
    ): SinkSite? {
        if (matched.none { it.tier == SinkSiteTier.LIBRARY_INTERNAL }) {
            return null
        }
        for (idx in (startIndex + 1) until stack.size) {
            val callerFrame = stack[idx]
            val boundaries = boundaryByCaller[frameKey(callerFrame)] ?: continue
            val fullCallerSig = fullFrameSignature(callerFrame)
            val calleeFrame = stack[idx - 1]
            val calleeKey = frameKey(calleeFrame)
            val fullCalleeSig = fullFrameSignature(calleeFrame)
            val match =
                boundaries.firstOrNull { site ->
                    val callerOk = fullCallerSig == null || site.callerMethod == fullCallerSig
                    val calleeOk =
                        if (fullCalleeSig != null) {
                            site.sinkCallee == fullCalleeSig
                        } else {
                            methodKey(site.sinkCallee) == calleeKey
                        }
                    callerOk && calleeOk && isEffectCompatible(site, obs)
                }
            if (match != null) return match
        }
        return null
    }

    private fun findRootOnStack(
        stack: List<RuntimeStackFrame>,
        startIndex: Int,
        rootsByMethodKey: Map<String, List<AttributionRoot>>,
        matchedSiteIds: Set<String>,
    ): AttributionRoot? {
        for (idx in startIndex until stack.size) {
            val frame = stack[idx]
            val roots = rootsByMethodKey[frameKey(frame)] ?: continue
            val fullSig = fullFrameSignature(frame)
            val matched =
                roots.firstOrNull { root ->
                    (fullSig == null || root.method == fullSig) &&
                        root.reachableSinkSiteIds.any { it in matchedSiteIds }
                }
            if (matched != null) return matched
        }
        return null
    }

    private fun recordBindings(
        obs: ReconciledObservation,
        sitesById: Map<String, SinkSite>,
        valuesBySite: MutableMap<String, MutableSet<String>>,
        kindsBySite: MutableMap<String, MutableSet<String>>,
        inferredOnlySites: MutableSet<String>,
    ) {
        when (obs) {
            is ReconciledObservation.ScopedWitness ->
                obs.sinkSiteIds.filter { it in sitesById }.forEach { id ->
                    valuesBySite.computeIfAbsent(id) { sortedSetOf() }.addAll(obs.resources)
                    kindsBySite.computeIfAbsent(id) { sortedSetOf() }.add("SCOPED_WITNESS")
                }
            is ReconciledObservation.SharedAsyncWitness ->
                obs.sinkSiteIds.filter { it in sitesById }.forEach { id ->
                    valuesBySite.computeIfAbsent(id) { sortedSetOf() }.addAll(obs.resources)
                    kindsBySite.computeIfAbsent(id) { sortedSetOf() }.add("SHARED_ASYNC_WITNESS")
                }
            is ReconciledObservation.UnattributedAmbient ->
                inferredOnlySites.addAll(obs.candidateSinkSiteIds)
            is ReconciledObservation.JdkImplicitPlumbing,
            is ReconciledObservation.OutOfModelEscape,
            -> Unit
        }
    }

    private fun isJdkFrame(frame: RuntimeStackFrame): Boolean {
        val norm = normalizeClass(frame.className)
        return jdkPrefixes.any(norm::startsWith)
    }

    private fun frameKey(frame: RuntimeStackFrame): String = "${normalizeClass(frame.className)}#${frame.methodName}"

    private fun fullFrameSignature(frame: RuntimeStackFrame): String? = frame.descriptor?.takeIf(String::isNotBlank)?.let { "${frameKey(frame)}$it" }

    private fun methodKey(sig: String): String = sig.substringBefore('(')

    private fun normalizeClass(raw: String): String = raw.replace('.', '/')
}
