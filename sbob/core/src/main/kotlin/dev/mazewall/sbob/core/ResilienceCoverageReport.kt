package dev.mazewall.sbob.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Domain of a resilience coverage entry or recommendation. */
@Serializable
public enum class ResilienceDomain {
    RESOURCE,
    TRANSACTION,
    CONCURRENCY,
    THREAD_LEAK,
}

/** 5-state witness attribution category preserved from [SinkSiteReconciler]. */
@Serializable
public enum class ResilienceWitnessKind {
    SCOPED_WITNESS,
    SHARED_ASYNC_WITNESS,
    UNATTRIBUTED_AMBIENT,
    JDK_IMPLICIT_PLUMBING,
    OUT_OF_MODEL_ESCAPE,
}

/** Coverage state for a statically discovered [ResourceSite]. */
@Serializable
public enum class ResourceCoverageState {
    LEAK_DETECTED,
    INCOMPLETE_OVERFLOW,
    LEAK_CHECKED_CLEAN,
    EXERCISED_UNCHECKED,
    UNEXERCISED,
    AMBIGUOUS_SITE,
    UNRECORDED,
}

/** Coverage state for a statically discovered [TransactionBoundary]. */
@Serializable
public enum class TransactionCoverageState {
    FAULT_INJECTED_VIOLATION,
    HAPPY_PATH_VIOLATION,
    FAULT_INJECTED_CLEAN,
    SLICE_SINK_FAULTED_ONLY,
    EXERCISED_HAPPY_PATH_ONLY,
    UNEXERCISED,
    AMBIGUOUS_SITE,
    UNRECORDED,
}

/** Coverage state for a statically discovered [ConcurrencySite] (never falsely claimed clean). */
@Serializable
public enum class ConcurrencyCoverageState {
    STATIC_ONLY,
    UNEXERCISED,
    UNRECORDED,
}

/** Suite-level thread leak check status for platform or native threads. */
@Serializable
public enum class ThreadCheckStatus {
    LEAK_DETECTED,
    INCOMPLETE_OVERFLOW,
    CHECKED_CLEAN,
    UNCHECKED,
    UNRECORDED,
}

/** Suite-level summary of platform and native thread leak checks. */
@Serializable
public data class ThreadLeakSummary(
    public val platformThreadCheck: ThreadCheckStatus,
    public val nativeThreadCheck: ThreadCheckStatus,
    public val leakedThreadNames: List<String> = emptyList(),
)

/** Aggregate counts of the 5-state witness attribution classifications across all observed events. */
@Serializable
public data class WitnessSummary(
    public val scopedWitnessCount: Int = 0,
    public val sharedAsyncWitnessCount: Int = 0,
    public val unattributedAmbientCount: Int = 0,
    public val jdkImplicitPlumbingCount: Int = 0,
    public val outOfModelEscapeCount: Int = 0,
)

/** Coverage record for a single [ResourceSite]. */
@Serializable
public data class ResourceSiteCoverage(
    public val siteId: String,
    public val callerMethod: String,
    public val calleeMethod: String,
    public val state: ResourceCoverageState,
    public val witnessKinds: List<ResilienceWitnessKind> = emptyList(),
    public val observedFaultErrnos: Set<String> = emptySet(),
    public val cleanOnHappyPathOnly: Boolean = false,
    public val ambiguousSiblingSiteIds: List<String> = emptyList(),
)

/** Coverage record for a single [TransactionBoundary]. */
@Serializable
public data class TransactionBoundaryCoverage(
    public val siteId: String,
    public val method: String,
    public val kind: TransactionKind,
    public val state: TransactionCoverageState,
    public val witnessKinds: List<ResilienceWitnessKind> = emptyList(),
    public val observedFaultErrnos: Set<String> = emptySet(),
    public val violationRules: Set<String> = emptySet(),
    public val riskTags: List<TransactionRiskTag> = emptyList(),
    public val ambiguousSiblingSiteIds: List<String> = emptyList(),
)

/** Coverage record for a single [ConcurrencySite]. */
@Serializable
public data class ConcurrencySiteCoverage(
    public val siteId: String,
    public val callerMethod: String,
    public val calleeMethod: String,
    public val kind: ConcurrencyKind,
    public val state: ConcurrencyCoverageState,
    public val hygieneTags: List<ConcurrencyHygieneTag> = emptyList(),
)

/** Ranked, deterministic remediation recommendation derived from coverage gaps. */
@Serializable
public data class ResilienceRecommendation(
    public val priorityRank: Int,
    public val domain: ResilienceDomain,
    public val siteId: String,
    public val summary: String,
    public val rationale: String,
)

/**
 * Advisory-only offline resilience coverage report reconciling a static [ResilienceInventory]
 * against one or more KernelHound resilience event logs.
 *
 * Strictly non-governing: [policyEligibility] is enforced to `false` in the constructor and decoder.
 */
@Serializable
public data class ResilienceCoverageReport(
    public val schemaVersion: Int = CURRENT_SCHEMA_VERSION,
    public val policyEligibility: Boolean = false,
    public val jarName: String,
    public val profileName: String,
    public val canonicalContentSha256: String,
    public val eventFileCount: Int,
    public val truncated: Boolean = false,
    public val witnessSummary: WitnessSummary = WitnessSummary(),
    public val resources: List<ResourceSiteCoverage> = emptyList(),
    public val transactions: List<TransactionBoundaryCoverage> = emptyList(),
    public val concurrency: List<ConcurrencySiteCoverage> = emptyList(),
    public val threadLeakSummary: ThreadLeakSummary,
    public val recommendations: List<ResilienceRecommendation> = emptyList(),
    public val blindSpots: List<String> = emptyList(),
) {
    init {
        require(!policyEligibility) {
            "ResilienceCoverageReport is strictly advisory and must never set policyEligibility=true"
        }
    }

    /** Renders deterministic pretty-printed JSON. */
    public fun toJson(): String = PRETTY_JSON.encodeToString(serializer(), this)

    /** Renders deterministic Markdown summary suitable for PR comments and CI artifacts. */
    public fun toMarkdown(): String =
        buildString {
            appendLine("# SBoB Resilience Coverage Report")
            appendLine()
            appendLine("- **schemaVersion:** `$schemaVersion`")
            appendLine("- **policyEligibility:** `$policyEligibility`")
            appendLine("- **jarName:** `$jarName`")
            appendLine("- **profileName:** `$profileName`")
            appendLine("- **canonicalContentSha256:** `$canonicalContentSha256`")
            appendLine("- **eventFileCount:** `$eventFileCount`")
            appendLine("- **truncated:** `$truncated`")
            appendLine()
            appendWitnessSection(this)
            appendThreadLeakSection(this)
            appendResourceSection(this)
            appendTransactionSection(this)
            appendConcurrencySection(this)
            appendRecommendationSection(this)
            appendBlindSpotsSection(this)
        }

    private fun appendWitnessSection(sb: StringBuilder) {
        sb.appendLine("## Witness Attribution Summary")
        sb.appendLine()
        sb.appendLine("| Kind | Count |")
        sb.appendLine("|---|---:|")
        sb.appendLine("| `SCOPED_WITNESS` | ${witnessSummary.scopedWitnessCount} |")
        sb.appendLine("| `SHARED_ASYNC_WITNESS` | ${witnessSummary.sharedAsyncWitnessCount} |")
        sb.appendLine("| `UNATTRIBUTED_AMBIENT` | ${witnessSummary.unattributedAmbientCount} |")
        sb.appendLine("| `JDK_IMPLICIT_PLUMBING` | ${witnessSummary.jdkImplicitPlumbingCount} |")
        sb.appendLine("| `OUT_OF_MODEL_ESCAPE` | ${witnessSummary.outOfModelEscapeCount} |")
        sb.appendLine()
    }

    private fun appendThreadLeakSection(sb: StringBuilder) {
        sb.appendLine("## Thread Leak Summary")
        sb.appendLine()
        sb.appendLine("- **platformThreadCheck:** `${threadLeakSummary.platformThreadCheck.name}`")
        sb.appendLine("- **nativeThreadCheck:** `${threadLeakSummary.nativeThreadCheck.name}`")
        if (threadLeakSummary.leakedThreadNames.isNotEmpty()) {
            sb.appendLine("- **leakedThreadNames:** ${threadLeakSummary.leakedThreadNames.joinToString(", ") { "`$it`" }}")
        }
        sb.appendLine()
    }

    private fun appendResourceSection(sb: StringBuilder) {
        sb.appendLine("## Resources (${resources.size})")
        sb.appendLine()
        if (resources.isEmpty()) {
            sb.appendLine("(none)")
            sb.appendLine()
            return
        }
        sb.appendLine("| Site ID | Caller | Callee | State | Fault Errnos | Happy Path Only |")
        sb.appendLine("|---|---|---|---|---|---|")
        for (res in resources) {
            val errnos = if (res.observedFaultErrnos.isEmpty()) "-" else res.observedFaultErrnos.sorted().joinToString(",")
            sb.appendLine(
                "| `${res.siteId}` | `${res.callerMethod}` | `${res.calleeMethod}` | `${res.state.name}` | `$errnos` | `${res.cleanOnHappyPathOnly}` |",
            )
        }
        sb.appendLine()
    }

    private fun appendTransactionSection(sb: StringBuilder) {
        sb.appendLine("## Transactions (${transactions.size})")
        sb.appendLine()
        if (transactions.isEmpty()) {
            sb.appendLine("(none)")
            sb.appendLine()
            return
        }
        sb.appendLine("| Site ID | Method | Kind | State | Fault Errnos | Violations |")
        sb.appendLine("|---|---|---|---|---|---|")
        for (tx in transactions) {
            val errnos = if (tx.observedFaultErrnos.isEmpty()) "-" else tx.observedFaultErrnos.sorted().joinToString(",")
            val violations = if (tx.violationRules.isEmpty()) "-" else tx.violationRules.sorted().joinToString(",")
            sb.appendLine(
                "| `${tx.siteId}` | `${tx.method}` | `${tx.kind.name}` | `${tx.state.name}` | `$errnos` | `$violations` |",
            )
        }
        sb.appendLine()
    }

    private fun appendConcurrencySection(sb: StringBuilder) {
        sb.appendLine("## Concurrency Sites (${concurrency.size})")
        sb.appendLine()
        if (concurrency.isEmpty()) {
            sb.appendLine("(none)")
            sb.appendLine()
            return
        }
        sb.appendLine("| Site ID | Caller | Callee | Kind | State |")
        sb.appendLine("|---|---|---|---|---|")
        for (site in concurrency) {
            sb.appendLine(
                "| `${site.siteId}` | `${site.callerMethod}` | `${site.calleeMethod}` | `${site.kind.name}` | `${site.state.name}` |",
            )
        }
        sb.appendLine()
    }

    private fun appendRecommendationSection(sb: StringBuilder) {
        sb.appendLine("## Recommendations (${recommendations.size})")
        sb.appendLine()
        if (recommendations.isEmpty()) {
            sb.appendLine("(none)")
            sb.appendLine()
            return
        }
        sb.appendLine("| Priority | Domain | Site ID | Summary |")
        sb.appendLine("|---:|---|---|---|")
        for (rec in recommendations) {
            sb.appendLine("| ${rec.priorityRank} | `${rec.domain.name}` | `${rec.siteId}` | ${rec.summary} |")
        }
        sb.appendLine()
    }

    private fun appendBlindSpotsSection(sb: StringBuilder) {
        sb.appendLine("## Blind Spots")
        sb.appendLine()
        if (blindSpots.isEmpty()) {
            sb.appendLine("(none)")
            return
        }
        for (spot in blindSpots) {
            sb.appendLine("- $spot")
        }
    }

    public companion object {
        public const val CURRENT_SCHEMA_VERSION: Int = 1

        private val PRETTY_JSON: Json =
            Json {
                prettyPrint = true
                encodeDefaults = true
                ignoreUnknownKeys = false
            }

        /** Decodes a [ResilienceCoverageReport] from JSON, failing closed on unknown keys or `policyEligibility=true`. */
        public fun fromJson(json: String): ResilienceCoverageReport = PRETTY_JSON.decodeFromString(serializer(), json)
    }
}
