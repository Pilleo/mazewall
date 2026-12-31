package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.ScopeSuitabilityFormatter
import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.JsonObject

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

/** Plain-English suitability verdict for isolating a method with `@SbobScope`. */
public enum class ScopeSuitabilityVerdict {
    GOOD_CANDIDATE,
    BETTER_AS_PORTAL_PROCESS,
    ALLOWED_VIA_WAIVER,
    LOW_VALUE_SCOPE,
    DO_NOT_USE_SBOB_SCOPE,
}

/** Severity level of a single scope-suitability finding. */
public enum class ScopeFindingSeverity {
    ERROR,
    WAIVED,
    WARNING,
    INFO,
}

/** Machine-readable category of a scope-suitability finding. */
public enum class ScopeFindingKind {
    SCOPE_ASYNC_ESCAPE,
    SCOPE_LIVE_HANDLE_OR_POOL,
    CALLER_THREAD_LOCAL_READ,
    SHARED_HEAP_NATIVE_CODE,
    CALLED_IN_LOOP,
    NO_EXTRA_OS_RESTRICTION,
    UNREACHED_METHOD,
}

/** Single compatibility check, warning, waiver record, or note for a target method. */
public data class ScopeFinding(
    public val kind: ScopeFindingKind,
    public val severity: ScopeFindingSeverity,
    public val summary: String,
    public val detail: String,
    public val witnesses: List<String> = emptyList(),
    public val waivedById: String? = null,
)

/** Verified single-call cleanup suggestion whose removal drops one OS permission. */
public data class ScopeCleanupTip(
    public val effect: JvmEffect,
    public val effectDescription: String,
    public val callerMethod: String,
    public val sourceLocation: String,
    public val calleeMethod: String,
    public val yieldsZeroOsAccess: Boolean,
    public val message: String,
)

/** Full scope-suitability assessment for a single target or `@SbobScope` method. */
public data class ScopeTargetAssessment(
    public val methodSignature: String,
    public val displaySignature: String,
    public val isExplicitScope: Boolean,
    public val scopeId: String? = null,
    public val isReachable: Boolean = true,
    public val verdict: ScopeSuitabilityVerdict,
    public val verdictHeadline: String,
    public val allowedEffects: List<JvmEffect>,
    public val blockedEffectsVsSteadyState: List<JvmEffect>,
    public val cleanupTips: List<ScopeCleanupTip> = emptyList(),
    public val findings: List<ScopeFinding> = emptyList(),
    public val appliedWaiverIds: List<String> = emptyList(),
) {
    /** True when at least one unwaived blocking error would fail a build on `@SbobScope`. */
    public val hasBlockingError: Boolean
        get() = findings.any { it.severity == ScopeFindingSeverity.ERROR }

    /** Appends a plain-English human-readable block for this assessment. */
    public fun appendText(sb: StringBuilder) {
        ScopeSuitabilityFormatter.appendAssessment(sb, this)
    }

    /** Encodes this assessment as deterministic JSON without reflection. */
    public fun toJsonObject(): JsonObject = ScopeSuitabilityFormatter.toJsonObject(this)
}
