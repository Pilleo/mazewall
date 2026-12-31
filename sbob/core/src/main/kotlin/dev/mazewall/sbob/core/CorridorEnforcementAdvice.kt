package dev.mazewall.sbob.core

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/architecture/security-model.md

/**
 * Advisory enforcement backend recommendation emitted for a primary [SinkSite] during reconciliation.
 *
 * Strictly non-governing (`policyEligibility = false`): operators must review target values and
 * satisfy every attached [EnforcementPrecondition] before enabling any enforcement backend.
 */
public enum class EnforcementTargetRecommendation {
    /** Read-only NIO open corridor on a synchronous platform thread eligible for Mode B (`FrozenStackScoping.Live`). */
    MODE_B_LIVE_CANDIDATE,

    /** Requires separate OS-process isolation via `:portals:*` (native/FFM, async, legacy IO, AI tool, write/net/exec). */
    PORTAL_ISOLATION_REQUIRED,

    /** Best enforced by process-wide Tier 1 Landlock/Seccomp (startup-only, library boundary, or stat/metadata sink). */
    TIER1_LANDLOCK_ONLY,

    /** Steady-state primary sink site with zero observed runtime witnesses; exercise or review before locking down. */
    UNEXERCISED_STEADY_STATE,

    /** Startup-only (`PHASE_A_STARTUP_ONLY`) primary sink site with zero observed runtime witnesses. */
    STARTUP_ONLY_UNEXERCISED,
}

/** Mandatory security precondition that must hold before adopting a [CorridorEnforcementAdvice] target. */
public enum class EnforcementPrecondition {
    /** Process-wide Tier 1 Landlock must deny the target secret root so sibling threads cannot bypass Mode B. */
    TIER1_DENY_TARGET_ROOT,

    /** Sealed bytecode (`:sbob:agent`) with no untrusted JNI/FFM/`Unsafe` native memory writes in the same JVM. */
    CLOSED_BYTECODE_NO_NATIVE_ACE,

    /** Dynamic/unresolved target hole must be human-reviewed or config-pinned before enforcement. */
    MANUAL_TARGET_REVIEW_REQUIRED,

    /** Corridor must execute synchronously on a platform thread (never a virtual thread per ADR-003). */
    PLATFORM_THREAD_REQUIRED,

    /** Helper root must be strictly read-only (`openat2` with `RESOLVE_BENEATH`). */
    READ_ONLY_HELPER_ROOT_REQUIRED,

    /** In-process stacktrace scoping is insufficient; isolate behind a `:portals:*` OS-process boundary. */
    SEPARATE_PROCESS_BOUNDARY_REQUIRED,

    /** Out-of-model runtime escape(s) were observed in this reconciliation run and must be resolved first. */
    RESOLVE_OUT_OF_MODEL_ESCAPES_FIRST,
}

/** Per-site advisory enforcement-target recommendation attached to [SinkSiteReconciliationReport]. */
public data class CorridorEnforcementAdvice(
    public val siteId: String,
    public val callerMethod: String,
    public val sinkCallee: String,
    public val phase: SinkReachabilityWindow,
    public val target: EnforcementTargetRecommendation,
    public val preconditions: Set<EnforcementPrecondition>,
    public val rationale: String,
    public val observedValues: List<String> = emptyList(),
    public val staticLiteralHint: String? = null,
    public val scopedRootIds: List<String> = emptyList(),
    public val candidateCorridorChain: List<String> = emptyList(),
)
