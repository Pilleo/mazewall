package dev.mazewall.sbob.core

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Closed set of per-process OS-boundary enforcement controls triaged from an [XrayReport]. */
public enum class EnforcementControl {
    NO_EXEC,
    NO_NETWORK,
    READ_ONLY_FS,
    NO_NATIVE_FFI,
}

/**
 * Ordered 7-tier fail-closed readiness scale for a single [EnforcementControl].
 * Higher [rank] values indicate strictly weaker static readiness.
 */
public enum class ControlReadinessTier(
    public val rank: Int,
) {
    /** Zero blockers and zero static caveats (static triage only, not runtime proof). */
    STATICALLY_CLEAN(0),

    /** No direct/shaded/library/opaque blockers, but static analysis caveats remain. */
    CANDIDATE_WITH_STATIC_CAVEATS(1),

    /** Unverified native code boundary (JNI/FFM/native library or native agent) obscures this control. */
    OPAQUE_NATIVE_UNVERIFIED(2),

    /** Blocked solely by one or more identified third-party libraries. */
    LIBRARY_ONLY_BLOCKED(3),

    /** Blocked by a shaded, multi-POM, or unidentified non-app artifact. */
    SHADED_OR_UNATTRIBUTED_BLOCKED(4),

    /** Blocked directly by application code or container/JVM posture. */
    APP_OR_POSTURE_BLOCKED(5),

    /** Scan is incomplete or contains unresolved required JVM artifacts/classfiles. */
    INCOMPLETE_SCAN(6),
}

/** Fail-closed enforcement readiness verdict for one [EnforcementControl]. */
public data class ControlReadinessStatus(
    public val control: EnforcementControl,
    public val tier: ControlReadinessTier,
    public val blockingArtifacts: List<String> = emptyList(),
    public val clinitBlockerCount: Int = 0,
    public val nonClinitBlockerCount: Int = 0,
    public val caveats: List<String> = emptyList(),
    public val rationale: String,
    public val appReachableBlockingArtifacts: List<String> = emptyList(),
    public val jarOnlyBlockingArtifacts: List<String> = emptyList(),
) {
    /** Binary-compatible 7-argument constructor omitting reachability breakdown lists. */
    public constructor(
        control: EnforcementControl,
        tier: ControlReadinessTier,
        blockingArtifacts: List<String>,
        clinitBlockerCount: Int,
        nonClinitBlockerCount: Int,
        caveats: List<String>,
        rationale: String,
    ) : this(
        control = control,
        tier = tier,
        blockingArtifacts = blockingArtifacts,
        clinitBlockerCount = clinitBlockerCount,
        nonClinitBlockerCount = nonClinitBlockerCount,
        caveats = caveats,
        rationale = rationale,
        appReachableBlockingArtifacts = emptyList(),
        jarOnlyBlockingArtifacts = emptyList(),
    )
}

/** Derived per-process enforcement readiness summary across all [EnforcementControl] values. */
public data class XrayEnforcementReadiness(
    public val controls: List<ControlReadinessStatus>,
    public val runsAsRootAdvisory: Boolean? = null,
) {
    /** Returns the readiness status for [control]. */
    public fun statusFor(control: EnforcementControl): ControlReadinessStatus =
        controls.firstOrNull { it.control == control }
            ?: throw dev.mazewall.sbob.schema.SbobFailureException(
                dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_INPUT,
                "Missing enforcement readiness status for control '${control.name}'",
            )
}
