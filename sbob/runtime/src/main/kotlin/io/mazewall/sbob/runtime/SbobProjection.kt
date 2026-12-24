package io.mazewall.sbob.runtime

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled

// @ref: docs/architecture/proposal-sbob-spec-interop.md

/** Outcome of projecting a single SBOB v0.4.0 document element into a kernel [Policy]. */
public enum class SbobProjectionDisposition {
    APPLIED,
    WIDENED,
    NOT_ENFORCED,
    IGNORED,
}

/** Semantic category of an entry in an [SbobFidelityReport]. */
public enum class SbobProjectionCategory {
    GOVERNANCE,
    SECTION_ABSENT,
    SYSCALL,
    JVM_FLOOR,
    OPEN_PATH,
    EXEC_PATH,
    TCP_PORT,
    NETWORK_UNENFORCED,
    EXEC_CONSTRAINT,
    OPEN_CONSTRAINT,
    SUBTRACT_UNENFORCED,
    CAPABILITY,
    ENDPOINT,
    SECCOMP_PROFILE,
    RULE_POLICY,
    LANDLOCK_ABI,
}

/** Individual fidelity finding describing how an SBOB element was projected or widened. */
public data class SbobFidelityEntry(
    public val category: SbobProjectionCategory,
    public val disposition: SbobProjectionDisposition,
    public val source: String,
    public val detail: String,
)

/** Structured fidelity report accompanying a best-effort SBOB v0.4.0 [SbobProjection]. */
public data class SbobFidelityReport(
    public val entries: List<SbobFidelityEntry>,
    public val requiresLandlockNetAbi4: Boolean,
    public val isGoverningDocument: Boolean,
) {
    public val hasWidenedGrants: Boolean
        get() = entries.any { it.disposition == SbobProjectionDisposition.WIDENED }

    public val hasUnenforcedEntries: Boolean
        get() = entries.any { it.disposition == SbobProjectionDisposition.NOT_ENFORCED }
}

/** Result of projecting an SBOB v0.4.0 `RuntimeProfileDocument` into a `:enforcer` [Policy]. */
public data class SbobProjection(
    public val policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    public val report: SbobFidelityReport,
)
