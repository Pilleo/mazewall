package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled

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
public class SbobFidelityEntry(
    public val category: SbobProjectionCategory,
    public val disposition: SbobProjectionDisposition,
    public val source: String,
    public val detail: String,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is SbobFidelityEntry &&
                    category == other.category &&
                    disposition == other.disposition &&
                    source == other.source &&
                    detail == other.detail
            )

    override fun hashCode(): Int = java.util.Objects.hash(category, disposition, source, detail)

    override fun toString(): String = "SbobFidelityEntry(category=$category, disposition=$disposition, source=$source, detail=$detail)"
}

/** Structured fidelity report accompanying a best-effort SBOB v0.4.0 [SbobProjection]. */
public class SbobFidelityReport(
    public val entries: List<SbobFidelityEntry>,
    public val requiresLandlockNetAbi4: Boolean,
    public val isGoverningDocument: Boolean,
) {
    public val hasWidenedGrants: Boolean
        get() = entries.any { it.disposition == SbobProjectionDisposition.WIDENED }

    public val hasUnenforcedEntries: Boolean
        get() = entries.any { it.disposition == SbobProjectionDisposition.NOT_ENFORCED }

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is SbobFidelityReport &&
                    entries == other.entries &&
                    requiresLandlockNetAbi4 == other.requiresLandlockNetAbi4 &&
                    isGoverningDocument == other.isGoverningDocument
            )

    override fun hashCode(): Int = java.util.Objects.hash(entries, requiresLandlockNetAbi4, isGoverningDocument)

    override fun toString(): String =
        "SbobFidelityReport(entries=${entries.size}, requiresLandlockNetAbi4=$requiresLandlockNetAbi4, " +
            "isGoverningDocument=$isGoverningDocument)"
}

/** Result of projecting an SBOB v0.4.0 `RuntimeProfileDocument` into a `:enforcer` [Policy]. */
public class SbobProjection(
    public val policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    public val report: SbobFidelityReport,
) {
    override fun equals(other: Any?): Boolean = this === other || (other is SbobProjection && policy == other.policy && report == other.report)

    override fun hashCode(): Int = java.util.Objects.hash(policy, report)

    override fun toString(): String = "SbobProjection(policy=$policy, report=$report)"
}
