package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.platform.MazewallException

/** The strength of evidence behind a containment diagnostic. */
public enum class ContainmentViolationEvidence {
    /** Mazewall observed the policy denial at its kernel-facing boundary. */
    OBSERVED_POLICY_DENIAL,

    /** A third-party exception resembled a permission failure but was not authenticated by Mazewall. */
    INFERRED_PERMISSION_FAILURE,

    /** The exception is structured but its origin was not recorded by this library version. */
    UNKNOWN,
}

/**
 * Exception thrown when a contained task violates the configured policy
 * (e.g., attempts to execute a blocked syscall).
 *
 * ### Structured taxonomy (issue-20260823-171958)
 * When mazewall itself observes the kernel decision (supervisor verdicts, raw-syscall wrappers),
 * violations carry [errno] and [syscallNr] so consumers never need to parse messages.
 * [io.mazewall.enforcer.diagnostics.ContainmentViolationDetector] matches this type structurally
 * FIRST; locale-sensitive message regexes are only a fallback for third-party exceptions that
 * cross the boundary from JDK/library internals, where no structured signal exists.
 *
 * @param message human-readable description of the violation.
 * @param cause underlying exception that triggered or accompanied the violation, if any.
 * @property errno kernel errno of the denied decision, when known (see `NativeConstants`).
 * @property syscallNr syscall number whose execution was denied, when known.
 * @property evidence whether Mazewall observed the denial or only has incomplete provenance.
 */
public class ContainmentViolationException(
    message: String,
    cause: Throwable? = null,
    public val errno: Int? = null,
    public val syscallNr: Int? = null,
    public val evidence: ContainmentViolationEvidence = ContainmentViolationEvidence.UNKNOWN,
) : MazewallException(message, cause)
