package dev.mazewall.enforcer.api.execution

/** Local owner state, not kernel attestation or authority to start an operation. */
public enum class ExecutionDiagnosticState { UNKNOWN, PREPARING, READY, DRAINING, CLOSED, FAILED }

/** Immutable identity already established by the execution owner. */
public sealed interface ExecutionGeneration {
    public enum class Kind { UNAVAILABLE, IN_PROCESS, PORTAL_INPUTS }

    public val kind: Kind

    public data object Unavailable : ExecutionGeneration {
        override val kind: Kind = Kind.UNAVAILABLE
    }

    public data class InProcess(
        public val generation: Long,
    ) : ExecutionGeneration {
        override val kind: Kind = Kind.IN_PROCESS
    }

    public data class PortalInputs(
        public val inputsSha256: String,
        public val manifestsSha256: String,
        public val runtimeSha256: String,
    ) : ExecutionGeneration {
        override val kind: Kind = Kind.PORTAL_INPUTS
    }
}

/**
 * Producer-observed counters can lag completion callbacks; they never establish retirement.
 * End includes known NotStarted handles. Rejection and completed-handle counts are not partitions.
 */
public class InvocationDiagnostics(
    public val admitted: Long = 0,
    public val rejected: Long = 0,
    public val cancellationRequests: Long = 0,
    public val delivered: Long = 0,
    public val ended: Long = 0,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is InvocationDiagnostics &&
                    admitted == other.admitted &&
                    rejected == other.rejected &&
                    cancellationRequests == other.cancellationRequests &&
                    delivered == other.delivered &&
                    ended == other.ended
            )

    override fun hashCode(): Int = java.util.Objects.hash(admitted, rejected, cancellationRequests, delivered, ended)

    override fun toString(): String =
        "InvocationDiagnostics(admitted=$admitted, rejected=$rejected, cancellationRequests=$cancellationRequests, " +
            "delivered=$delivered, ended=$ended)"
}

/** Passive immutable sample. Concurrent fields are observations, not a globally atomic event log. */
public class ExecutionDiagnostics(
    public val state: ExecutionDiagnosticState,
    public val generation: ExecutionGeneration,
    public val invocations: InvocationDiagnostics,
    public val liveWorkers: Int,
    public val unfinishedInvocations: Int,
    public val retirementComplete: Boolean,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is ExecutionDiagnostics &&
                    state == other.state &&
                    generation == other.generation &&
                    invocations == other.invocations &&
                    liveWorkers == other.liveWorkers &&
                    unfinishedInvocations == other.unfinishedInvocations &&
                    retirementComplete == other.retirementComplete
            )

    override fun hashCode(): Int = java.util.Objects.hash(state, generation, invocations, liveWorkers, unfinishedInvocations, retirementComplete)

    override fun toString(): String =
        "ExecutionDiagnostics(state=$state, generation=$generation, invocations=$invocations, " +
            "liveWorkers=$liveWorkers, unfinishedInvocations=$unfinishedInvocations, retirementComplete=$retirementComplete)"

    public companion object {
        @JvmField
        public val UNAVAILABLE: ExecutionDiagnostics = ExecutionDiagnostics(
            ExecutionDiagnosticState.UNKNOWN,
            ExecutionGeneration.Unavailable,
            InvocationDiagnostics(),
            0,
            0,
            false,
        )
    }
}

/** Explicit host-selected operation identity and its existing owner's read-only view. */
public interface ExecutionDiagnosticsSource {
    public fun operationId(): String

    public fun diagnostics(): ExecutionDiagnostics
}
