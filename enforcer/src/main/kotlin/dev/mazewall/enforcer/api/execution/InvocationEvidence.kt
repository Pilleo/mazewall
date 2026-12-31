package dev.mazewall.enforcer.api.execution

import dev.mazewall.platform.MazewallException
import java.util.Objects

/** Library-observed failure in the current logical operation; not proof of all kernel activity. */
public class InvocationEvidence(
    public val domainGeneration: Long,
    public val observedFailure: Throwable?,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is InvocationEvidence &&
                    domainGeneration == other.domainGeneration &&
                    observedFailure == other.observedFailure
            )

    override fun hashCode(): Int = Objects.hash(domainGeneration, observedFailure)

    override fun toString(): String = "InvocationEvidence(domainGeneration=$domainGeneration, observedFailure=${observedFailure?.javaClass?.name ?: "none"})"

    public companion object {
        /** Read-only observed evidence for supported completion gates such as synchronous transactions. */
        @JvmStatic
        public fun current(): InvocationEvidence? = InProcessDomain.currentInvocationEvidence()
    }
}

/** An unsupported domain transition is rejected before the requested body can run. */
public class ExecutionTransitionException(
    message: String,
) : MazewallException(message)
