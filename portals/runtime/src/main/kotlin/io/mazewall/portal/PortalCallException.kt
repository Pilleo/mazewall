package io.mazewall.portal

import io.mazewall.platform.MazewallException

/** Whether the broker can establish that a failed invocation reached a terminal outcome. */
public enum class PortalInvocationEvidence {
    NOT_STARTED,
    COMPLETED,
    UNKNOWN_COMPLETION,
}

/** Fail-closed RPC failure. The broker never falls back to in-process guest code. */
public open class PortalCallException(
    message: String,
    public val evidence: PortalInvocationEvidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
    cause: Throwable? = null,
) : MazewallException(message, cause)

/** A worker completed the call by throwing an exception; it is not a transport or containment failure. */
public class PortalRemoteCallException(
    public val remoteType: String,
    public val remoteMessage: String,
) : PortalCallException(
        "portal worker threw $remoteType: $remoteMessage",
        PortalInvocationEvidence.COMPLETED,
    )

/**
 * A generated Portal request or reply violated canonical binary wire encoding,
 * left trailing payload bytes, or supplied an unexpected capability count.
 * Distinct from completed business exceptions ([PortalRemoteCallException])
 * and exceptions thrown by trusted host DTO constructors or worker service code.
 */
public class PortalMalformedPayloadException(
    message: String,
    public val context: String? = null,
    cause: Throwable? = null,
) : PortalCallException(
        if (context.isNullOrBlank()) message else "$context: $message",
        PortalInvocationEvidence.UNKNOWN_COMPLETION,
        cause,
    )
