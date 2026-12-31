package dev.mazewall.portal

import dev.mazewall.platform.MazewallException

/** Whether the broker can establish that a failed invocation reached a terminal outcome. */
public enum class PortalInvocationEvidence {
    NOT_STARTED,
    COMPLETED,
    UNKNOWN_COMPLETION,
}

/** Fail-closed RPC failure. The broker never falls back to in-process guest code. */
public open class PortalCallException(
    message: String,
    public val evidence: PortalInvocationEvidence,
    cause: Throwable?,
    workerCrash: PortalWorkerCrashReport?,
) : MazewallException(message, cause) {
    /** Binary- and source-compatible constructor preserving the original 3-argument signature and Kotlin default bridge. */
    public constructor(
        message: String,
        evidence: PortalInvocationEvidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
        cause: Throwable? = null,
    ) : this(message, evidence, cause, workerCrash = null)

    @Volatile
    private var attachedCrash: PortalWorkerCrashReport? = workerCrash

    @Volatile
    internal var isHostBudgetDenial: Boolean = false

    @Volatile
    internal var retryableNotStarted: Boolean = false

    public val workerCrash: PortalWorkerCrashReport? get() = attachedCrash

    internal fun attachWorkerCrash(report: PortalWorkerCrashReport) {
        if (attachedCrash == null) attachedCrash = report
    }
}

/** A worker completed the call by throwing an exception; it is not a transport or containment failure. */
public class PortalRemoteCallException(
    public val remoteType: String,
    public val remoteMessage: String,
    stackSummary: List<String>,
    public val declaredIndex: Int,
) : PortalCallException(
        formatRemoteMessage(remoteType, remoteMessage, stackSummary),
        PortalInvocationEvidence.COMPLETED,
    ) {
    /** Binary- and source-compatible constructor preserving the original 2-argument signature. */
    public constructor(
        remoteType: String,
        remoteMessage: String,
    ) : this(remoteType, remoteMessage, emptyList(), UNDECLARED_INDEX)

    /** Binary- and source-compatible constructor preserving the original 3-argument signature and Kotlin default bridge. */
    public constructor(
        remoteType: String,
        remoteMessage: String,
        stackSummary: List<String> = emptyList(),
    ) : this(remoteType, remoteMessage, stackSummary, UNDECLARED_INDEX)

    init {
        require(declaredIndex >= UNDECLARED_INDEX) {
            "declaredIndex must be >= $UNDECLARED_INDEX, got $declaredIndex"
        }
    }

    public val stackSummary: List<String> = java.util.List.copyOf(stackSummary)

    public companion object {
        public const val UNDECLARED_INDEX: Int = -1
    }
}

private fun formatRemoteMessage(
    remoteType: String,
    remoteMessage: String,
    stackSummary: List<String>,
): String =
    if (stackSummary.isEmpty()) {
        "portal worker threw $remoteType: $remoteMessage"
    } else {
        "portal worker threw $remoteType: $remoteMessage\n  at ${stackSummary.joinToString("\n  at ")}"
    }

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

/**
 * Raised when a portal invocation exceeds its monotonic deadline (either while awaiting
 * worker slot admission with [PortalInvocationEvidence.NOT_STARTED], or while awaiting
 * IPC/reply completion with [PortalInvocationEvidence.UNKNOWN_COMPLETION]).
 */
public class PortalTimeoutException
    @JvmOverloads
    constructor(
        message: String,
        evidence: PortalInvocationEvidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
        cause: Throwable? = null,
    ) : PortalCallException(message, evidence, cause)
