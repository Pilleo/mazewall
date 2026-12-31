package dev.mazewall.portal

import dev.mazewall.platform.MazewallException

/** Base unchecked failure for service-isolation configuration and lifecycle errors. */
public open class PortalIsolationException(
    message: String,
    cause: Throwable? = null,
) : MazewallException(message, cause)

public class PortalServiceNotFoundException(
    contractName: String,
    id: PortalServiceId? = null,
) : PortalIsolationException(
        if (id == null) {
            "no portal service manifest binds contract $contractName"
        } else {
            "no portal service manifest binds contract $contractName with ID ${id.value}"
        },
    )

public class PortalServiceAmbiguousException(
    contractName: String,
    candidates: List<String>,
) : PortalIsolationException(
        "portal contract $contractName has multiple bindings: ${candidates.joinToString()}; select a PortalServiceId explicitly",
    )

public class PortalWorkerArtifactUnavailableException(
    serviceId: PortalServiceId,
    artifact: String,
    cause: Throwable? = null,
) : PortalIsolationException("portal service ${serviceId.value} worker artifact is unavailable: $artifact", cause)

public class PortalWorkerStartupException : PortalIsolationException {
    public constructor(
        serviceId: PortalServiceId,
        cause: Throwable,
    ) : super(
            cause.message?.takeIf(String::isNotBlank)?.let { "portal service ${serviceId.value} worker failed to start: $it" }
                ?: "portal service ${serviceId.value} worker failed to start",
            cause,
        )

    internal constructor(
        detail: dev.mazewall.portal.internal.DirectStartupFailure,
    ) : super(detail.message, detail.cause)
}

public class PortalRuntimeClosedException : PortalIsolationException("portal runtime is closed")

public class PortalStateLostException : PortalIsolationException {
    public val isolationGroup: String
    public val workerEpoch: Int?

    public constructor(group: String) : this(
        group = group,
        reason = "portal isolation group $group lost state after an invocation with unknown completion",
        workerEpoch = null,
        cause = null,
    )

    public constructor(
        group: String,
        reason: String,
    ) : this(group = group, reason = reason, workerEpoch = null, cause = null)

    public constructor(
        group: String,
        reason: String,
        workerEpoch: Int?,
        cause: Throwable?,
    ) : super(reason, cause) {
        this.isolationGroup = group
        this.workerEpoch = workerEpoch
    }
}
