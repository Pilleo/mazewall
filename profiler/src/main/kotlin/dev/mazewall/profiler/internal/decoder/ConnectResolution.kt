package dev.mazewall.profiler.internal.decoder

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.profiler.api.NetworkEndpoint

/** Private collector evidence; unknown destinations never become a typed Connect observation. */
@MazewallInternal
public sealed interface ConnectResolution {
    @MazewallInternal
    public data object NotApplicable : ConnectResolution

    @MazewallInternal
    public data class Resolved(
        public val endpoint: NetworkEndpoint,
    ) : ConnectResolution

    @MazewallInternal
    public data class Failed(
        public val reason: Reason,
        public val detail: String,
    ) : ConnectResolution

    @MazewallInternal
    public enum class Reason { NOT_CAPTURED, INVALID_ARGUMENTS, TRUNCATED, UNSUPPORTED_FAMILY, MEMORY_READ_FAILED }
}

internal fun legacyConnectResolution(name: String): ConnectResolution {
    val upper = name.uppercase(java.util.Locale.ROOT)
    return if (upper == "CONNECT" || upper == "BIND") {
        ConnectResolution.Failed(ConnectResolution.Reason.NOT_CAPTURED, "$upper destination was not captured")
    } else {
        ConnectResolution.NotApplicable
    }
}
