package dev.mazewall.platform.socket

import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.lifecycle.MazewallInternal

/** Collector evidence for a decoded `connect(2)`/`bind(2)` destination. */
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
