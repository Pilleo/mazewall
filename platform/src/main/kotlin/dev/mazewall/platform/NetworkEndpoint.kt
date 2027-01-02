package dev.mazewall.platform

/** A `connect()` or equivalent network destination observed during profiling or tracing. */
public data class NetworkEndpoint(
    public val host: String,
    public val port: Int? = null,
) {
    override fun toString(): String =
        when {
            port == null -> host
            host.contains(':') -> "[$host]:$port"
            else -> "$host:$port"
        }
}
