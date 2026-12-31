package dev.mazewall.profiler.compiler

import dev.mazewall.profiler.api.NetworkEndpoint

internal enum class ExplicitTransportProtocol(
    val prefix: String,
) {
    UDP("udp:"),
    SCTP("sctp:"),
    RAW("raw:"),
}

internal sealed interface ClassifiedEndpoint {
    data class UnixPath(
        val path: String,
    ) : ClassifiedEndpoint

    data class UnixAbstract(
        val name: String,
    ) : ClassifiedEndpoint

    data class Netlink(
        val target: String,
    ) : ClassifiedEndpoint

    data class Inet(
        val host: String,
        val port: Int?,
        val explicitProtocol: ExplicitTransportProtocol?,
    ) : ClassifiedEndpoint
}

/** Single source of truth for parsing and tagging transport/address-family prefixes on [NetworkEndpoint.host]. */
internal object EndpointClassifier {
    private const val UNIX_PREFIX = "unix:"
    private const val UNIX_ABSTRACT_PREFIX = "unix-abstract:"
    private const val NETLINK_PREFIX = "netlink:"

    fun isLocalHost(host: String): Boolean =
        host.startsWith(UNIX_PREFIX) ||
            host.startsWith(UNIX_ABSTRACT_PREFIX) ||
            host.startsWith(NETLINK_PREFIX)

    fun classify(endpoint: NetworkEndpoint): ClassifiedEndpoint {
        val host = endpoint.host
        return when {
            host.startsWith(UNIX_PREFIX) -> ClassifiedEndpoint.UnixPath(host.removePrefix(UNIX_PREFIX))
            host.startsWith(UNIX_ABSTRACT_PREFIX) -> ClassifiedEndpoint.UnixAbstract(host.removePrefix(UNIX_ABSTRACT_PREFIX))
            host.startsWith(NETLINK_PREFIX) -> ClassifiedEndpoint.Netlink(host.removePrefix(NETLINK_PREFIX))
            else -> {
                val (protocol, bareHost) = stripProtocolPrefix(host)
                ClassifiedEndpoint.Inet(bareHost, endpoint.port, protocol)
            }
        }
    }

    fun stripProtocolPrefix(raw: String): Pair<ExplicitTransportProtocol?, String> {
        val match = ExplicitTransportProtocol.entries.firstOrNull { raw.startsWith(it.prefix) }
        return if (match != null) match to raw.removePrefix(match.prefix) else null to raw
    }

    fun tag(
        endpoint: NetworkEndpoint,
        protocol: ExplicitTransportProtocol,
    ): NetworkEndpoint = if (isLocalHost(endpoint.host)) endpoint else NetworkEndpoint("${protocol.prefix}${endpoint.host}", endpoint.port)
}
