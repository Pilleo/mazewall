// @ref: docs/architecture/proposal-sbob-spec-interop.md

package dev.mazewall.profiler.compiler

import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.sbob.schema.RuntimeProfileDocument.NetworkNeighbor
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Port
import dev.mazewall.sbob.schema.Sha256
import java.net.InetAddress
import java.util.Locale

/**
 * Classifies observed egress endpoints, normalizes IPv4/IPv6/DNS peers,
 * resolves transport protocols, and projects them onto SBOB v0.4.0 [NetworkNeighbor] entries.
 */
internal object EgressPeerProjector {
    private const val PEER_ID_HEX_LEN: Int = 16
    private const val IPV6_MIN_COLONS: Int = 2

    internal fun buildEgress(
        connects: Set<NetworkEndpoint>,
        connectProtocols: Map<NetworkEndpoint, Set<ObservedTransportProtocol>>,
    ): List<NetworkNeighbor> {
        val grouped = linkedMapOf<PeerKey, MutableSet<PortEntry>>()
        for (endpoint in connects) {
            val parsed = classifyPeer(endpoint) ?: continue
            val protocols = resolveEndpointProtocols(parsed.prefixProtocol, connectProtocols[endpoint].orEmpty())
            val ports = grouped.getOrPut(parsed.peer) { LinkedHashSet() }
            recordEndpointPorts(ports, endpoint.port, protocols)
        }
        return grouped.entries
            .sortedWith(compareBy({ !it.key.isIp }, { it.key.host }))
            .map { (peer, portEntries) ->
                val sortedPorts = portEntries.sortedWith(compareBy<PortEntry>({ it.port }, { it.protocol?.name.orEmpty() }))
                NetworkNeighbor(
                    identifier = peerIdentifier(peer),
                    type = "external",
                    dnsNames = if (peer.isIp) emptyList() else listOf(peer.host),
                    ipAddresses = if (peer.isIp) listOf(peer.host) else emptyList(),
                    ports = sortedPorts.map(::toSchemaPort),
                )
            }
    }

    private fun recordEndpointPorts(
        ports: MutableSet<PortEntry>,
        portNum: Int?,
        protocols: Set<ObservedTransportProtocol>,
    ) {
        if (portNum == null) return
        if (protocols.isEmpty()) {
            ports.add(PortEntry(portNum, null))
        } else {
            for (proto in protocols) {
                ports.add(PortEntry(portNum, proto))
            }
        }
    }

    private fun resolveEndpointProtocols(
        prefixProtocol: PrefixProtocol?,
        observed: Set<ObservedTransportProtocol>,
    ): Set<ObservedTransportProtocol> =
        when (prefixProtocol) {
            is PrefixProtocol.Known -> observed + prefixProtocol.protocol
            PrefixProtocol.Raw -> emptySet()
            null -> observed
        }

    private fun toSchemaPort(entry: PortEntry): Port {
        val proto = entry.protocol
        return if (proto == null) {
            Port(port = entry.port)
        } else {
            Port(name = "${proto.name}-${entry.port}", protocol = proto.name, port = entry.port)
        }
    }

    private fun classifyPeer(endpoint: NetworkEndpoint): ClassifiedPeer? {
        val raw = endpoint.host.trim()
        if (raw.isEmpty() || EndpointClassifier.isLocalHost(raw)) return null
        val (prefixProto, bareHost) = stripProtocolPrefix(raw)
        val unwrapped = unwrapBracketsAndZone(bareHost)
        val peer = parsePeerKey(unwrapped)
        return peer?.let { ClassifiedPeer(it, prefixProto) }
    }

    private fun parsePeerKey(unwrapped: String): PeerKey? {
        if (unwrapped.isEmpty()) return null
        val ipLiteral = parseIpLiteral(unwrapped)
        return when {
            ipLiteral != null -> PeerKey(isIp = true, host = ipLiteral)
            !looksLikeMalformedIp(unwrapped) -> PeerKey(isIp = false, host = unwrapped.lowercase(Locale.ROOT))
            else -> null
        }
    }

    private fun stripProtocolPrefix(raw: String): Pair<PrefixProtocol?, String> {
        val (protocol, stripped) = EndpointClassifier.stripProtocolPrefix(raw)
        val mapped = when (protocol) {
            ExplicitTransportProtocol.UDP -> PrefixProtocol.Known(ObservedTransportProtocol.UDP)
            ExplicitTransportProtocol.SCTP -> PrefixProtocol.Known(ObservedTransportProtocol.SCTP)
            ExplicitTransportProtocol.RAW -> PrefixProtocol.Raw
            null -> null
        }
        return mapped to stripped
    }

    private fun unwrapBracketsAndZone(host: String): String {
        val unbracketed = if (host.startsWith("[") && host.endsWith("]") && host.length > 2) host.substring(1, host.length - 1) else host
        return unbracketed.substringBefore('%')
    }

    private fun parseIpLiteral(candidate: String): String? =
        try {
            InetAddress.ofLiteral(candidate).hostAddress
        } catch (_: IllegalArgumentException) {
            null
        }

    private fun looksLikeMalformedIp(candidate: String): Boolean = candidate.count { it == ':' } >= IPV6_MIN_COLONS || candidate.all { it.isDigit() || it == '.' }

    private fun peerIdentifier(peer: PeerKey): String {
        val kind = if (peer.isIp) "ip" else "dns"
        val hash = Sha256.hexUtf8("$kind:${peer.host}").take(PEER_ID_HEX_LEN)
        return "peer-$hash"
    }

    private data class PeerKey(
        val isIp: Boolean,
        val host: String,
    )

    private data class ClassifiedPeer(
        val peer: PeerKey,
        val prefixProtocol: PrefixProtocol?,
    )

    private sealed interface PrefixProtocol {
        data class Known(
            val protocol: ObservedTransportProtocol,
        ) : PrefixProtocol

        data object Raw : PrefixProtocol
    }

    private data class PortEntry(
        val port: Int,
        val protocol: ObservedTransportProtocol?,
    )
}
