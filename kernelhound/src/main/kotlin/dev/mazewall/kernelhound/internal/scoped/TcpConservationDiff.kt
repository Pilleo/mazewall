@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.kernelhound.api.CallAttribution
import dev.mazewall.kernelhound.api.IoUringActivityKind
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.SocketIdentity
import dev.mazewall.profiler.api.NetworkEndpoint
import java.net.Inet4Address
import java.net.InetAddress
import java.util.Locale

internal data class TcpEndpoint(
    val host: String,
    val port: Int,
) {
    val isLoopback: Boolean
        get() = isLoopbackHost(host)
}

/**
 * Zero-DNS canonicalization of numeric IP literals (including bracketed/zone-ID IPv6 and
 * IPv4-mapped IPv6 `::ffff:a.b.c.d`) using JDK `InetAddress.ofLiteral`.
 */
internal fun normalizeIpHost(host: String): String {
    val trimmed = host
        .trim()
        .removePrefix("[")
        .removeSuffix("]")
        .substringBefore('%')
    val literal = tryParseIpLiteral(trimmed)
    val address = literal?.hostAddress ?: return trimmed.lowercase(Locale.ROOT)
    return if (literal !is Inet4Address && address == EXPANDED_IPV6_LOOPBACK) "::1" else address
}

internal fun isLoopbackHost(host: String): Boolean {
    val normalized = normalizeIpHost(host)
    if (normalized == "localhost") return true
    val literal = tryParseIpLiteral(normalized)
    return literal?.isLoopbackAddress == true
}

internal fun hostsMatch(
    a: String,
    b: String,
): Boolean =
    (isLoopbackHost(a) && isLoopbackHost(b)) ||
        normalizeIpHost(a).equals(normalizeIpHost(b), ignoreCase = true)

private fun tryParseIpLiteral(value: String): InetAddress? =
    try {
        InetAddress.ofLiteral(value)
    } catch (_: IllegalArgumentException) {
        null
    }

private const val EXPANDED_IPV6_LOOPBACK = "0:0:0:0:0:0:0:1"

internal data class TcpSocketRecord(
    val fd: Int,
    val key: SocketIdentity,
    val state: Int,
    val local: TcpEndpoint?,
    val remote: TcpEndpoint,
    val logicalBytes: Long,
)

internal data class TcpSnapshot(
    val sockets: Map<SocketIdentity, TcpSocketRecord>,
    val listeningEndpoints: Set<TcpEndpoint>,
    val preExistingIoUringFds: Set<Int>,
)

internal data class TcpConservationDelta(
    val transfers: List<SbobEffect.TcpTransfer>,
    val vanished: List<SbobEffect.VanishedSocket>,
    val ioUringActivities: List<SbobEffect.IoUringActivity>,
)

private data class NormalizedFourTuple(
    val localHost: String,
    val localPort: Int,
    val remoteHost: String,
    val remotePort: Int,
)

private const val IPV4_WILDCARD = "0.0.0.0"
private const val IPV6_WILDCARD = "0:0:0:0:0:0:0:0"

/** Pure diff function computing retransmission-safe TCP conservation deltas between two snapshots. */
internal object TcpConservationDiff {
    /** Exact formula: `max(0, tcpi_bytes_sent - tcpi_bytes_retrans) + toUnsignedLong(tcpi_notsent_bytes)`. */
    fun logicalBytes(
        bytesSent: Long,
        bytesRetrans: Long,
        notsentBytesUnsignedInt: Int,
    ): Long = (bytesSent - bytesRetrans).coerceAtLeast(0L) + Integer.toUnsignedLong(notsentBytesUnsignedInt)

    /**
     * Identifies loopback sockets accepted by an in-JVM listener whose peer endpoint also belongs
     * to a distinct socket owned by the current JVM in [snapshot].
     *
     * Bare `local.port in listeningPorts` is unsafe because an outbound client can bind its source
     * port to an in-JVM listening port (or collide across dual listeners) and hide external traffic.
     */
    fun findInJvmLoopbackServerSockets(snapshot: TcpSnapshot): Set<SocketIdentity> {
        if (snapshot.listeningEndpoints.isEmpty()) return emptySet()
        val byTuple = indexLoopbackTuples(snapshot.sockets)
        return snapshot.sockets
            .asSequence()
            .filter { (key, rec) -> isVerifiedLoopbackServerSocket(key, rec, snapshot.listeningEndpoints, byTuple) }
            .map { (key, _) -> key }
            .toSet()
    }

    private fun indexLoopbackTuples(sockets: Map<SocketIdentity, TcpSocketRecord>): Map<NormalizedFourTuple, List<SocketIdentity>> {
        val byTuple = HashMap<NormalizedFourTuple, MutableList<SocketIdentity>>()
        for ((key, rec) in sockets) {
            val local = rec.local
            if (local != null && local.isLoopback && rec.remote.isLoopback) {
                val tuple = normalizedTuple(local, rec.remote)
                byTuple.getOrPut(tuple) { ArrayList(1) } += key
            }
        }
        return byTuple
    }

    private fun isVerifiedLoopbackServerSocket(
        key: SocketIdentity,
        rec: TcpSocketRecord,
        listeningEndpoints: Set<TcpEndpoint>,
        byTuple: Map<NormalizedFourTuple, List<SocketIdentity>>,
    ): Boolean {
        val local = rec.local
        return local != null &&
            local.isLoopback &&
            rec.remote.isLoopback &&
            matchesListeningEndpoint(local, listeningEndpoints) &&
            !matchesListeningEndpoint(rec.remote, listeningEndpoints) &&
            byTuple[normalizedTuple(rec.remote, local)]?.any { it != key } == true
    }

    private fun normalizedTuple(
        local: TcpEndpoint,
        remote: TcpEndpoint,
    ): NormalizedFourTuple =
        NormalizedFourTuple(
            localHost = normalizeIpHost(local.host),
            localPort = local.port,
            remoteHost = normalizeIpHost(remote.host),
            remotePort = remote.port,
        )

    fun diff(
        before: TcpSnapshot,
        after: TcpSnapshot,
        excludedSocketKeys: Set<SocketIdentity>,
        excludedEndpoints: Set<NetworkEndpoint>,
        excludeInJvmListeningSockets: Boolean,
        excludedLocalPorts: Set<Int> = emptySet(),
        excludedRemotePorts: Set<Int> = emptySet(),
    ): TcpConservationDelta {
        val inJvmServerBefore = if (excludeInJvmListeningSockets) findInJvmLoopbackServerSockets(before) else emptySet()
        val inJvmServerAfter = if (excludeInJvmListeningSockets) findInJvmLoopbackServerSockets(after) else emptySet()
        val transfers =
            collectTransfers(
                before = before,
                after = after,
                excludedInJvm = inJvmServerBefore + inJvmServerAfter,
                excludedSocketKeys = excludedSocketKeys,
                excludedEndpoints = excludedEndpoints,
                excludedLocalPorts = excludedLocalPorts,
                excludedRemotePorts = excludedRemotePorts,
            )
        val vanished =
            collectVanished(
                before = before,
                after = after,
                excludedInJvm = inJvmServerBefore,
                excludedSocketKeys = excludedSocketKeys,
                excludedEndpoints = excludedEndpoints,
                excludedLocalPorts = excludedLocalPorts,
                excludedRemotePorts = excludedRemotePorts,
            )
        val uring =
            (before.preExistingIoUringFds + after.preExistingIoUringFds)
                .sorted()
                .map { SbobEffect.IoUringActivity(fd = it, kind = IoUringActivityKind.PRE_EXISTING_FD) }
        return TcpConservationDelta(transfers, vanished, uring)
    }

    private fun collectTransfers(
        before: TcpSnapshot,
        after: TcpSnapshot,
        excludedInJvm: Set<SocketIdentity>,
        excludedSocketKeys: Set<SocketIdentity>,
        excludedEndpoints: Set<NetworkEndpoint>,
        excludedLocalPorts: Set<Int>,
        excludedRemotePorts: Set<Int>,
    ): List<SbobEffect.TcpTransfer> =
        after.sockets.entries.mapNotNull { (key, afterRec) ->
            val excluded = key in excludedInJvm || shouldExclude(key, afterRec, excludedSocketKeys, excludedEndpoints, excludedLocalPorts, excludedRemotePorts)
            if (excluded) return@mapNotNull null
            val beforeRec = before.sockets[key]
            val delta = if (beforeRec == null) afterRec.logicalBytes else afterRec.logicalBytes - beforeRec.logicalBytes
            if (delta > 0L) {
                SbobEffect.TcpTransfer(
                    remoteHost = afterRec.remote.host,
                    remotePort = afterRec.remote.port,
                    bytesDelta = delta,
                    socketKey = key,
                    attribution = CallAttribution.NativeOrUnmatched,
                )
            } else {
                null
            }
        }

    private fun collectVanished(
        before: TcpSnapshot,
        after: TcpSnapshot,
        excludedInJvm: Set<SocketIdentity>,
        excludedSocketKeys: Set<SocketIdentity>,
        excludedEndpoints: Set<NetworkEndpoint>,
        excludedLocalPorts: Set<Int>,
        excludedRemotePorts: Set<Int>,
    ): List<SbobEffect.VanishedSocket> =
        before.sockets.entries.mapNotNull { (key, beforeRec) ->
            val excluded =
                key in excludedInJvm ||
                    key in after.sockets ||
                    shouldExclude(key, beforeRec, excludedSocketKeys, excludedEndpoints, excludedLocalPorts, excludedRemotePorts)
            if (excluded) null else SbobEffect.VanishedSocket(beforeRec.remote.host, beforeRec.remote.port, key)
        }

    private fun matchesListeningEndpoint(
        target: TcpEndpoint,
        listeningEndpoints: Set<TcpEndpoint>,
    ): Boolean {
        val targetHost = normalizeIpHost(target.host)
        val targetIsV4 = tryParseIpLiteral(targetHost) is Inet4Address
        return listeningEndpoints.any { ep ->
            if (ep.port != target.port) return@any false
            val epHost = normalizeIpHost(ep.host)
            epHost == targetHost ||
                epHost == IPV6_WILDCARD ||
                (epHost == IPV4_WILDCARD && targetIsV4)
        }
    }

    private fun shouldExclude(
        key: SocketIdentity,
        record: TcpSocketRecord,
        excludedSocketKeys: Set<SocketIdentity>,
        excludedEndpoints: Set<NetworkEndpoint>,
        excludedLocalPorts: Set<Int>,
        excludedRemotePorts: Set<Int>,
    ): Boolean {
        val local = record.local
        val localPortExcluded = local != null && local.port in excludedLocalPorts
        val remotePortExcluded = record.remote.isLoopback && record.remote.port in excludedRemotePorts
        return key in excludedSocketKeys ||
            localPortExcluded ||
            remotePortExcluded ||
            matchesEndpoint(record.remote, excludedEndpoints)
    }

    private fun matchesEndpoint(
        target: TcpEndpoint,
        excluded: Set<NetworkEndpoint>,
    ): Boolean =
        excluded.any { ep ->
            (ep.port == null || ep.port == target.port) && hostsMatch(ep.host, target.host)
        }
}
