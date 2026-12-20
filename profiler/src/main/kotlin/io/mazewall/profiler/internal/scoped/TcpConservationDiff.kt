@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.scoped

import io.mazewall.profiler.api.CallAttribution
import io.mazewall.profiler.api.IoUringActivityKind
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.SocketIdentity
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
    return when {
        literal == null -> trimmed.lowercase(Locale.ROOT)
        literal is Inet4Address -> literal.hostAddress
        literal.hostAddress == EXPANDED_IPV6_LOOPBACK -> "::1"
        else -> literal.hostAddress
    }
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
    val listeningPorts: Set<Int>,
    val preExistingIoUringFds: Set<Int>,
)

internal data class TcpConservationDelta(
    val transfers: List<SbobEffect.TcpTransfer>,
    val vanished: List<SbobEffect.VanishedSocket>,
    val ioUringActivities: List<SbobEffect.IoUringActivity>,
)

/** Pure diff function computing retransmission-safe TCP conservation deltas between two snapshots. */
internal object TcpConservationDiff {
    /** Exact formula: `max(0, tcpi_bytes_sent - tcpi_bytes_retrans) + toUnsignedLong(tcpi_notsent_bytes)`. */
    fun logicalBytes(
        bytesSent: Long,
        bytesRetrans: Long,
        notsentBytesUnsignedInt: Int,
    ): Long = (bytesSent - bytesRetrans).coerceAtLeast(0L) + Integer.toUnsignedLong(notsentBytesUnsignedInt)

    fun diff(
        before: TcpSnapshot,
        after: TcpSnapshot,
        excludedSocketKeys: Set<SocketIdentity>,
        excludedEndpoints: Set<NetworkEndpoint>,
        excludeInJvmListeningSockets: Boolean,
        excludedLocalPorts: Set<Int> = emptySet(),
        excludedRemotePorts: Set<Int> = emptySet(),
    ): TcpConservationDelta {
        val listening = before.listeningPorts + after.listeningPorts
        val transfers = mutableListOf<SbobEffect.TcpTransfer>()
        val vanished = mutableListOf<SbobEffect.VanishedSocket>()

        for ((key, afterRec) in after.sockets) {
            if (shouldExclude(key, afterRec, excludedSocketKeys, excludedEndpoints, listening, excludeInJvmListeningSockets, excludedLocalPorts, excludedRemotePorts)) continue
            val beforeRec = before.sockets[key]
            val delta = if (beforeRec == null) afterRec.logicalBytes else afterRec.logicalBytes - beforeRec.logicalBytes
            if (delta > 0L) {
                transfers += SbobEffect.TcpTransfer(
                    remoteHost = afterRec.remote.host,
                    remotePort = afterRec.remote.port,
                    bytesDelta = delta,
                    socketKey = key,
                    attribution = CallAttribution.NativeOrUnmatched,
                )
            }
        }

        for ((key, beforeRec) in before.sockets) {
            if (shouldExclude(key, beforeRec, excludedSocketKeys, excludedEndpoints, listening, excludeInJvmListeningSockets, excludedLocalPorts, excludedRemotePorts)) continue
            if (key !in after.sockets) {
                vanished += SbobEffect.VanishedSocket(
                    remoteHost = beforeRec.remote.host,
                    remotePort = beforeRec.remote.port,
                    socketKey = key,
                )
            }
        }

        val uring = (before.preExistingIoUringFds + after.preExistingIoUringFds)
            .sorted()
            .map { SbobEffect.IoUringActivity(fd = it, kind = IoUringActivityKind.PRE_EXISTING_FD) }
        return TcpConservationDelta(transfers, vanished, uring)
    }

    private fun shouldExclude(
        key: SocketIdentity,
        record: TcpSocketRecord,
        excludedSocketKeys: Set<SocketIdentity>,
        excludedEndpoints: Set<NetworkEndpoint>,
        listeningPorts: Set<Int>,
        excludeInJvmListeningSockets: Boolean,
        excludedLocalPorts: Set<Int>,
        excludedRemotePorts: Set<Int>,
    ): Boolean {
        val local = record.local
        val localPortExcluded = local != null && local.port in excludedLocalPorts
        val remotePortExcluded = record.remote.isLoopback && record.remote.port in excludedRemotePorts
        val listeningExcluded = excludeInJvmListeningSockets && local != null && local.isLoopback && local.port in listeningPorts
        return key in excludedSocketKeys ||
            localPortExcluded ||
            remotePortExcluded ||
            listeningExcluded ||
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
