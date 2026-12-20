// @ref: docs/architecture/proposal-sbob-spec-interop.md

package io.mazewall.profiler.compiler

import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.ExecArgvResolution
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.api.matchesBehavior
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.RuntimeProfileDocument.ExecCall
import io.mazewall.sbob.schema.RuntimeProfileDocument.Metadata
import io.mazewall.sbob.schema.RuntimeProfileDocument.NetworkNeighbor
import io.mazewall.sbob.schema.RuntimeProfileDocument.OpenCall
import io.mazewall.sbob.schema.RuntimeProfileDocument.Port
import io.mazewall.sbob.schema.RuntimeProfileDocument.Spec
import io.mazewall.sbob.schema.SbobPatternRenderer
import io.mazewall.sbob.schema.Sha256
import java.net.InetAddress
import java.util.Locale

/**
 * Projects a measured [BillOfBehavior] (and optional [ProfilingCoverage]) into a
 * learned SBOB v0.4.0 [RuntimeProfileDocument] without fabricating `sbob/managed-by: User`.
 */
internal object RuntimeProfileExporter {
    const val DEFAULT_SUBJECT: String = "host"
    private const val PEER_ID_HEX_LEN: Int = 16
    private const val IPV6_MIN_COLONS: Int = 2

    fun export(
        behavior: BillOfBehavior,
        name: String,
        subject: String = DEFAULT_SUBJECT,
        coverage: ProfilingCoverage? = null,
        arch: Arch = Arch.current(),
    ): RuntimeProfileDocument {
        require(name.isNotBlank()) { "RuntimeProfile metadata.name must not be blank" }
        require(subject.isNotBlank()) { "RuntimeProfile subject must not be blank" }

        val evidence = collectCombinedEvidence(behavior)
        var partial = false

        val (opens, openPartial) = buildOpens(behavior, evidence.openDetails, arch)
        if (openPartial) partial = true

        val (execs, execPartial) = buildExecs(behavior.execs, evidence.execDetails)
        if (execPartial) partial = true

        val egress = buildEgress(behavior.connects, evidence.connectProtocols)
        val syscalls = behavior.syscalls
            .map(Syscall::linuxName)
            .distinct()
            .sorted()

        val coverageComplete = coverage != null && coverage.complete && coverage.matchesBehavior(behavior)
        val status = if (coverageComplete) "completed" else "incomplete"
        val completion = if (coverageComplete && !partial) "complete" else "partial"

        return RuntimeProfileDocument(
            apiVersion = RuntimeProfileDocument.API_VERSION_V1BETA1,
            kind = RuntimeProfileDocument.KIND_RUNTIME_PROFILE,
            subject = subject,
            metadata =
                Metadata(
                    name = name,
                    labels = mapOf(RuntimeProfileDocument.LABEL_SUBJECT_TYPE to subject),
                    annotations =
                        linkedMapOf(
                            RuntimeProfileDocument.ANNOTATION_SPEC_VERSION to RuntimeProfileDocument.SBOB_SPEC_VERSION,
                            RuntimeProfileDocument.ANNOTATION_STATUS to status,
                            RuntimeProfileDocument.ANNOTATION_COMPLETION to completion,
                        ),
                ),
            spec =
                Spec(
                    execs = execs,
                    opens = opens,
                    syscalls = syscalls,
                    egress = egress,
                ),
        )
    }

    private fun collectCombinedEvidence(behavior: BillOfBehavior): SbobObservationEvidence {
        val fromStacksOpen = linkedMapOf<String, ObservedOpenDetail>()
        val fromStacksExec = linkedMapOf<String, ObservedExecDetail>()
        for (event in behavior.stackProfile.keys) {
            if (event is TraceEvent.Open) {
                val flags = (event.openFlagsEvidence as? OpenFlagsEvidence.Complete)?.let { setOf(it.value) }.orEmpty()
                val incomplete = event.openFlagsEvidence is OpenFlagsEvidence.Incomplete
                val procs = event.openerExecutable?.let(::setOf).orEmpty()
                val detail = ObservedOpenDetail(flags, incomplete, procs)
                fromStacksOpen[event.path] = fromStacksOpen[event.path]?.merge(detail) ?: detail
            } else if (event is TraceEvent.Exec) {
                val resolved = (event.execArgvResolution as? ExecArgvResolution.Resolved)?.let { setOf(it.argv) }.orEmpty()
                val detail = ObservedExecDetail(resolved, hasUnresolvedArgv = resolved.isEmpty())
                fromStacksExec[event.path] = fromStacksExec[event.path]?.merge(detail) ?: detail
            }
        }
        val stackEvidence = SbobObservationEvidence(fromStacksOpen, fromStacksExec)
        return (behavior.sbobEvidence + stackEvidence).pruneTo(
            behavior.opens,
            behavior.fsWritePaths,
            behavior.execs,
            behavior.connects,
        )
    }

    private fun buildOpens(
        behavior: BillOfBehavior,
        openDetails: Map<String, ObservedOpenDetail>,
        arch: Arch,
    ): Pair<List<OpenCall>, Boolean> {
        val allPaths = (behavior.opens + behavior.fsWritePaths).toSortedSet()
        var partial = false
        val calls =
            allPaths.map { path ->
                val detail = openDetails[path]
                val flagsResult = resolveOpenFlags(detail, path in behavior.opens, path in behavior.fsWritePaths, arch)
                if (flagsResult.second) partial = true
                OpenCall(
                    path = path,
                    flags = flagsResult.first,
                    processes = detail?.processes.orEmpty().sorted(),
                )
            }
        return calls to partial
    }

    private fun resolveOpenFlags(
        detail: ObservedOpenDetail?,
        inOpens: Boolean,
        inWrites: Boolean,
        arch: Arch,
    ): Pair<List<String>, Boolean> {
        if (detail != null && detail.flagMasks.isNotEmpty()) {
            val symbols = LinkedHashSet<String>()
            var partial = detail.hasIncompleteFlags
            for (mask in detail.flagMasks.sorted()) {
                val decoded = OpenFlagsDecoder.decode(mask, arch)
                symbols.addAll(decoded.symbols)
                if (decoded.hasUnknownBits) partial = true
            }
            if (symbols.isEmpty()) {
                symbols.add(if (inWrites) "O_WRONLY" else "O_RDONLY")
            }
            return symbols.toList() to partial
        }
        val fallback =
            when {
                inOpens && inWrites -> listOf("O_RDWR")
                inWrites -> listOf("O_WRONLY")
                else -> listOf("O_RDONLY")
            }
        return fallback to (detail?.hasIncompleteFlags == true)
    }

    private fun buildExecs(
        execs: Set<String>,
        execDetails: Map<String, ObservedExecDetail>,
    ): Pair<List<ExecCall>, Boolean> {
        var partial = false
        val calls = ArrayList<ExecCall>()
        for (path in execs.sorted()) {
            val detail = execDetails[path]
            val resolved = detail?.resolvedArgvs.orEmpty().sortedWith(ARGV_COMPARATOR)
            for (argv in resolved) {
                calls.add(ExecCall(path = path, args = argv))
            }
            if (resolved.isEmpty() || detail?.hasUnresolvedArgv == true) {
                partial = true
                calls.add(ExecCall(path = path, args = listOf(SbobPatternRenderer.ARGV_WILDCARD)))
            }
        }
        return calls to partial
    }

    private fun buildEgress(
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
        if (raw.isEmpty() || isLocalHost(raw)) return null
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

    private fun isLocalHost(host: String): Boolean = EndpointClassifier.isLocalHost(host)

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

    private val ARGV_COMPARATOR: Comparator<List<String>> = Comparator { left, right ->
        var cmp = left.size.compareTo(right.size)
        var i = 0
        while (cmp == 0 && i < left.size) {
            cmp = left[i].compareTo(right[i])
            i++
        }
        cmp
    }
}
