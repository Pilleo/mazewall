// @ref: docs/architecture/proposal-sbob-spec-interop.md

package dev.mazewall.profiler.compiler

import dev.mazewall.profiler.api.BaselinePathProfile
import dev.mazewall.profiler.api.NetworkEndpoint

internal enum class ObservedTransportProtocol {
    TCP,
    UDP,
    SCTP,
}

internal enum class ObservedBindKind {
    INET_TCP,
    INET_UDP,
    INET_OTHER,
    UNIX,
    NETLINK,
    UNRESOLVED,
}

internal data class ObservedOpenDetail(
    val flagMasks: Set<Long> = emptySet(),
    val hasIncompleteFlags: Boolean = false,
    val processes: Set<String> = emptySet(),
) {
    fun merge(other: ObservedOpenDetail): ObservedOpenDetail =
        ObservedOpenDetail(
            flagMasks = flagMasks + other.flagMasks,
            hasIncompleteFlags = hasIncompleteFlags || other.hasIncompleteFlags,
            processes = processes + other.processes,
        )
}

internal data class ObservedExecDetail(
    val resolvedArgvs: Set<List<String>> = emptySet(),
    val hasUnresolvedArgv: Boolean = false,
) {
    fun merge(other: ObservedExecDetail): ObservedExecDetail =
        ObservedExecDetail(
            resolvedArgvs = resolvedArgvs + other.resolvedArgvs,
            hasUnresolvedArgv = hasUnresolvedArgv || other.hasUnresolvedArgv,
        )
}

internal data class SbobObservationEvidence(
    val openDetails: Map<String, ObservedOpenDetail> = emptyMap(),
    val execDetails: Map<String, ObservedExecDetail> = emptyMap(),
    val connectProtocols: Map<NetworkEndpoint, Set<ObservedTransportProtocol>> = emptyMap(),
    val bindKinds: Set<ObservedBindKind> = emptySet(),
) {
    operator fun plus(other: SbobObservationEvidence): SbobObservationEvidence =
        SbobObservationEvidence(
            openDetails = mergeMaps(openDetails, other.openDetails) { a, b -> a.merge(b) },
            execDetails = mergeMaps(execDetails, other.execDetails) { a, b -> a.merge(b) },
            connectProtocols = mergeMaps(connectProtocols, other.connectProtocols) { a, b -> a + b },
            bindKinds = bindKinds + other.bindKinds,
        )

    fun filterPaths(profile: BaselinePathProfile): SbobObservationEvidence =
        SbobObservationEvidence(
            openDetails = openDetails.filterKeys { !profile.matches(it) },
            execDetails = execDetails.filterKeys { !profile.matches(it) },
            connectProtocols = connectProtocols,
            bindKinds = bindKinds,
        )

    fun pruneTo(
        opens: Set<String>,
        fsWritePaths: Set<String>,
        execs: Set<String>,
        connects: Set<NetworkEndpoint>,
    ): SbobObservationEvidence {
        val allOpens = opens + fsWritePaths
        return SbobObservationEvidence(
            openDetails = openDetails.filterKeys { it in allOpens },
            execDetails = execDetails.filterKeys { it in execs },
            connectProtocols = connectProtocols.filterKeys { it in connects },
            bindKinds = bindKinds,
        )
    }

    internal companion object {
        val EMPTY: SbobObservationEvidence = SbobObservationEvidence()

        private fun <K, V> mergeMaps(
            left: Map<K, V>,
            right: Map<K, V>,
            combine: (V, V) -> V,
        ): Map<K, V> {
            val merged = LinkedHashMap<K, V>(left)
            for ((k, v) in right) {
                val existing = merged[k]
                merged[k] = if (existing == null) v else combine(existing, v)
            }
            return merged
        }
    }
}
