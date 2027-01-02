package dev.mazewall.profiler.internal

import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.profiler.compiler.ObservedBindKind
import dev.mazewall.profiler.compiler.ObservedExecDetail
import dev.mazewall.profiler.compiler.ObservedOpenDetail
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.compiler.SbobObservationEvidence

internal object BillOfBehaviorEvidenceCodec {
    private val STRING_LIST_COMPARATOR: Comparator<List<String>> =
        Comparator { left, right ->
            val limit = minOf(left.size, right.size)
            for (i in 0 until limit) {
                val cmp = left[i].compareTo(right[i])
                if (cmp != 0) return@Comparator cmp
            }
            left.size.compareTo(right.size)
        }

    fun encode(evidence: SbobObservationEvidence): SbobObservationEvidenceDto? {
        if (evidence.openDetails.isEmpty() && evidence.execDetails.isEmpty() && evidence.connectProtocols.isEmpty() && evidence.bindKinds.isEmpty()) {
            return null
        }
        val openDetails =
            evidence.openDetails.entries
                .sortedBy { it.key }
                .associate { (path, detail) ->
                    path to
                        ObservedOpenDetailDto(
                            flagMasks = detail.flagMasks.sorted().toSet(),
                            hasIncompleteFlags = detail.hasIncompleteFlags,
                            processes = detail.processes.sorted().toSet(),
                        )
                }
        val execDetails =
            evidence.execDetails.entries
                .sortedBy { it.key }
                .associate { (path, detail) ->
                    path to
                        ObservedExecDetailDto(
                            resolvedArgvs = detail.resolvedArgvs.sortedWith(STRING_LIST_COMPARATOR).toSet(),
                            hasUnresolvedArgv = detail.hasUnresolvedArgv,
                        )
                }
        val connectProtocols =
            evidence.connectProtocols.entries
                .sortedBy { it.key.toString() }
                .associate { (endpoint, protocols) ->
                    endpoint.toString() to protocols.map(ObservedTransportProtocol::name).sorted().toSet()
                }
        val bindKinds =
            evidence.bindKinds
                .map(ObservedBindKind::name)
                .sorted()
                .toSet()
        return SbobObservationEvidenceDto(openDetails, execDetails, connectProtocols, bindKinds)
    }

    fun decode(
        dto: SbobObservationEvidenceDto?,
        parseEndpoint: (String) -> NetworkEndpoint,
    ): SbobObservationEvidence {
        if (dto == null) return SbobObservationEvidence.EMPTY
        val openDetails =
            dto.openDetails.mapValues { (_, detail) ->
                ObservedOpenDetail(
                    flagMasks = detail.flagMasks,
                    hasIncompleteFlags = detail.hasIncompleteFlags,
                    processes = detail.processes,
                )
            }
        val execDetails =
            dto.execDetails.mapValues { (_, detail) ->
                ObservedExecDetail(
                    resolvedArgvs = detail.resolvedArgvs,
                    hasUnresolvedArgv = detail.hasUnresolvedArgv,
                )
            }
        val connectProtocols =
            dto.connectProtocols.entries.associate { (rawEndpoint, rawProtocols) ->
                val protocols =
                    rawProtocols
                        .map { raw ->
                            requireNotNull(ObservedTransportProtocol.entries.firstOrNull { it.name == raw }) {
                                "Unknown observed transport protocol: $raw"
                            }
                        }.toSet()
                parseEndpoint(rawEndpoint) to protocols
            }
        val bindKinds =
            dto.bindKinds
                .map { raw ->
                    requireNotNull(ObservedBindKind.entries.firstOrNull { it.name == raw }) {
                        "Unknown observed bind kind: $raw"
                    }
                }.toSet()
        return SbobObservationEvidence(openDetails, execDetails, connectProtocols, bindKinds)
    }
}
