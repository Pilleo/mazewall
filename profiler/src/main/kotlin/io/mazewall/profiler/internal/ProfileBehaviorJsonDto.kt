package io.mazewall.profiler.internal

import kotlinx.serialization.Serializable

@Serializable
internal class BillOfBehaviorDto(
    val opens: Set<String> = emptySet(),
    val fsWritePaths: Set<String> = emptySet(),
    val syscalls: Set<String> = emptySet(),
    val execs: Set<String> = emptySet(),
    val connects: Set<String> = emptySet(),
    val ioUringOps: Set<String> = emptySet(),
    val stackProfile: List<StackProfileEntryDto> = emptyList(),
    val sbobEvidence: SbobObservationEvidenceDto? = null,
)

@Serializable
internal class ObservedOpenDetailDto(
    val flagMasks: Set<Long> = emptySet(),
    val hasIncompleteFlags: Boolean = false,
    val processes: Set<String> = emptySet(),
)

@Serializable
internal class ObservedExecDetailDto(
    val resolvedArgvs: Set<List<String>> = emptySet(),
    val hasUnresolvedArgv: Boolean = false,
)

@Serializable
internal class SbobObservationEvidenceDto(
    val openDetails: Map<String, ObservedOpenDetailDto> = emptyMap(),
    val execDetails: Map<String, ObservedExecDetailDto> = emptyMap(),
    val connectProtocols: Map<String, Set<String>> = emptyMap(),
    val bindKinds: Set<String> = emptySet(),
)

@Serializable
internal class StackProfileEntryDto(
    val syscall: String,
    val paths: List<String> = emptyList(),
    val args: List<Long> = emptyList(),
    val stackTrace: List<StackFrameDto> = emptyList(),
    val openFlagsEvidenceValue: Long? = null,
    val openFlagsUnknownSymbols: Set<String> = emptySet(),
    val connectEndpoint: String? = null,
    val bindEndpoint: String? = null,
    val transportProtocol: String? = null,
)

@Serializable
internal data class StackFrameDto(
    val classLoader: String? = null,
    val module: String? = null,
    val moduleVersion: String? = null,
    val className: String,
    val methodName: String,
    val fileName: String? = null,
    val lineNumber: Int = -1,
    val descriptor: String? = null,
    val bci: Long? = null,
)
