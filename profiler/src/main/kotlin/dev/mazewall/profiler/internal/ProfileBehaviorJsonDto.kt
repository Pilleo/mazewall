package dev.mazewall.profiler.internal

import kotlinx.serialization.Serializable

@Serializable
internal class UnattributedSyscallEventDto(
    val syscallName: String,
    val origin: String,
    val path: String? = null,
    val reason: String? = null,
)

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
    val unattributedEvents: List<UnattributedSyscallEventDto>? = null,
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

@Serializable
internal class ProfileDocumentDto(
    val formatVersion: Int,
    val behavior: BillOfBehaviorDto,
    val coverage: ProfilingCoverageDto,
)

@Serializable
internal data class ProfilingCoverageDto(
    val strategy: String,
    val strategyReason: String,
    val processWide: Boolean,
    val ioUring: String,
    val pathResolution: String,
    val stacks: String,
    val droppedEvents: Int,
    val drainComplete: Boolean,
    val environment: ProfileEnvironmentDto,
    val integrity: ProfileIntegrityDto,
    val pathFailures: List<PathResolutionFailureDto>,
)

@Serializable
internal class ProfileEnvironmentDto(
    val kernelRelease: String,
    val ebpfLoad: EbpfLoadDto,
    val landlockAbi: Int? = null,
    val ioUringDisabled: Boolean? = null,
)

@Serializable
internal class EbpfLoadDto(
    val kind: String,
    val reason: String? = null,
)

@Serializable
internal class ProfileIntegrityDto(
    val complete: Boolean,
    val warnings: List<String>,
)

@Serializable
internal class PathResolutionFailureDto(
    val operandIndex: Int,
    val reason: String,
    val detail: String,
    val cause: PathResolutionCauseDto? = null,
)

@Serializable
internal class PathResolutionCauseDto(
    val type: String,
    val message: String? = null,
)
