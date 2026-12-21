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
)
