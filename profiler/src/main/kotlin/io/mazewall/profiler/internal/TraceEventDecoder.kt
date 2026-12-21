package io.mazewall.profiler.internal

import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.api.legacyConnectResolution
import io.mazewall.profiler.api.legacyExecArgvResolution
import java.io.DataInputStream
import java.io.IOException
import java.nio.charset.StandardCharsets

/** Pure bounded decoder for one profiler trace-event body after its TID header. */
internal object TraceEventDecoder {
    private const val MAX_SYSCALL_NAME_BYTES = 256
    private const val MAX_ARGUMENTS = 6
    private const val MAX_PATHS = 8
    private const val MAX_PATH_BYTES = 4096

    fun decodeBody(
        input: DataInputStream,
        tidValue: Int,
    ): TraceEventDecodeResult =
        try {
            val version = input.readInt()
            require(
                version == PathResolutionWire.VERSION ||
                    version == ConnectResolutionWire.VERSION ||
                    version == ProcessContextWire.VERSION ||
                    version == OpenHowWire.VERSION,
            ) { "unsupported profiler event version: $version" }
            val syscallNameLength = input.readInt()
            val syscallName = readUtf8(input, syscallNameLength, MAX_SYSCALL_NAME_BYTES, "syscall name")
            val argumentCount = input.readInt()
            require(argumentCount in 0..MAX_ARGUMENTS) { "invalid argument count: $argumentCount" }
            val arguments = LongArray(argumentCount) { input.readLong() }
            val pathCount = input.readInt()
            require(pathCount in 0..MAX_PATHS) { "invalid path count: $pathCount" }
            val paths = List(pathCount) {
                val length = input.readInt()
                readUtf8(input, length, MAX_PATH_BYTES, "path")
            }
            val resolution = PathResolutionWire.read(input, paths)
            val connection = if (version == ConnectResolutionWire.VERSION) ConnectResolutionWire.read(input, syscallName) else legacyConnectResolution(syscallName)
            val (execArgv, openerExecutable, openHowFlags) =
                when (version) {
                    OpenHowWire.VERSION -> OpenHowWire.read(input, syscallName)
                    ProcessContextWire.VERSION -> {
                        val (argv, exe) = ProcessContextWire.read(input, syscallName)
                        Triple(argv, exe, null)
                    }
                    else -> Triple(legacyExecArgvResolution(syscallName), null, null)
                }
            TraceEventDecodeResult.Event(
                event =
                    TraceEvent.fromSyscallEvent(
                        SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                            Tid(tidValue),
                            syscallName,
                            arguments.toList(),
                            resolution,
                            connection,
                            execArgvResolution = execArgv,
                            openerExecutable = openerExecutable,
                            openHowFlags = openHowFlags,
                        ),
                    ),
                rawArguments = arguments.toList(),
                syscallNameLength = syscallNameLength,
                argumentCount = argumentCount,
            )
        } catch (failure: IOException) {
            TraceEventDecodeResult.ProtocolViolation("truncated trace event: ${failure.message ?: failure.javaClass.simpleName}")
        } catch (failure: IllegalArgumentException) {
            TraceEventDecodeResult.ProtocolViolation(failure.message ?: "invalid trace event")
        }

    private fun readUtf8(
        input: DataInputStream,
        length: Int,
        limit: Int,
        field: String,
    ): String {
        require(length in 0..limit) { "$field length $length exceeds limit $limit" }
        return decodeTraceUtf8(ByteArray(length).also(input::readFully))
    }
}

/** Invalid UTF-8 is a malformed frame, not a different diagnostic or filesystem path. */
internal fun decodeTraceUtf8(bytes: ByteArray): String =
    StandardCharsets.UTF_8
        .newDecoder()
    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
    .decode(java.nio.ByteBuffer.wrap(bytes))
    .toString()

internal fun writeBoundedWireString(
    output: java.io.DataOutputStream,
    value: String,
    limit: Int,
    overflowMessage: () -> String,
) {
    val bytes = value.toByteArray(StandardCharsets.UTF_8)
    require(bytes.size <= limit, overflowMessage)
    output.writeInt(bytes.size)
    output.write(bytes)
}

internal fun readBoundedWireString(
    input: java.io.DataInputStream,
    limit: Int,
    invalidSizeMessage: (Int) -> String,
): String {
    val size = input.readInt()
    require(size in 0..limit) { invalidSizeMessage(size) }
    return decodeTraceUtf8(ByteArray(size).also(input::readFully))
}

internal sealed interface TraceEventDecodeResult {
    data class Event(
        val event: TraceEvent,
        /** Internal decode-boundary diagnostic; public observations deliberately normalize OPENAT. */
        val rawArguments: List<Long>,
        val syscallNameLength: Int,
        val argumentCount: Int,
    ) : TraceEventDecodeResult

    data class ProtocolViolation(
        val reason: String,
    ) : TraceEventDecodeResult
}
