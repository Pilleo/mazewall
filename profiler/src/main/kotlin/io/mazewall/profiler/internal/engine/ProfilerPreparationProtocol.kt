package io.mazewall.profiler.internal.engine
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.socket.BoundedWireWriter
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.PathResolutionCause
import io.mazewall.profiler.api.PathResolutionFailure
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.combinePathResolution
import io.mazewall.profiler.internal.TraceEventDecodeResult
import io.mazewall.profiler.internal.TraceEventDecoder
import io.mazewall.profiler.internal.TraceEventEncoder
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException

/** Private parent/child pipes, unrelated to authorization or the public profiler wire protocol. */
internal object ProfilerPreparationProtocol {
    private const val MAX_FRAME_BYTES = 128 * 1024
    private const val MAX_NAME_LENGTH = 256
    private const val SYSCALL_ARGUMENT_COUNT = 6

    data class Request(
        val notification: SeccompNotification,
        val syscallName: String,
    )

    fun writeRequest(
        output: DataOutputStream,
        request: Request,
    ) {
        val notification = request.notification
        require(notification.args.size == SYSCALL_ARGUMENT_COUNT && request.syscallName.length <= MAX_NAME_LENGTH)
        output.writeLong(notification.id)
        output.writeInt(notification.pid)
        output.writeInt(notification.arch)
        output.writeInt(notification.nr)
        notification.args.forEach(output::writeLong)
        output.writeUTF(request.syscallName)
        output.flush()
    }

    fun readRequest(input: DataInputStream): Request {
        val notification = SeccompNotification(input.readLong(), input.readInt(), input.readInt(), input.readInt(), LongArray(SYSCALL_ARGUMENT_COUNT) { input.readLong() })
        val name = input.readUTF()
        require(name.length <= MAX_NAME_LENGTH) { "Invalid preparation syscall name" }
        return Request(notification, name)
    }

    fun writeResponse(
        output: DataOutputStream,
        request: Request,
        event: SyscallEvent<SyscallEventState.Resolved>,
    ) {
        val frame = TraceEventEncoder.encode(event)
        output.writeLong(request.notification.id)
        output.writeInt(request.notification.arch)
        BoundedWireWriter(output).writeBytes(frame, MAX_FRAME_BYTES, "preparation response")
        output.flush()
    }

    fun readResponse(
        input: DataInputStream,
        request: Request,
    ): SyscallEvent<SyscallEventState.Resolved> {
        require(input.readLong() == request.notification.id) { "Preparation response ID mismatch" }
        require(input.readInt() == request.notification.arch) { "Preparation response architecture mismatch" }
        val size = input.readInt()
        require(size in 1..MAX_FRAME_BYTES) { "Invalid preparation response length" }
        val bytes = ByteArray(size).also(input::readFully)
        return DataInputStream(ByteArrayInputStream(bytes)).use { frame ->
            val tid = frame.readInt()
            require(tid == request.notification.pid) { "Preparation response TID mismatch" }
            when (val decoded = TraceEventDecoder.decodeBody(frame, tid)) {
                is TraceEventDecodeResult.Event -> {
                    require(decoded.event.syscallName == request.syscallName && frame.available() == 0) { "Preparation response operation mismatch" }
                    require(decoded.rawArguments == request.notification.args.toList()) { "Preparation response arguments mismatch" }
                    val decodedOpen = decoded.event as? io.mazewall.profiler.api.TraceEvent.Open
                    val openHowFlags =
                        if (decodedOpen != null &&
                            request.syscallName.equals("OPENAT2", ignoreCase = true) &&
                            decodedOpen.openFlagsEvidence is io.mazewall.profiler.api.OpenFlagsEvidence.Complete
                        ) {
                            decodedOpen.openFlagsEvidence.value
                        } else {
                            null
                        }
                    SyscallEvent.fromEvidence(
                        Tid(tid),
                        request.syscallName,
                        request.notification.args.toList(),
                        decoded.event.pathResolution,
                        decoded.event.connectResolution,
                        execArgvResolution = decoded.event.execArgvResolution,
                        openerExecutable = decoded.event.openerExecutableInternal,
                        openHowFlags = openHowFlags,
                    )
                }
                is TraceEventDecodeResult.ProtocolViolation -> throw IOException("Malformed preparation response")
            }
        }
    }
}
