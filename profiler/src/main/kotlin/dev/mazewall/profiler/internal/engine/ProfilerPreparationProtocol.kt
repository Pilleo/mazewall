package dev.mazewall.profiler.internal.engine
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.socket.BoundedWireWriter
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.profiler.internal.TraceEventDecodeResult
import dev.mazewall.profiler.internal.TraceEventDecoder
import dev.mazewall.profiler.internal.TraceEventEncoder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException

/** Typed protocol decode failure for private parent/child preparation frames. */
internal sealed class PreparationDecodeError(
    val message: String,
) {
    data class MalformedResponse(
        val reason: String,
    ) : PreparationDecodeError("Malformed preparation response: $reason")
}

internal class PreparationProtocolDecodeException(
    val error: PreparationDecodeError,
) : IOException(error.message)

/** Private parent/child pipes, unrelated to authorization or the public profiler wire protocol. */
internal object ProfilerPreparationProtocol {
    const val MAX_REQUEST_PACKET_BYTES: Int = 4096
    private const val MAX_FRAME_BYTES = 128 * 1024
    const val MAX_RESPONSE_PACKET_BYTES: Int = MAX_FRAME_BYTES + 64
    private const val MAX_NAME_LENGTH = 256
    private const val SYSCALL_ARGUMENT_COUNT = 6

    /**
     * Maximum modified UTF-8 byte length accepted by [java.io.DataOutput.writeUTF].
     * [MAX_NAME_LENGTH] chars encode to at most `256 * 3 = 768` bytes, well below this limit;
     * [writeRequest] still validates explicitly to fail closed if bounds ever change.
     */
    internal const val MAX_MODIFIED_UTF8_BYTES: Int = 65_535
    private const val UTF8_ONE_BYTE_MAX = 0x007F
    private const val UTF8_TWO_BYTE_MIN = 0x0080
    private const val UTF8_TWO_BYTE_MAX = 0x07FF
    private const val UTF8_THREE_BYTE_SIZE = 3

    data class Request(
        val notification: SeccompNotification,
        val syscallName: String,
    )

    fun encodeRequest(request: Request): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { writeRequest(it, request) }
        val encoded = bytes.toByteArray()
        require(encoded.size in 1..MAX_REQUEST_PACKET_BYTES) {
            "Preparation request packet exceeds bound: ${encoded.size} > $MAX_REQUEST_PACKET_BYTES"
        }
        return encoded
    }

    fun decodeRequest(packet: ByteArray): Request {
        require(packet.size in 1..MAX_REQUEST_PACKET_BYTES) {
            "Invalid preparation request packet size: ${packet.size}"
        }
        return DataInputStream(ByteArrayInputStream(packet)).use { input ->
            val request = readRequest(input)
            require(input.available() == 0) { "Trailing bytes in preparation request packet" }
            request
        }
    }

    fun encodeResponse(
        request: Request,
        event: SyscallEvent<SyscallEventState.Resolved>,
    ): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { writeResponse(it, request, event) }
        val encoded = bytes.toByteArray()
        require(encoded.size in 1..MAX_RESPONSE_PACKET_BYTES) {
            "Preparation response packet exceeds bound: ${encoded.size} > $MAX_RESPONSE_PACKET_BYTES"
        }
        return encoded
    }

    fun decodeResponse(
        packet: ByteArray,
        request: Request,
    ): SyscallEvent<SyscallEventState.Resolved> {
        require(packet.size in 1..MAX_RESPONSE_PACKET_BYTES) {
            "Invalid preparation response packet size: ${packet.size}"
        }
        return DataInputStream(ByteArrayInputStream(packet)).use { input ->
            val event = readResponse(input, request)
            require(input.available() == 0) { "Trailing bytes in preparation response packet" }
            event
        }
    }

    fun writeRequest(
        output: DataOutputStream,
        request: Request,
    ) {
        val notification = request.notification
        require(notification.args.size == SYSCALL_ARGUMENT_COUNT && request.syscallName.length <= MAX_NAME_LENGTH)
        require(modifiedUtf8Length(request.syscallName) <= MAX_MODIFIED_UTF8_BYTES) {
            "Preparation syscall name exceeds DataOutput.writeUTF 65535-byte limit"
        }
        output.writeLong(notification.id)
        output.writeInt(notification.pid)
        output.writeInt(notification.arch)
        output.writeInt(notification.nr)
        notification.args.forEach(output::writeLong)
        output.writeUTF(request.syscallName)
        output.flush()
    }

    internal fun modifiedUtf8Length(value: String): Int {
        var bytes = 0
        for (ch in value) {
            val code = ch.code
            bytes +=
                when {
                    code in 1..UTF8_ONE_BYTE_MAX -> 1
                    code == 0 || code in UTF8_TWO_BYTE_MIN..UTF8_TWO_BYTE_MAX -> 2
                    else -> UTF8_THREE_BYTE_SIZE
                }
        }
        return bytes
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
                    val decodedOpen = decoded.event as? dev.mazewall.profiler.api.TraceEvent.Open
                    val openHowFlags =
                        if (decodedOpen != null &&
                            request.syscallName.equals("OPENAT2", ignoreCase = true) &&
                            decodedOpen.openFlagsEvidence is dev.mazewall.profiler.api.OpenFlagsEvidence.Complete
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
                is TraceEventDecodeResult.ProtocolViolation ->
                    throw PreparationProtocolDecodeException(PreparationDecodeError.MalformedResponse(decoded.reason))
            }
        }
    }
}
