package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/** Heap-only encoding is complete before the native transport borrows these bytes. */
internal object TraceEventEncoder {
    private const val MAX_SYSCALL_NAME_BYTES = 256
    private const val MAX_ARGUMENTS = 6
    private const val MAX_PATHS = 8
    private const val MAX_PATH_BYTES = 4096

    fun encode(event: SyscallEvent<SyscallEventState.Resolved>): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { output ->
            output.writeInt(event.tid.value)
            val network = event.connectResolution != ConnectResolution.NotApplicable
            val hasOpenHow = !network && event.openHowFlags != null
            val processContext =
                !network && !hasOpenHow &&
                    (event.execArgvResolution != ExecArgvResolution.NotApplicable || event.openerExecutable != null)
            val version =
                when {
                    network -> ConnectResolutionWire.VERSION
                    hasOpenHow -> OpenHowWire.VERSION
                    processContext -> ProcessContextWire.VERSION
                    else -> PathResolutionWire.VERSION
                }
            output.writeInt(version)
            writeString(output, event.syscallName, MAX_SYSCALL_NAME_BYTES)
            require(event.args.size <= MAX_ARGUMENTS) { "too many syscall arguments" }
            output.writeInt(event.args.size)
            event.args.forEach(output::writeLong)
            require(event.paths.size <= MAX_PATHS) { "too many syscall paths" }
            output.writeInt(event.paths.size)
            event.paths.forEach { writeString(output, it, MAX_PATH_BYTES) }
            PathResolutionWire.write(output, event.pathResolution)
            if (network) {
                ConnectResolutionWire.write(output, event.syscallName, event.connectResolution)
            } else if (hasOpenHow) {
                OpenHowWire.write(output, event.syscallName, event.execArgvResolution, event.openerExecutable, event.openHowFlags)
            } else if (processContext) {
                ProcessContextWire.write(output, event.syscallName, event.execArgvResolution, event.openerExecutable)
            }
        }
        return bytes.toByteArray()
    }

    private fun writeString(
        output: DataOutputStream,
        value: String,
        limit: Int,
    ) = writeBoundedWireString(output, value, limit) { "trace string exceeds $limit bytes" }
}
