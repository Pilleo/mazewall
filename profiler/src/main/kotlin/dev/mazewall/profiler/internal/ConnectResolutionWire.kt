package dev.mazewall.profiler.internal

import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.socket.ConnectResolution
import java.io.DataInputStream
import java.io.DataOutputStream

/** Version 2 adds bounded CONNECT evidence; version 1 remains an uninspected destination. */
internal object ConnectResolutionWire {
    const val VERSION = 2
    private const val MAX_HOST_BYTES = 512
    private const val MAX_DETAIL_BYTES = 8192
    private const val MAX_PORT = 65535
    private const val UNSUPPORTED_FAMILY = 3
    private const val MEMORY_READ_FAILED = 4

    fun write(
        output: DataOutputStream,
        name: String,
        resolution: ConnectResolution,
    ) {
        validateOperation(name, resolution)
        when (resolution) {
            ConnectResolution.NotApplicable -> output.writeByte(0)
            is ConnectResolution.Resolved -> {
                output.writeByte(1)
                require(resolution.endpoint.host.isNotEmpty())
                writeString(output, resolution.endpoint.host, MAX_HOST_BYTES)
                val port = resolution.endpoint.port
                require(port == null || port in 0..MAX_PORT)
                output.writeInt(port ?: -1)
            }
            is ConnectResolution.Failed -> {
                output.writeByte(2)
                output.writeByte(
                    when (resolution.reason) {
                    ConnectResolution.Reason.NOT_CAPTURED -> 0
                    ConnectResolution.Reason.INVALID_ARGUMENTS -> 1
                    ConnectResolution.Reason.TRUNCATED -> 2
                    ConnectResolution.Reason.UNSUPPORTED_FAMILY -> UNSUPPORTED_FAMILY
                    ConnectResolution.Reason.MEMORY_READ_FAILED -> MEMORY_READ_FAILED
                },
                )
                writeString(output, resolution.detail, MAX_DETAIL_BYTES)
            }
        }
    }

    fun read(
        input: DataInputStream,
        name: String,
    ): ConnectResolution {
        val resolution = when (input.readUnsignedByte()) {
            0 -> ConnectResolution.NotApplicable
            1 -> {
                val host = readString(input, MAX_HOST_BYTES)
                require(host.isNotEmpty() && '\u0000' !in host) { "Invalid CONNECT host" }
                val port = input.readInt()
                require(port in -1..MAX_PORT) { "Invalid CONNECT port" }
                ConnectResolution.Resolved(NetworkEndpoint(host, port.takeUnless { it == -1 }))
            }
            2 -> {
                val reason = when (input.readUnsignedByte()) {
                    0 -> ConnectResolution.Reason.NOT_CAPTURED
                    1 -> ConnectResolution.Reason.INVALID_ARGUMENTS
                    2 -> ConnectResolution.Reason.TRUNCATED
                    UNSUPPORTED_FAMILY -> ConnectResolution.Reason.UNSUPPORTED_FAMILY
                    MEMORY_READ_FAILED -> ConnectResolution.Reason.MEMORY_READ_FAILED
                    else -> throw IllegalArgumentException("Invalid CONNECT failure reason")
                }
                ConnectResolution.Failed(reason, readString(input, MAX_DETAIL_BYTES))
            }
            else -> throw IllegalArgumentException("Invalid CONNECT resolution tag")
        }
        validateOperation(name, resolution)
        return resolution
    }

    private fun validateOperation(
        name: String,
        resolution: ConnectResolution,
    ) {
        val supportsSockaddr = name.equals("CONNECT", ignoreCase = true) || name.equals("BIND", ignoreCase = true)
        require(supportsSockaddr == (resolution != ConnectResolution.NotApplicable)) { "CONNECT/BIND evidence operation mismatch" }
    }

    private fun writeString(
        output: DataOutputStream,
        value: String,
        limit: Int,
    ) = writeBoundedWireString(output, value, limit) { "CONNECT evidence exceeds bound" }

    private fun readString(
        input: DataInputStream,
        limit: Int,
    ): String = readBoundedWireString(input, limit) { "Invalid CONNECT evidence size" }
}

internal fun legacyConnectResolution(name: String): ConnectResolution {
    val upper = name.uppercase(java.util.Locale.ROOT)
    return if (upper == "CONNECT" || upper == "BIND") {
        ConnectResolution.Failed(ConnectResolution.Reason.NOT_CAPTURED, "$upper destination was not captured")
    } else {
        ConnectResolution.NotApplicable
    }
}
