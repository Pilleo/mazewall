package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.ExecArgvResolution
import java.io.DataInputStream
import java.io.DataOutputStream

// @ref: docs/architecture/profiler-usernotif.md

/**
 * Version 4 extends [ProcessContextWire] with decoded `openat2(2)` `struct open_how.flags`.
 */
internal object OpenHowWire {
    const val VERSION: Int = 4

    fun write(
        output: DataOutputStream,
        syscallName: String,
        execArgv: ExecArgvResolution,
        openerExecutable: String?,
        openHowFlags: Long?,
    ) {
        ProcessContextWire.write(output, syscallName, execArgv, openerExecutable)
        validateOpenHowOperation(syscallName, openHowFlags)
        if (openHowFlags == null) {
            output.writeByte(0)
        } else {
            output.writeByte(1)
            output.writeLong(openHowFlags)
        }
    }

    fun read(
        input: DataInputStream,
        syscallName: String,
    ): Triple<ExecArgvResolution, String?, Long?> {
        val (execArgv, openerExecutable) = ProcessContextWire.read(input, syscallName)
        val openHowFlags =
            when (input.readUnsignedByte()) {
                0 -> null
                1 -> input.readLong()
                else -> throw IllegalArgumentException("Invalid OPENAT2 open_how presence byte")
            }
        validateOpenHowOperation(syscallName, openHowFlags)
        return Triple(execArgv, openerExecutable, openHowFlags)
    }

    private fun validateOpenHowOperation(
        syscallName: String,
        openHowFlags: Long?,
    ) {
        require(openHowFlags == null || syscallName.equals("OPENAT2", ignoreCase = true)) {
            "open_how.flags evidence is only valid for OPENAT2, got $syscallName"
        }
    }
}
