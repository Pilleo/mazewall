package io.mazewall.profiler.internal

import io.mazewall.profiler.api.ExecArgvResolution
import io.mazewall.profiler.api.ExecArgvResolution.Reason
import java.io.DataInputStream
import java.io.DataOutputStream

/**
 * Version 3 adds bounded `execve`/`execveat` argv evidence and `/proc/<tid>/exe` opener attribution.
 */
internal object ProcessContextWire {
    const val VERSION: Int = 3
    private const val MAX_ARGV_COUNT: Int = 128
    private const val MAX_ARG_BYTES: Int = 4096
    private const val MAX_TOTAL_BYTES: Int = 32_768
    private const val MAX_DETAIL_BYTES: Int = 8192
    private const val MAX_EXE_BYTES: Int = 4096
    private const val TAG_NOT_APPLICABLE: Int = 0
    private const val TAG_RESOLVED: Int = 1
    private const val TAG_FAILED: Int = 2
    private const val REASON_INVALID_POINTER: Int = 1
    private const val REASON_MEMORY_READ_FAILED: Int = 2
    private const val REASON_TRUNCATED: Int = 3
    private const val REASON_TOO_MANY_ARGS: Int = 4

    fun write(
        output: DataOutputStream,
        syscallName: String,
        execArgv: ExecArgvResolution,
        openerExecutable: String?,
    ) {
        validateExecOperation(syscallName, execArgv)
        writeExecArgv(output, execArgv)
        writeOpenerExecutable(output, openerExecutable)
    }

    fun read(
        input: DataInputStream,
        syscallName: String,
    ): Pair<ExecArgvResolution, String?> {
        val execArgv = readExecArgv(input)
        validateExecOperation(syscallName, execArgv)
        val openerExecutable = readOpenerExecutable(input)
        return execArgv to openerExecutable
    }

    private fun writeExecArgv(
        output: DataOutputStream,
        execArgv: ExecArgvResolution,
    ) {
        when (execArgv) {
            ExecArgvResolution.NotApplicable -> output.writeByte(TAG_NOT_APPLICABLE)
            is ExecArgvResolution.Resolved -> {
                output.writeByte(TAG_RESOLVED)
                require(execArgv.argv.size <= MAX_ARGV_COUNT) { "EXECVE argv count exceeds bound" }
                output.writeInt(execArgv.argv.size)
                var totalBytes = 0
                for (arg in execArgv.argv) {
                    require('\u0000' !in arg) { "EXECVE arg contains NUL byte" }
                    val encoded = arg.toByteArray(Charsets.UTF_8)
                    require(encoded.size <= MAX_ARG_BYTES) { "EXECVE arg exceeds bound" }
                    totalBytes += encoded.size
                    require(totalBytes <= MAX_TOTAL_BYTES) { "EXECVE argv total bytes exceed bound" }
                    output.writeInt(encoded.size)
                    output.write(encoded)
                }
            }
            is ExecArgvResolution.Failed -> {
                output.writeByte(TAG_FAILED)
                output.writeByte(encodeReason(execArgv.reason))
                writeString(output, execArgv.detail, MAX_DETAIL_BYTES, "EXECVE failure detail")
            }
        }
    }

    private fun readExecArgv(input: DataInputStream): ExecArgvResolution =
        when (input.readUnsignedByte()) {
            TAG_NOT_APPLICABLE -> ExecArgvResolution.NotApplicable
            TAG_RESOLVED -> readResolvedArgv(input)
            TAG_FAILED -> ExecArgvResolution.Failed(decodeReason(input.readUnsignedByte()), readString(input, MAX_DETAIL_BYTES, "EXECVE failure detail"))
            else -> throw IllegalArgumentException("Invalid EXECVE argv resolution tag")
        }

    private fun readResolvedArgv(input: DataInputStream): ExecArgvResolution.Resolved {
        val count = input.readInt()
        require(count in 0..MAX_ARGV_COUNT) { "Invalid EXECVE argv count: $count" }
        val args = ArrayList<String>(count)
        var totalBytes = 0
        repeat(count) {
            val size = input.readInt()
            require(size in 0..MAX_ARG_BYTES) { "Invalid EXECVE arg size: $size" }
            totalBytes += size
            require(totalBytes <= MAX_TOTAL_BYTES) { "EXECVE argv total bytes exceed bound: $totalBytes" }
            val text = decodeTraceUtf8(ByteArray(size).also(input::readFully))
            require('\u0000' !in text) { "Invalid NUL byte in EXECVE arg" }
            args.add(text)
        }
        return ExecArgvResolution.Resolved(args)
    }

    private fun writeOpenerExecutable(
        output: DataOutputStream,
        openerExecutable: String?,
    ) {
        if (openerExecutable == null) {
            output.writeByte(0)
        } else {
            require(openerExecutable.isNotEmpty() && '\u0000' !in openerExecutable) { "Invalid opener executable" }
            output.writeByte(1)
            writeString(output, openerExecutable, MAX_EXE_BYTES, "opener executable")
        }
    }

    private fun readOpenerExecutable(input: DataInputStream): String? =
        when (input.readUnsignedByte()) {
            0 -> null
            1 -> {
                val exe = readString(input, MAX_EXE_BYTES, "opener executable")
                require(exe.isNotEmpty() && '\u0000' !in exe) { "Invalid opener executable" }
                exe
            }
            else -> throw IllegalArgumentException("Invalid opener executable presence byte")
        }

    private fun encodeReason(reason: Reason): Int =
        when (reason) {
            Reason.NOT_CAPTURED -> 0
            Reason.INVALID_POINTER -> REASON_INVALID_POINTER
            Reason.MEMORY_READ_FAILED -> REASON_MEMORY_READ_FAILED
            Reason.TRUNCATED -> REASON_TRUNCATED
            Reason.TOO_MANY_ARGS -> REASON_TOO_MANY_ARGS
        }

    private fun decodeReason(code: Int): Reason =
        when (code) {
            0 -> Reason.NOT_CAPTURED
            REASON_INVALID_POINTER -> Reason.INVALID_POINTER
            REASON_MEMORY_READ_FAILED -> Reason.MEMORY_READ_FAILED
            REASON_TRUNCATED -> Reason.TRUNCATED
            REASON_TOO_MANY_ARGS -> Reason.TOO_MANY_ARGS
            else -> throw IllegalArgumentException("Invalid EXECVE argv failure reason: $code")
        }

    private fun validateExecOperation(
        syscallName: String,
        execArgv: ExecArgvResolution,
    ) {
        val isExec = syscallName.equals("EXECVE", ignoreCase = true) || syscallName.equals("EXECVEAT", ignoreCase = true)
        require(isExec == (execArgv != ExecArgvResolution.NotApplicable)) {
            "EXECVE argv evidence operation mismatch for $syscallName"
        }
    }

    private fun writeString(
        output: DataOutputStream,
        value: String,
        limit: Int,
        label: String,
    ) {
        val encoded = value.toByteArray(Charsets.UTF_8)
        require(encoded.size <= limit) { "$label exceeds bound" }
        output.writeInt(encoded.size)
        output.write(encoded)
    }

    private fun readString(
        input: DataInputStream,
        limit: Int,
        label: String,
    ): String {
        val size = input.readInt()
        require(size in 0..limit) { "Invalid $label size: $size" }
        return decodeTraceUtf8(ByteArray(size).also(input::readFully))
    }
}
