package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.syscall.ErrnoMapping
import java.io.IOException
import java.io.InterruptedIOException

/** Shared Loom-safe non-blocking read/write polling loops for subprocess pipes and Unix sockets. */
internal object SubprocessStreamIo {
    const val BUFFER_SIZE = 8192
    const val BYTE_MASK = 0xFF

    private sealed interface ReadStep {
        data class Bytes(
            val count: Int,
        ) : ReadStep

        data object Eof : ReadStep

        data object RetryImmediate : ReadStep

        data object WaitEagain : ReadStep
    }

    private sealed interface WriteStep {
        data class Written(
            val count: Int,
        ) : WriteStep

        data object RetryImmediate : WriteStep

        data object WaitEagain : WriteStep
    }

    init {
        val preloaded = arrayOf(
            ReadStep::class.java,
            ReadStep.Bytes::class.java,
            ReadStep.Eof::class.java,
            ReadStep.RetryImmediate::class.java,
            ReadStep.WaitEagain::class.java,
            WriteStep::class.java,
            WriteStep.Written::class.java,
            WriteStep.RetryImmediate::class.java,
            WriteStep.WaitEagain::class.java,
        )
        for (type in preloaded) {
            Class.forName(type.name)
        }
    }

    fun readSingleByte(readChunk: (ByteArray, Int, Int) -> Int): Int {
        val single = ByteArray(1)
        val count = readChunk(single, 0, 1)
        return if (count < 0) -1 else single[0].toInt() and BYTE_MASK
    }

    fun readWithPoller(
        engine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
        label: String,
        awaitReady: () -> Unit,
        mapExtraErrno: (Int) -> Nothing,
    ): Int {
        while (true) {
            if (Thread.currentThread().isInterrupted) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("Interrupted during $label read")
            }
            when (val step = tryReadNonBlocking(engine, fd, dest, off, chunkLen, label, mapExtraErrno)) {
                is ReadStep.Bytes -> return step.count
                ReadStep.Eof -> return -1
                ReadStep.RetryImmediate -> Unit
                ReadStep.WaitEagain -> awaitReady()
            }
        }
    }

    fun writeAllWithPoller(
        engine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        src: ByteArray,
        off: Int,
        len: Int,
        label: String,
        awaitReady: () -> Unit,
        mapExtraErrno: (Int) -> Nothing,
    ) {
        var cursor = off
        var remaining = len
        while (remaining > 0) {
            if (Thread.currentThread().isInterrupted) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("Interrupted during $label write")
            }
            val chunk = minOf(remaining, BUFFER_SIZE)
            when (val step = tryWriteOnce(engine, fd, src, cursor, chunk, mapExtraErrno)) {
                is WriteStep.Written -> {
                    cursor += step.count
                    remaining -= step.count
                }
                WriteStep.RetryImmediate -> Unit
                WriteStep.WaitEagain -> awaitReady()
            }
        }
    }

    fun ioException(
        kind: String,
        operation: String,
        errno: Int,
    ): IOException {
        val symbol = ErrnoMapping.getSymbolicName(errno)?.let { " ($it)" }.orEmpty()
        return IOException("$kind $operation failed with errno=$errno$symbol")
    }

    private fun tryReadNonBlocking(
        engine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
        label: String,
        mapExtraErrno: (Int) -> Nothing,
    ): ReadStep {
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(chunkLen.toLong())
            return when (val res = engine.memory.read(fd, buf, chunkLen.toLong())) {
                is LinuxNative.SyscallResult.Success -> copyReadBytes(buf, dest, off, chunkLen, label, res.value)
                is LinuxNative.SyscallResult.Error ->
                    when (res.errno) {
                        NativeConstants.EINTR -> ReadStep.RetryImmediate
                        NativeConstants.EAGAIN -> ReadStep.WaitEagain
                        else -> mapExtraErrno(res.errno)
                    }
            }
        }
    }

    private fun copyReadBytes(
        buf: ManagedSegment,
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
        label: String,
        bytesRead: Long,
    ): ReadStep {
        check(bytesRead in 0L..chunkLen.toLong()) { "Invalid $label read count $bytesRead for $chunkLen" }
        if (bytesRead == 0L) return ReadStep.Eof
        if (bytesRead == 1L) {
            dest[off] = buf.readByte(0L)
        } else {
            ManagedSegment.copy(buf, 0L, dest, off, bytesRead.toInt())
        }
        return ReadStep.Bytes(bytesRead.toInt())
    }

    private fun tryWriteOnce(
        engine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        src: ByteArray,
        off: Int,
        chunk: Int,
        mapExtraErrno: (Int) -> Nothing,
    ): WriteStep {
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(chunk.toLong())
            ManagedSegment.copy(src, off, buf, 0L, chunk)
            return when (val res = engine.memory.write(fd, buf, chunk.toLong())) {
                is LinuxNative.SyscallResult.Success -> {
                    if (res.value == 0L) WriteStep.RetryImmediate else WriteStep.Written(res.value.toInt())
                }
                is LinuxNative.SyscallResult.Error ->
                    when (res.errno) {
                        NativeConstants.EINTR -> WriteStep.RetryImmediate
                        NativeConstants.EAGAIN -> WriteStep.WaitEagain
                        NativeConstants.EPIPE -> throw IOException("Broken pipe")
                        else -> mapExtraErrno(res.errno)
                    }
            }
        }
    }
}
