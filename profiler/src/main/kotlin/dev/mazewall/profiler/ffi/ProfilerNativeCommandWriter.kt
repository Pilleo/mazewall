package dev.mazewall.profiler.ffi

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.seccomp.daemon.SeccompStreamEnd
import dev.mazewall.platform.socket.NonblockingUnixStream
import dev.mazewall.profiler.internal.TraceStreamEndWire

/** Owns the short-lived native buffer used for one-byte profiler control commands. */
internal object ProfilerNativeCommandWriter {
    /** Forces class resolution before a process-wide seccomp filter can block lazy loading. */
    fun preload() = Unit

    /** One nonblocking write: failure/short delivery leaves the listener's evidence incomplete. */
    fun writeStreamEnd(
        io: NativeIoOperations,
        socket: FileDescriptor<*, FdState.Open, FdOwnership>,
        reason: SeccompStreamEnd,
    ) {
        NonblockingUnixStream.setNonblocking(io.raw, socket).getOrThrow("set trace socket nonblocking")
        val bytes = TraceStreamEndWire.encode(reason)
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(bytes.size.toLong())
            ManagedSegment.copy(bytes, 0, buffer, 0, bytes.size)
            val written = io.write(socket, buffer.unwrap, bytes.size.toLong()).getOrThrow("write trace terminal record")
            check(written == bytes.size.toLong()) { "Short trace terminal record" }
        }
    }

    fun writeByte(
        memory: NativeMemory,
        socket: FileDescriptor<FileDescriptorRole, FdState.Open, FdOwnership>,
        command: Byte,
    ): LinuxNative.SyscallResult<Long, *> =
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(1)
            ManagedSegment.copy(byteArrayOf(command), 0, buffer, 0, 1)
            memory.write(socket, buffer, 1)
        }
}
