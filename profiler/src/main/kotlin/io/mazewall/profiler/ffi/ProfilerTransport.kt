package io.mazewall.profiler.ffi

import io.mazewall.ffi.memory.ConfinedSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.native
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeMemory
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import java.lang.foreign.MemorySegment

/** Native-only bridge for the shared reactor; injected transport operations remain authoritative. */
internal class TransportNativeEngine(
    transport: ProfilerTransport,
    delegate: NativeEngine,
) : NativeEngine by delegate {
    override val raw: RawSyscallOperations = transport.raw
    override val memory: NativeMemory = object : NativeMemory by delegate.memory {
        override fun read(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = transport.read(fd, buf.native, count).asUnhandled()

        override fun write(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = transport.write(fd, buf.native, count).asUnhandled()
    }
}

/**
 * Low-level interface for raw POSIX-like polling and I/O.
 */
internal interface NativeIoOperations {
    val raw: RawSyscallOperations

    fun poll(
        fds: MemorySegment,
        nfds: Long,
        timeout: Int,
    ): LinuxNative.SyscallResult<Long, *>

    fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, *>

    fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, *>

    fun recv(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        len: Long,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, *>

    fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: MemorySegment,
    ): LinuxNative.SyscallResult<Long, *>

    fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>)
}

/** Managed-segment adapter used by the shared nonblocking reactor exchange. */
internal fun NativeIoOperations.controlMemory(): NativeMemory =
    object : NativeMemory by LinuxNative.snapshot().memory {
    override fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = this@controlMemory.read(fd, buf.native, count).asUnhandled()

    override fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = this@controlMemory.write(fd, buf.native, count).asUnhandled()
}

private fun LinuxNative.SyscallResult<Long, *>.asUnhandled(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
    when (this) {
        is LinuxNative.SyscallResult.Success -> LinuxNative.SyscallResult.Success(value, descriptorReceipts, nextDescriptorReceipt)
        is LinuxNative.SyscallResult.Error -> LinuxNative.SyscallResult.Error(errno, rawValue)
    }

/**
 * Interface for socket creation and connection handling.
 */
internal typealias SocketLifecycleManager = io.mazewall.platform.socket.SocketManager

/**
 * Legacy composite interface for communicating with the parent JVM and receiving file descriptors.
 */
internal interface ProfilerTransport :
    NativeIoOperations,
    SocketLifecycleManager

/**
 * Real implementation of [ProfilerTransport] using standard Linux syscalls.
 */

internal object RealProfilerTransport : ProfilerTransport by NativeProfilerTransport(LinuxNative, io.mazewall.platform.socket.RealSocketManager)

internal class NativeProfilerTransport(
    private val engine: NativeEngine,
    private val sockets: io.mazewall.platform.socket.SocketManager,
) : ProfilerTransport,
    SocketLifecycleManager by sockets {
    override val raw: RawSyscallOperations get() = engine.raw

    override fun poll(
        fds: MemorySegment,
        nfds: Long,
        timeout: Int,
    ): LinuxNative.SyscallResult<Long, *> = raw.poll(ConfinedSegment(fds), nfds, timeout)

    override fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, *> = engine.memory.read(fd, ConfinedSegment(buf), count)

    override fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, *> = engine.memory.write(fd, ConfinedSegment(buf), count)

    override fun recv(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        len: Long,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, *> = engine.networking.recv(sockfd, ConfinedSegment(buf), len, flags)

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: MemorySegment,
    ): LinuxNative.SyscallResult<Long, *> = raw.ioctl(fd, request, ConfinedSegment(arg))

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
        sockets.close(fd)
    }
}
