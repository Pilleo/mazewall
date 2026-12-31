package dev.mazewall.profiler.internal.engine
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.enforcer.api.MockNativeNetworking
import dev.mazewall.enforcer.api.MockNativeProcess
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.SegmentPool
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.LoopAction
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.SeccompSessionHandler
import dev.mazewall.platform.seccomp.daemon.SeccompStreamEnd
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.ffi.ProfilerTransport
import dev.mazewall.profiler.ffi.TransportNativeEngine
import dev.mazewall.profiler.internal.TraceStreamEndWire
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.Isolated
import java.io.IOException
import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.channels.ClosedByInterruptException

internal open class MockTransport(
    beforeSetFlags: (FileDescriptor<*, FdState.Open, FdOwnership>) -> Unit = {},
) : ProfilerTransport {
    val ioctlCalls = mutableListOf<Long>()
    val replyFlags = mutableListOf<Int>()
    var nextPollResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(1L)
    var nextReadResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(1L)
    var ackByte: Byte = PROTOCOL_ACK_BYTE
    var handshakeBytes: ByteArray? = null
    var handshakeWrites: Int = 0
    var rawPolls: Int = 0

    /** Overrides the write outcome; when null every write is accepted in full. */
    var nextWriteResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? = null
    var nextIoctlResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)
    var onNotifIdValid: (() -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null
    var onNotifSend: (() -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>)? = null

    val nativeEngine = MockNativeEngine().apply { syscallResult = LinuxNative.SyscallResult.Success(20_000L) }

    fun daemon(connectionExecutor: java.util.concurrent.ExecutorService? = null): ProfilerDaemonEngine =
        ProfilerDaemonEngine(
            socketPath = "/tmp/test.sock",
            transport = this,
            engine = nativeEngine,
            connectionExecutor = connectionExecutor,
        )

    override fun read(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        nextReadResult.also {
        if (it is LinuxNative.SyscallResult.Success && it.value > 0) {
            handshakeBytes?.forEachIndexed { index, byte ->
                buf.set(ValueLayout.JAVA_BYTE, index.toLong(), byte)
            } ?: buf.set(ValueLayout.JAVA_BYTE, 0L, ackByte)
        }
    }

    override fun write(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        count: Long,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        handshakeWrites++
        return nextWriteResult ?: LinuxNative.SyscallResult.Success(count)
    }

    override fun recv(
        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: MemorySegment,
        len: Long,
        flags: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(len)

    override fun poll(
        fds: MemorySegment,
        nfds: Long,
        timeout: Int,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        return nextPollResult
    }

    override fun ioctl(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        request: Long,
        arg: MemorySegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        ioctlCalls.add(request)
        if (request == NativeConstants.SECCOMP_IOCTL_NOTIF_RECV) {
            arg.set(ValueLayout.JAVA_LONG, dev.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
            arg.set(ValueLayout.JAVA_INT, dev.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
            arg.set(ValueLayout.JAVA_INT, dev.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
        }
        return LinuxNative.SyscallResult.Success(0L)
    }

    override val raw = object : RawSyscallOperations {
        override fun poll(
            fds: ManagedSegment,
            nfds: Long,
            timeout: Int,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            rawPolls++
            System.err.println("[MOCK] poll nfds=$nfds nextPollResult=$nextPollResult")
            if (nextPollResult is LinuxNative.SyscallResult.Success && (nextPollResult as LinuxNative.SyscallResult.Success).value > 0) {
                val fdsSeg = MemorySegment.ofAddress(fds.address()).reinterpret(fds.byteSize())
                val requested = fdsSeg.get(ValueLayout.JAVA_SHORT, 4L).toInt()
                val ready = if ((requested and NativeConstants.POLLOUT.toInt()) != 0) {
                    NativeConstants.POLLOUT
                } else {
                    NativeConstants.POLLIN
                }
                fdsSeg.set(ValueLayout.JAVA_SHORT, 6L, ready)
                System.err.println("[MOCK] set revents=$ready at offset 6")
            }
            return nextPollResult
        }

        override fun ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            request: Long,
            arg: ManagedSegment,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            ioctlCalls.add(request)
            if (request == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                return onNotifIdValid?.invoke() ?: LinuxNative.SyscallResult.Success(0L)
            }
            if (request == NativeConstants.SECCOMP_IOCTL_NOTIF_SEND) {
                replyFlags.add(arg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
                return onNotifSend?.invoke() ?: nextIoctlResult
            }
            if (request == NativeConstants.SECCOMP_IOCTL_NOTIF_RECV) {
                val argSeg = MemorySegment.ofAddress(arg.address()).reinterpret(arg.byteSize())
                argSeg.set(ValueLayout.JAVA_LONG, dev.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                argSeg.set(ValueLayout.JAVA_INT, dev.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                argSeg.set(ValueLayout.JAVA_INT, dev.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                argSeg.set(ValueLayout.JAVA_LONG, dev.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)
            }
            return LinuxNative.SyscallResult.Success(0L)
        }

        override fun ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            request: Long,
            arg: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

        override fun fcntl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            cmd: Int,
            arg: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            if (cmd == NativeConstants.F_SETFL) beforeSetFlags(fd)
            return nativeEngine.raw.fcntl(fd, cmd, arg)
        }

        override fun syscall(
            nr: Long,
            a1: NativeArg,
            a2: NativeArg,
            a3: NativeArg,
            a4: NativeArg,
            a5: NativeArg,
            a6: NativeArg,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = nativeEngine.raw.syscall(nr, a1, a2, a3, a4, a5, a6)

        override fun syscall4(
            nr: Long,
            a1: NativeArg,
            a2: NativeArg,
            a3: NativeArg,
            a4: NativeArg,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = nativeEngine.raw.syscall4(nr, a1, a2, a3, a4)
    }

    override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        TestFileDescriptors
        .replace(99)

    override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        TestFileDescriptors
            .replace(100)

    override fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        TestFileDescriptors
        .replace(101)

    override fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): Boolean = true

    open override fun recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? =
        TestFileDescriptors
        .replace(20)

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {}
}

internal class MockReader : ProfilerMemoryReader {
    context(arena: dev.mazewall.ffi.memory.NativeArena)
    override fun readStringFromProcess(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int,
    ): String? = "/tmp/test.txt"

    context(arena: dev.mazewall.ffi.memory.NativeArena)
    override fun resolveLink(
        tid: Tid,
        link: String,
    ): String? = "/proc/1/cwd"
}
