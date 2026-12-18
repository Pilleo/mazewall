package io.mazewall.profiler.internal.engine
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeFileSystem
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.enforcer.api.MockNativeNetworking
import io.mazewall.enforcer.api.MockNativeProcess
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.SegmentPool
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.daemon.LoopAction
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.SeccompSessionHandler
import io.mazewall.platform.seccomp.daemon.SeccompStreamEnd
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.profiler.*
import io.mazewall.profiler.api.*
import io.mazewall.profiler.api.ObservationConstructorContract
import io.mazewall.profiler.ffi.HandshakeSession
import io.mazewall.profiler.ffi.ProfilerTransport
import io.mazewall.profiler.ffi.RealProfilerTransport
import io.mazewall.profiler.ffi.SeccompReplyResult
import io.mazewall.profiler.ffi.TransportNativeEngine
import io.mazewall.profiler.internal.TraceStreamEndWire
import io.mazewall.profiler.internal.engine.SyscallEventConstructorContract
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
    val sentEvents = mutableListOf<SyscallEvent<SyscallEventState.Resolved>>()
    var continueSent = false
    var errorSent = false
    val ioctlCalls = mutableListOf<Long>()
    val replyFlags = mutableListOf<Int>()
    var nextPollResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(1L)
    var nextReadResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(1L)
    var ackByte: Byte = PROTOCOL_ACK_BYTE
    var handshakeBytes: ByteArray? = null
    var handshakeWrites: Int = 0
    var rawPolls: Int = 0
    var nextWriteResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        LinuxNative.SyscallResult.Success(1L)
    var nextIoctlResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)

    val nativeEngine = MockNativeEngine().apply { syscallResult = LinuxNative.SyscallResult.Success(20_000L) }

    fun daemon(): ProfilerDaemonEngine = ProfilerDaemonEngine("/tmp/test.sock", this, MockReader(), engine = nativeEngine)

    context(arena: Arena)
    override fun sendTraceEvent(
        socketFd: FileDescriptor<*, FdState.Open, FdOwnership>,
        event: SyscallEvent<SyscallEventState.Resolved>,
    ) {
        sentEvents.add(event)
    }

    context(arena: Arena)
    override fun sendSeccompContinue(
        session: HandshakeSession.Success,
        resp: MemorySegment,
    ): SeccompReplyResult {
        continueSent = true
        return SeccompReplyResult.SENT
    }

    context(arena: Arena)
    override fun sendSeccompError(
        session: HandshakeSession.Failed,
        resp: MemorySegment,
        errorNr: Int,
    ): SeccompReplyResult {
        errorSent = true
        return SeccompReplyResult.SENT
    }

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
        return nextWriteResult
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
        if (request == SECCOMP_IOCTL_NOTIF_RECV) {
            arg.set(ValueLayout.JAVA_LONG, io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
            arg.set(ValueLayout.JAVA_INT, io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
            arg.set(ValueLayout.JAVA_INT, io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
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
            if (request == SECCOMP_IOCTL_NOTIF_SEND) {
                replyFlags.add(arg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
                return nextIoctlResult
            }
            if (request == SECCOMP_IOCTL_NOTIF_RECV) {
                val argSeg = MemorySegment.ofAddress(arg.address()).reinterpret(arg.byteSize())
                argSeg.set(ValueLayout.JAVA_LONG, io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                argSeg.set(ValueLayout.JAVA_INT, io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                argSeg.set(ValueLayout.JAVA_INT, io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                argSeg.set(ValueLayout.JAVA_LONG, io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)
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
    context(arena: io.mazewall.ffi.memory.NativeArena)
    override fun readStringFromProcess(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int,
    ): String? = "/tmp/test.txt"

    context(arena: io.mazewall.ffi.memory.NativeArena)
    override fun resolveLink(
        tid: Tid,
        link: String,
    ): String? = "/proc/1/cwd"
}
