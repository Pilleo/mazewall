package dev.mazewall.platform.socket

import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class SocketIoTest {
    @Test
    fun `writeFully retries short writes`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(8) }
            var calls = 0
            val memory =
                object : MockNativeMemory() {
                    override fun write(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        calls++
                        return LinuxNative.SyscallResult.Success(minOf(3L, count))
                    }
                }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            val res = SocketIo.writeFully(memory, fd, buf, 8)
            assertIs<LinuxNative.SyscallResult.Success<Long, *>>(res)
            assertEquals(8L, res.value)
            assertEquals(3, calls)
        }
    }

    @Test
    fun `writeFully returns zero immediately for zero-byte transfer`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(4) }
            var calls = 0
            val memory =
                object : MockNativeMemory() {
                    override fun write(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        calls++
                        return LinuxNative.SyscallResult.Success(count)
                    }
                }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            val res = SocketIo.writeFully(memory, fd, buf, 0L)
            assertIs<LinuxNative.SyscallResult.Success<Long, *>>(res)
            assertEquals(0L, res.value)
            assertEquals(0, calls)
        }
    }

    @Test
    fun `writeFully rejects negative length`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(4) }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            assertFailsWith<IllegalArgumentException> {
                SocketIo.writeFully(MockNativeMemory(), fd, buf, -1L)
            }
        }
    }

    @Test
    fun `writeFully retries EINTR and propagates non-EINTR errors`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(8) }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)

            var eintrCalls = 0
            val eintrThenSuccess =
                object : MockNativeMemory() {
                    override fun write(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        eintrCalls++
                        return if (eintrCalls == 1) {
                            LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                        } else {
                            LinuxNative.SyscallResult.Success(count)
                        }
                    }
                }
            val ok = SocketIo.writeFully(eintrThenSuccess, fd, buf, 8)
            assertIs<LinuxNative.SyscallResult.Success<Long, *>>(ok)
            assertEquals(8L, ok.value)
            assertEquals(2, eintrCalls)

            val fatal =
                object : MockNativeMemory() {
                    override fun write(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.EPIPE, -1L)
                }
            val err = SocketIo.writeFully(fatal, fd, buf, 8)
            assertIs<LinuxNative.SyscallResult.Error<*>>(err)
            assertEquals(NativeConstants.EPIPE, err.errno)
        }
    }

    @Test
    fun `writeFully fails closed with EIO on zero-length write`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(8) }
            val memory =
                object : MockNativeMemory() {
                    override fun write(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)
                }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            val res = SocketIo.writeFully(memory, fd, buf, 8)
            assertIs<LinuxNative.SyscallResult.Error<*>>(res)
            assertEquals(NativeConstants.EIO, res.errno)
        }
    }

    @Test
    fun `readFully assembles multi-chunk partial reads`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(10) }
            val chunks = ArrayDeque(listOf(3L, 4L, 3L))
            val offsets = mutableListOf<Long>()
            val memory =
                object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        offsets += count
                        return LinuxNative.SyscallResult.Success(chunks.removeFirst())
                    }
                }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            val res = SocketIo.readFully(memory, fd, buf, 10, Deadline.afterMillis(1_000L), readablePoll())
            assertIs<LinuxNative.SyscallResult.Success<Long, *>>(res)
            assertEquals(10L, res.value)
            assertEquals(listOf(10L, 7L, 3L), offsets)
        }
    }

    @Test
    fun `readFully retries EINTR on poll and read and propagates other errors`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(4) }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)

            var pollCalls = 0
            val eintrPoll = SocketPoll {
                pollCalls++
                if (pollCalls == 1) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                } else {
                    LinuxNative.SyscallResult.Success(1L)
                }
            }
            var readCalls = 0
            val eintrRead =
                object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        readCalls++
                        return if (readCalls == 1) {
                            LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                        } else {
                            LinuxNative.SyscallResult.Success(count)
                        }
                    }
                }
            val ok = SocketIo.readFully(eintrRead, fd, buf, 4, Deadline.afterMillis(1_000L), eintrPoll)
            assertIs<LinuxNative.SyscallResult.Success<Long, *>>(ok)
            assertEquals(4L, ok.value)
            assertEquals(3, pollCalls)
            assertEquals(2, readCalls)

            val pollErr = SocketIo.readFully(
                MockNativeMemory(),
                fd,
                buf,
                4,
                Deadline.afterMillis(1_000L),
                SocketPoll { LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L) },
            )
            assertIs<LinuxNative.SyscallResult.Error<*>>(pollErr)
            assertEquals(NativeConstants.EIO, pollErr.errno)

            val readErr = SocketIo.readFully(
                object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.ECONNRESET, -1L)
                },
                fd,
                buf,
                4,
                Deadline.afterMillis(1_000L),
                readablePoll(),
            )
            assertIs<LinuxNative.SyscallResult.Error<*>>(readErr)
            assertEquals(NativeConstants.ECONNRESET, readErr.errno)
        }
    }

    @Test
    fun `readFully fails closed on zero-length read`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(4) }
            val memory =
                object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L)
                }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            val res = SocketIo.readFully(memory, fd, buf, 4, Deadline.afterMillis(1_000L), readablePoll())
            assertIs<LinuxNative.SyscallResult.Error<*>>(res)
            assertEquals(NativeConstants.EIO, res.errno)
        }
    }

    @Test
    fun `readFully times out after a partial frame without calling a stalled read`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(4) }
            var reads = 0
            val memory =
                object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        reads++
                        return LinuxNative.SyscallResult.Success(1L)
                    }
                }
            var polls = 0
            val poll = SocketPoll {
                polls++
                if (polls == 1) {
                    LinuxNative.SyscallResult.Success(1L)
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            val res = SocketIo.readFully(memory, fd, buf, 4, Deadline.afterMillis(1_000L), poll)
            assertIs<LinuxNative.SyscallResult.Error<*>>(res)
            assertEquals(NativeConstants.ETIMEDOUT, res.errno)
            assertEquals(1, reads)
        }
    }

    @Test
    fun `readFully does not read when the deadline is already expired`() {
        NativeArena.ofConfined().use { arena ->
            val buf = with(arena) { allocate(4) }
            var reads = 0
            val memory =
                object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        reads++
                        return LinuxNative.SyscallResult.Success(count)
                    }
                }
            val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(7)
            val expired = Deadline.afterMillis(0L, nowNanoTime = 0L)
            val res = SocketIo.readFully(memory, fd, buf, 4, expired, readablePoll())
            assertIs<LinuxNative.SyscallResult.Error<*>>(res)
            assertEquals(NativeConstants.ETIMEDOUT, res.errno)
            assertEquals(0, reads)
        }
    }

    private fun readablePoll(): SocketPoll = SocketPoll { LinuxNative.SyscallResult.Success(1L) }
}
