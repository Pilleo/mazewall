package dev.mazewall.platform.socket

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.util.concurrent.TimeoutException
import java.util.stream.Stream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class NonblockingUnixStreamTest {
    private val socket = TestFileDescriptors.adopt(10, FileDescriptorRole.UnixSocket)

    private class FakeRaw(
        private val onFcntl: (Int, Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ ->
            LinuxNative.SyscallResult.Success(0L)
        },
        private val onPoll: (PollFdSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { pfd, _ ->
            pfd.setRevents(pfd.getEvents())
            LinuxNative.SyscallResult.Success(1L)
        },
    ) : RawSyscallOperations {
        val fcntlCalls = mutableListOf<Pair<Int, Long>>()
        val observedReventsBeforePoll = mutableListOf<Short>()
        val observedPollAddresses = mutableListOf<Long>()

        override fun fcntl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            cmd: Int,
            arg: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            fcntlCalls += cmd to arg
            return onFcntl(cmd, arg)
        }

        override fun poll(
            fds: ManagedSegment,
            nfds: Long,
            timeout: Int,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            observedPollAddresses += fds.address()
            val pfd = PollFdSegment.of(fds)
            observedReventsBeforePoll += pfd.getRevents()
            return onPoll(pfd, timeout)
        }

        override fun syscall(
            nr: Long,
            a1: NativeArg,
            a2: NativeArg,
            a3: NativeArg,
            a4: NativeArg,
            a5: NativeArg,
            a6: NativeArg,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = error("unused")

        override fun syscall4(
            nr: Long,
            a1: NativeArg,
            a2: NativeArg,
            a3: NativeArg,
            a4: NativeArg,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = error("unused")

        override fun ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            request: Long,
            arg: ManagedSegment,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = error("unused")

        override fun ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            request: Long,
            arg: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = error("unused")
    }

    private class FakeMemory(
        private val onWrite: (ManagedSegment, Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, count ->
            LinuxNative.SyscallResult.Success(count)
        },
        private val onRead: (ManagedSegment, Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ ->
            LinuxNative.SyscallResult.Success(0L)
        },
        private val onWritev: (ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ ->
            LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
        },
    ) : NativeMemory {
        override fun writev(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            iov: ManagedSegment,
            iovcnt: Int,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = onWritev(iov, iovcnt)

        override fun write(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = onWrite(buf, count)

        override fun read(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = onRead(buf, count)

        override fun processVmReadv(
            pid: Pid,
            localIov: ManagedSegment,
            liovcnt: Long,
            remoteIov: ManagedSegment,
            riovcnt: Long,
            flags: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = error("unused")

        override fun processVmWritev(
            pid: Pid,
            localIov: ManagedSegment,
            liovcnt: Long,
            remoteIov: ManagedSegment,
            riovcnt: Long,
            flags: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = error("unused")

        context(arena: dev.mazewall.ffi.memory.NativeArena)
        override fun newSockFProg(filters: List<dev.mazewall.platform.seccomp.BpfInstruction>): ManagedSegment = error("unused")
    }

    @ParameterizedTest(name = "expected={0} revents={1} => {2}")
    @MethodSource("pollCases")
    fun `isPollEventReady enforces authoritative revents semantics`(
        expected: Short,
        revents: Int,
        ready: Boolean,
    ) {
        assertEquals(ready, NonblockingUnixStream.isPollEventReady(revents, expected))
    }

    @Test
    fun `setNonblocking propagates F_GETFL failure without calling F_SETFL`() {
        val raw = FakeRaw(onFcntl = { _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L) })
        val result = NonblockingUnixStream.setNonblocking(raw, socket)
        assertIs<LinuxNative.SyscallResult.Error<*>>(result)
        assertEquals(NativeConstants.EBADF, result.errno)
        assertEquals(listOf(NativeConstants.F_GETFL to 0L), raw.fcntlCalls)
    }

    @Test
    fun `setNonblocking preserves existing flags and adds O_NONBLOCK`() {
        val existing = 0x02L
        val raw = FakeRaw(onFcntl = { cmd, _ ->
            if (cmd == NativeConstants.F_GETFL) LinuxNative.SyscallResult.Success(existing) else LinuxNative.SyscallResult.Success(0L)
        })
        val result = NonblockingUnixStream.setNonblocking(raw, socket)
        assertIs<LinuxNative.SyscallResult.Success<*, *>>(result)
        assertEquals(
            listOf(NativeConstants.F_GETFL to 0L, NativeConstants.F_SETFL to (existing or NativeConstants.O_NONBLOCK)),
            raw.fcntlCalls,
        )
    }

    @Test
    fun `awaitReady resets revents before each poll iteration and retries EINTR and idle`() {
        var polls = 0
        val raw = FakeRaw(onPoll = { pfd, _ ->
            polls++
            when (polls) {
                1 -> {
                    pfd.setRevents(NativeConstants.POLLERR)
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                }
                2 -> {
                    pfd.setRevents(NativeConstants.POLLHUP)
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> {
                    pfd.setRevents(NativeConstants.POLLIN)
                    LinuxNative.SyscallResult.Success(1L)
                }
            }
        })
        val stream = NonblockingUnixStream(raw, FakeMemory(), socket, pollSliceMillis = 5)
        stream.awaitReady(
            event = NativeConstants.POLLIN,
            deadline = Deadline.afterMillis(1_000),
            checkAbort = {},
            onTimeout = { throw TimeoutException() },
            onPollFailure = { throw IOException(it) },
        )
        assertEquals(3, polls)
        assertEquals(listOf<Short>(0, 0, 0), raw.observedReventsBeforePoll)
    }

    @Test
    fun `awaitReady reuses caller-provided PollFdSegment without reallocating across retries`() {
        var polls = 0
        val raw = FakeRaw(onPoll = { pfd, _ ->
            polls++
            when (polls) {
                1 -> LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                2 -> LinuxNative.SyscallResult.Success(0L)
                else -> {
                    pfd.setRevents(NativeConstants.POLLIN)
                    LinuxNative.SyscallResult.Success(1L)
                }
            }
        })
        val stream = NonblockingUnixStream(raw, FakeMemory(), socket, pollSliceMillis = 5)
        NativeArena.ofShared().use { sharedArena ->
            val reusable = sharedArena.allocate(Layouts.POLLFD)
            val expectedAddress = reusable.address()
            stream.awaitReady(
                event = NativeConstants.POLLIN,
                deadline = Deadline.afterMillis(1_000),
                checkAbort = {},
                onTimeout = { throw TimeoutException() },
                onPollFailure = { throw IOException(it) },
                reusablePollFd = reusable,
            )
            assertEquals(3, polls)
            assertEquals(listOf(expectedAddress, expectedAddress, expectedAddress), raw.observedPollAddresses)
            assertEquals(listOf<Short>(0, 0, 0), raw.observedReventsBeforePoll)
        }
    }

    @Test
    fun `writeAll handles short writes, EAGAIN, and EINTR`() {
        val payload = byteArrayOf(10, 20, 30, 40, 50)
        val received = ArrayList<Byte>()
        var step = 0
        val memory = FakeMemory(onWrite = { buf, count ->
            step++
            when (step) {
                1 -> LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                2 -> LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                3 -> {
                    val chunk = ByteArray(2)
                    ManagedSegment.copy(buf, 0L, chunk, 0, 2)
                    received += chunk.toList()
                    LinuxNative.SyscallResult.Success(2L)
                }
                else -> {
                    val chunk = ByteArray(count.toInt())
                    ManagedSegment.copy(buf, 0L, chunk, 0, count.toInt())
                    received += chunk.toList()
                    LinuxNative.SyscallResult.Success(count)
                }
            }
        })
        val stream = NonblockingUnixStream(FakeRaw(), memory, socket)
        stream.writeAll(
            bytes = payload,
            deadline = Deadline.afterMillis(1_000),
            checkAbort = {},
            onTimeout = { throw TimeoutException() },
            onIoFailure = { throw IOException(it) },
        )
        assertContentEquals(payload, received.toByteArray())
    }

    @Test
    fun `writeVectored performs optimistic writev and handles short write across header and payload`() {
        val header = byteArrayOf(1, 2, 3, 4)
        val payload = byteArrayOf(5, 6, 7, 8, 9)
        var polls = 0
        val raw = FakeRaw(onPoll = { pfd, _ ->
            polls++
            pfd.setRevents(pfd.getEvents())
            LinuxNative.SyscallResult.Success(1L)
        })
        val seenIovcnt = mutableListOf<Int>()
        var step = 0
        val memory = FakeMemory(onWritev = { _, iovcnt ->
            step++
            seenIovcnt += iovcnt
            when (step) {
                1 -> LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                2 -> LinuxNative.SyscallResult.Success(2L) // mid-header
                3 -> LinuxNative.SyscallResult.Success(4L) // crosses into payload
                else -> LinuxNative.SyscallResult.Success(3L) // remainder of payload
            }
        })
        val stream = NonblockingUnixStream(raw, memory, socket)
        stream.writeVectored(
            header = header,
            payload = payload,
            deadline = Deadline.afterMillis(1_000),
            checkAbort = {},
            onTimeout = { throw TimeoutException() },
            onIoFailure = { throw IOException(it) },
        )
        assertEquals(listOf(2, 2, 2, 1), seenIovcnt)
        assertEquals(1, polls, "poll must run only after EAGAIN")
    }

    @Test
    fun `readExact distinguishes idle EOF from mid-frame EOF`() {
        val idleStream = NonblockingUnixStream(FakeRaw(), FakeMemory(), socket)
        assertFailsWith<IdleClosed> {
            idleStream.readExact(
                size = 4,
                deadline = Deadline.afterMillis(1_000),
                idleAllowed = true,
                checkAbort = {},
                onTimeout = { throw TimeoutException() },
                onIdlePeerClosed = { throw IdleClosed() },
                onIoFailure = { throw IOException(it) },
            )
        }

        var readCalls = 0
        val partialMemory = FakeMemory(onRead = { buf, _ ->
            readCalls++
            if (readCalls == 1) {
                ManagedSegment.copy(byteArrayOf(7, 8), 0, buf, 0L, 2)
                LinuxNative.SyscallResult.Success(2L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        })
        val partialStream = NonblockingUnixStream(FakeRaw(), partialMemory, socket)
        assertFailsWith<IOException> {
            partialStream.readExact(
                size = 4,
                deadline = Deadline.afterMillis(1_000),
                idleAllowed = true,
                checkAbort = {},
                onTimeout = { throw TimeoutException() },
                onIdlePeerClosed = { throw IdleClosed() },
                onIoFailure = { throw IOException(it) },
            )
        }
    }

    @Test
    fun `readExact drains buffered bytes on POLLIN POLLERR POLLHUP and fails closed on subsequent ECONNRESET`() {
        val revents25 = (NativeConstants.POLLIN.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt()).toShort()
        val raw = FakeRaw(onPoll = { pfd, _ ->
            pfd.setRevents(revents25)
            LinuxNative.SyscallResult.Success(1L)
        })
        var readCalls = 0
        val payload = byteArrayOf(11, 22, 33, 44)
        val memory = FakeMemory(onRead = { buf, _ ->
            readCalls++
            if (readCalls == 1) {
                ManagedSegment.copy(payload, 0, buf, 0L, payload.size)
                LinuxNative.SyscallResult.Success(payload.size.toLong())
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.ECONNRESET, -1L)
            }
        })
        val stream = NonblockingUnixStream(raw, memory, socket)
        val drained =
            stream.readExact(
                size = payload.size,
                deadline = Deadline.afterMillis(1_000),
                idleAllowed = false,
                checkAbort = {},
                onTimeout = { throw TimeoutException() },
                onIdlePeerClosed = { throw IdleClosed() },
                onIoFailure = { throw IOException(it) },
            )
        assertContentEquals(payload, drained)

        val failure =
            assertFailsWith<IOException> {
                stream.readExact(
                    size = 4,
                    deadline = Deadline.afterMillis(1_000),
                    idleAllowed = false,
                    checkAbort = {},
                    onTimeout = { throw TimeoutException() },
                    onIdlePeerClosed = { throw IdleClosed() },
                    onIoFailure = { throw IOException(it) },
                )
            }
        assertEquals("transfer errno=${NativeConstants.ECONNRESET}", failure.message)
    }

    private class IdleClosed : RuntimeException()

    companion object {
        @JvmStatic
        fun pollCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(NativeConstants.POLLIN, NativeConstants.POLLIN.toInt(), true),
                Arguments.of(NativeConstants.POLLOUT, NativeConstants.POLLOUT.toInt(), true),
                Arguments.of(NativeConstants.POLLIN, NativeConstants.POLLIN.toInt() or NativeConstants.POLLHUP.toInt(), true),
                Arguments.of(NativeConstants.POLLOUT, NativeConstants.POLLOUT.toInt() or NativeConstants.POLLHUP.toInt(), false),
                Arguments.of(NativeConstants.POLLIN, NativeConstants.POLLHUP.toInt(), false),
                Arguments.of(NativeConstants.POLLIN, NativeConstants.POLLIN.toInt() or NativeConstants.POLLERR.toInt(), true),
                Arguments.of(
                    NativeConstants.POLLIN,
                    NativeConstants.POLLIN.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt(),
                    true,
                ),
                Arguments.of(NativeConstants.POLLIN, NativeConstants.POLLERR.toInt(), false),
                Arguments.of(NativeConstants.POLLIN, NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt(), false),
                Arguments.of(NativeConstants.POLLIN, NativeConstants.POLLIN.toInt() or NativeConstants.POLLNVAL.toInt(), false),
                Arguments.of(NativeConstants.POLLOUT, NativeConstants.POLLOUT.toInt() or NativeConstants.POLLERR.toInt(), false),
                Arguments.of(NativeConstants.POLLOUT, NativeConstants.POLLERR.toInt(), false),
                Arguments.of(NativeConstants.POLLOUT, NativeConstants.POLLNVAL.toInt(), false),
                Arguments.of(NativeConstants.POLLIN, 0, false),
                Arguments.of(NativeConstants.POLLOUT, NativeConstants.POLLIN.toInt(), false),
            )
    }
}
