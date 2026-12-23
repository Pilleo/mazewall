package io.mazewall.ffi.networking

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.SupervisorInstallTimeout
import io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel.ValidationPollOutcome
import io.mazewall.ffi.memory.SupervisorResponseSegment
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.writeByte
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.MethodSource
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.nio.ByteBuffer
import java.util.stream.Stream

@io.mazewall.platform.lifecycle.GuardProcessDescriptors
class SupervisorValidationChannelTest {
    private fun channel(
        native: NativeEngine,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = TestFileDescriptors.replace(7),
        timeoutMillis: Long = SupervisorInstallTimeout.DEFAULT_MILLIS,
    ): SupervisorValidationChannel = SupervisorValidationChannel(socketFd, native, timeoutMillis)

    @Test
    fun `validation socket is configured nonblocking before use`() {
        var configuredFlags = 0L
        val engine = object : MockNativeEngine() {
            override fun fcntl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                cmd: Int,
                arg: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (cmd == NativeConstants.F_SETFL) configuredFlags = arg
                return LinuxNative.SyscallResult.Success(0L)
            }
        }
        channel(engine).retire()

        assertTrue((configuredFlags and NativeConstants.O_NONBLOCK) != 0L)
    }

    @Test
    fun `sendExecRewriteAck reuses single preallocated native buffer across calls`() {
        val observedAddresses = mutableListOf<Long>()
        val observedBytes = mutableListOf<Byte>()
        val mockMemory =
            object : MockNativeMemory() {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: io.mazewall.ffi.memory.ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    assertEquals(1L, count)
                    observedAddresses += buf.address()
                    observedBytes += buf.readByte(0L)
                    return LinuxNative.SyscallResult.Success(1L)
                }
            }
        val mockEngine =
            MockNativeEngine(memory = mockMemory).apply {
                onPoll = { fds, _, _ ->
                    io.mazewall.ffi.memory.PollFdSegment
                        .of(fds)
                        .setRevents(NativeConstants.POLLOUT)
                    LinuxNative.SyscallResult.Success(1L)
                }
            }
        channel(mockEngine).retireAfter { ch ->
            ch.sendExecRewriteAck(true)
            ch.sendExecRewriteAck(false)
        }
        assertEquals(2, observedAddresses.size)
        assertEquals(observedAddresses[0], observedAddresses[1])
        assertEquals(listOf(1.toByte(), 0.toByte()), observedBytes)
    }

    @Test
    fun `constructor fails closed when fcntl nonblocking fails`() {
        val engine =
            object : MockNativeEngine() {
                override fun fcntl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    cmd: Int,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
            }
        assertThrows<IOException> { channel(engine) }
    }

    @Test
    fun `stalled validation peer is bounded by the installation deadline`() {
        val pollTimeouts = mutableListOf<Int>()
        val engine = MockNativeEngine().apply {
            onPoll = { _, _, timeout ->
                pollTimeouts += timeout
                if (pollTimeouts.size == 1) {
                    LinuxNative.SyscallResult.Success(0L)
                } else {
                    LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
                }
            }
        }
        val channel = channel(engine, timeoutMillis = 7L)

        val failure = assertThrows<java.io.IOException> { channel.inputStream.read() }

        assertTrue(failure.message.orEmpty().contains("timed out"))
        assertEquals(1, pollTimeouts.size)
        assertTrue(pollTimeouts.single() in 1..7)
        channel.retire()
    }

    @Test
    fun `repeated EINTR reads retain one absolute deadline`() {
        var reads = 0
        val memory = object : MockNativeMemory() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: io.mazewall.ffi.memory.ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                reads++
                return LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            }
        }
        val engine = MockNativeEngine(memory = memory).apply {
            onPoll = { fds, _, _ ->
                io.mazewall.ffi.memory.PollFdSegment
                    .of(fds)
                    .setRevents(NativeConstants.POLLIN)
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        val channel = channel(engine, timeoutMillis = 7L)

        val failure = assertThrows<IOException> { channel.inputStream.read() }

        assertTrue(failure.message.orEmpty().contains("timed out"))
        assertTrue(reads > 1)
        channel.retire()
    }

    @Test
    fun `idle request waits survive poll expiry after handshake and between requests`() {
        val chunks = ArrayDeque(listOf(byteArrayOf(0xAC.toByte()), requestId(41), requestId(42)))
        val polls = ArrayDeque(listOf(1L, 0L, 0L, 1L, 0L, 0L, 1L))
        val engine = MockNativeEngine(memory = scriptedMemory(chunks)).apply {
            onPoll = { fds, _, _ ->
                val count = polls.removeFirst()
                if (count > 0L) {
                    io.mazewall.ffi.memory.PollFdSegment
                        .of(fds)
                        .setRevents(NativeConstants.POLLIN)
                }
                LinuxNative.SyscallResult.Success(count)
            }
        }
        channel(engine, timeoutMillis = 50L).retireAfter { channel ->
            val input = DataInputStream(BufferedInputStream(channel.inputStream))
            assertEquals(0xAC, input.readUnsignedByte())
            assertEquals(41L, channel.readRequest(input, DataInputStream::readLong))
            assertEquals(42L, channel.readRequest(input, DataInputStream::readLong))
            assertTrue(polls.isEmpty())
        }
    }

    @Test
    fun `partially received request is bounded and idle wait observes shutdown`() {
        val engine = MockNativeEngine(memory = scriptedMemory(ArrayDeque(listOf(byteArrayOf(0))))).apply {
            val polls = ArrayDeque(listOf(1L, 0L))
            onPoll = { fds, _, _ ->
                val count = polls.removeFirst()
                if (count > 0L) {
                    io.mazewall.ffi.memory.PollFdSegment
                        .of(fds)
                        .setRevents(NativeConstants.POLLIN)
                }
                LinuxNative.SyscallResult.Success(count)
            }
        }
        channel(engine, timeoutMillis = 50L).retireAfter { channel ->
            val input = DataInputStream(BufferedInputStream(channel.inputStream))
            val incomplete = assertThrows<IOException> { channel.readRequest(input, DataInputStream::readLong) }
            assertTrue(incomplete.message.orEmpty().contains("timed out"))
            engine.onPoll = { _, _, _ ->
                channel.requestStop()
                LinuxNative.SyscallResult.Success(0L)
            }
            val stopped = assertThrows<IOException> { channel.readRequest(input, DataInputStream::readLong) }
            assertTrue(stopped.message.orEmpty().contains("owner terminated"))
        }
    }

    private fun requestId(id: Long): ByteArray = ByteBuffer.allocate(Long.SIZE_BYTES).putLong(id).array()

    private fun scriptedMemory(chunks: ArrayDeque<ByteArray>): MockNativeMemory =
        object : MockNativeMemory() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: io.mazewall.ffi.memory.ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val chunk = chunks.removeFirst()
                require(chunk.size <= count)
                chunk.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                return LinuxNative.SyscallResult.Success(chunk.size.toLong())
            }
        }

    @Test
    fun `sendResponse writes correct decision and error to native memory`() {
        var writtenFd: FileDescriptor<*, *, FdOwnership>? = null
        var writtenCount: Long? = null
        var capturedId: Long? = null
        var capturedDecision: Byte? = null
        var capturedErrorNr: Int? = null
        var capturedPath: String? = null

        val mockMemory = object : MockNativeMemory() {
            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: io.mazewall.ffi.memory.ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                writtenFd = fd
                writtenCount = count
                val resp = SupervisorResponseSegment.of(buf)
                capturedId = resp.getId()
                capturedDecision = resp.getDecision()
                capturedErrorNr = resp.getErrorNr()
                capturedPath = resp.getPath()
                return LinuxNative.SyscallResult.Success(count)
            }
        }

        val mockEngine = object : MockNativeEngine(memory = mockMemory) {}
        mockEngine.onPoll = { fds, _, _ ->
            io.mazewall.ffi.memory.PollFdSegment
                .of(fds)
                .setRevents(NativeConstants.POLLOUT)
            LinuxNative.SyscallResult.Success(1L)
        }
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(42)
        val channel = channel(mockEngine, socketFd)

        channel.sendResponse(1001L, 2.toByte(), 13, "/usr/bin/true")

        assertEquals(socketFd, writtenFd)
        assertEquals(Layouts.SUPERVISOR_RESPONSE_SIZE, writtenCount)
        assertEquals(1001L, capturedId)
        assertEquals(2.toByte(), capturedDecision)
        assertEquals(0, capturedErrorNr)
        assertEquals("/usr/bin/true", capturedPath)

        channel.sendResponse(1002L, 0.toByte(), 13, null)
        assertEquals(0.toByte(), capturedDecision)
        assertEquals(13, capturedErrorNr)

        // Clean up
        channel.retire()
    }

    @Test
    fun `sendExecRewriteAck writes the ack byte fully`() {
        var writtenCount: Long? = null
        var ack: Byte? = null
        val mockMemory = object : MockNativeMemory() {
            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: io.mazewall.ffi.memory.ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                writtenCount = count
                ack = buf.readByte(0)
                return LinuxNative.SyscallResult.Success(count)
            }
        }
        val engine = object : MockNativeEngine(memory = mockMemory) {}.apply {
            onPoll = { fds, _, _ ->
                io.mazewall.ffi.memory.PollFdSegment
                    .of(fds)
                    .setRevents(NativeConstants.POLLOUT)
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        val channel = channel(engine)
        channel.sendExecRewriteAck(true)
        assertEquals(1L, writtenCount)
        assertEquals(1.toByte(), ack)
        channel.retire()
    }

    @Test
    fun `sendExecRewriteAck(false) writes 0`() {
        var writtenCount: Long? = null
        var ack: Byte? = null
        val mockMemory = object : MockNativeMemory() {
            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: io.mazewall.ffi.memory.ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                writtenCount = count
                ack = buf.readByte(0)
                return LinuxNative.SyscallResult.Success(count)
            }
        }
        val engine = object : MockNativeEngine(memory = mockMemory) {}.apply {
            onPoll = { fds, _, _ ->
                io.mazewall.ffi.memory.PollFdSegment
                    .of(fds)
                    .setRevents(NativeConstants.POLLOUT)
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        val channel = channel(engine)
        channel.sendExecRewriteAck(false)
        assertEquals(1L, writtenCount)
        assertEquals(0.toByte(), ack)
        channel.retire()
    }

    @ParameterizedTest(name = "computePollTimeout({0}) == {1}")
    @CsvSource(
        value = [
            "null, 100",
            "0, null",
            "-5, null",
            "7, 7",
            "100, 100",
            "250, 100",
        ],
        nullValues = ["null"],
    )
    fun `computePollTimeout bounds waits to remaining deadline and stop interval`(
        remaining: Int?,
        expected: Int?,
    ) {
        assertEquals(expected, SupervisorValidationChannel.computePollTimeout(remaining))
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("pollClassificationCases")
    internal fun `classifyPollResult classifies readiness, timeouts, peer hangup, and errors`(
        label: String,
        result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        reventsRaw: Int,
        pollTimeout: Int,
        remaining: Int?,
        expected: ValidationPollOutcome,
    ) {
        val actual = SupervisorValidationChannel.classifyPollResult(
            result = result,
            reventsRaw = reventsRaw,
            expectedEvent = NativeConstants.POLLIN,
            pollTimeout = pollTimeout,
            remaining = remaining,
        )
        assertEquals(expected, actual, label)
    }

    @Test
    fun `ValidationPollOutcome failures produce expected IOExceptions without mutating thread interrupt flag`() {
        assertFalse(Thread.currentThread().isInterrupted)
        val interrupted = ValidationPollOutcome.Failure.Interrupted.toException()
        assertTrue(interrupted is InterruptedIOException)
        assertFalse(Thread.currentThread().isInterrupted)
        assertTrue(
            ValidationPollOutcome.Failure.OwnerTerminated
            .toException()
            .message
            .orEmpty()
            .contains("owner terminated"),
        )
        assertTrue(
            ValidationPollOutcome.Failure.TimedOut
            .toException()
            .message
            .orEmpty()
            .contains("timed out"),
        )
        assertTrue(
            ValidationPollOutcome.Failure.PeerClosed
            .toException()
            .message
            .orEmpty()
            .contains("peer closed"),
        )
        assertTrue(
            ValidationPollOutcome.Failure
                .PollError(NativeConstants.EIO)
                .toException()
                .message
                .orEmpty()
                .contains("validation poll errno=${NativeConstants.EIO}"),
        )
    }

    companion object {
        private fun okPoll(value: Long): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(value)

        private fun errPoll(errno: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(errno, -1L)

        @JvmStatic
        fun pollClassificationCases(): Stream<org.junit.jupiter.params.provider.Arguments> =
            Stream.of(
                org.junit.jupiter.params.provider.Arguments.of(
                    "zero ready on exact remaining deadline times out",
                    okPoll(0L),
                    0,
                    7,
                    7,
                    ValidationPollOutcome.Failure.TimedOut,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "zero ready with null deadline retries",
                    okPoll(0L),
                    0,
                    100,
                    null,
                    ValidationPollOutcome.Retry,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "zero ready before final deadline slice retries",
                    okPoll(0L),
                    0,
                    100,
                    250,
                    ValidationPollOutcome.Retry,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "POLLERR closes fail-closed",
                    okPoll(1L),
                    NativeConstants.POLLERR.toInt(),
                    100,
                    null,
                    ValidationPollOutcome.Failure.PeerClosed,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "POLLHUP closes fail-closed",
                    okPoll(1L),
                    NativeConstants.POLLHUP.toInt(),
                    100,
                    null,
                    ValidationPollOutcome.Failure.PeerClosed,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "POLLNVAL closes fail-closed",
                    okPoll(1L),
                    NativeConstants.POLLNVAL.toInt(),
                    100,
                    null,
                    ValidationPollOutcome.Failure.PeerClosed,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "POLLIN paired with POLLHUP drains buffered data before EOF",
                    okPoll(1L),
                    NativeConstants.POLLIN.toInt() or NativeConstants.POLLHUP.toInt(),
                    100,
                    null,
                    ValidationPollOutcome.Ready,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "ready count with zero revents fails closed without test-seam fallback",
                    okPoll(1L),
                    0,
                    100,
                    null,
                    ValidationPollOutcome.Failure.PeerClosed,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "matching revents is Ready",
                    okPoll(1L),
                    NativeConstants.POLLIN.toInt(),
                    100,
                    null,
                    ValidationPollOutcome.Ready,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "unrelated non-terminal revents fails closed instead of spinning",
                    okPoll(1L),
                    NativeConstants.POLLOUT.toInt(),
                    100,
                    null,
                    ValidationPollOutcome.Failure.PeerClosed,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "EINTR poll retries",
                    errPoll(NativeConstants.EINTR),
                    0,
                    100,
                    null,
                    ValidationPollOutcome.Retry,
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    "non-EINTR poll error returns PollError",
                    errPoll(NativeConstants.EIO),
                    0,
                    100,
                    null,
                    ValidationPollOutcome.Failure.PollError(NativeConstants.EIO),
                ),
            )
    }
}
