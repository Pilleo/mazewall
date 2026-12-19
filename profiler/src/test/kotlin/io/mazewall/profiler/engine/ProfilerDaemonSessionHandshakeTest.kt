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
import io.mazewall.profiler.ffi.ProfilerTransport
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
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.channels.ClosedByInterruptException

@Isolated
@io.mazewall.platform.lifecycle.GuardProcessDescriptors
class ProfilerDaemonSessionHandshakeTest {
    @Test
    fun `test daemon handshake uses injected transport write`() {
        val transport = MockTransport()
        transport.nextWriteResult = LinuxNative.SyscallResult.Error(5, -1L)
        val engine = transport.daemon()

        engine.handleConnection(
            TestFileDescriptors
            .replace(10),
        )

        assertEquals(1, transport.handshakeWrites)
        assertTrue(transport.rawPolls > 0)
    }

    private class Driven(
        val result: NotifResult,
        val handler: ProfilerSessionHandler,
        val resolved: List<SyscallEvent<SyscallEventState.Resolved>>,
    )

    /** Runs one notification through the production reactor path with a locally completed preparation. */
    private fun drive(
        transport: MockTransport,
        reader: ProfilerMemoryReader = MockReader(),
        timeoutMillis: Long = 5_000L,
        onShutdown: (String) -> Unit = {},
    ): Driven {
        val socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        val preparation = RecordingPreparation(directProfilerPreparation(reader))
        val handler = ProfilerSessionHandler(socketFd, listenerFd, transport, mapOf(2 to "OPEN"), preparation, onShutdown = onShutdown)
        return NativeArena.ofConfined().use { arena ->
            with(arena) {
                val notif = allocate(Layouts.SECCOMP_NOTIF)
                val resp = allocate(Layouts.SECCOMP_NOTIF_RESP)
                notif.fillNotification()
                Driven(handler.driveNotification(notif, resp, listenerFd, socketFd, timeoutMillis), handler, preparation.events)
            }
        }
    }

    private fun sendCount(transport: MockTransport): Int = transport.ioctlCalls.count { it == SECCOMP_IOCTL_NOTIF_SEND }

    private fun Driven.ledgerHas(kind: Class<out SessionEvent>): Boolean = handler.ledger.dump().any { kind.isInstance(it) }

    private val continueFlag = NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()

    @Test
    fun `acknowledged notification hands resolved evidence to the listener and continues once`() {
        val transport = MockTransport()

        val driven = drive(transport)

        assertEquals(NotifResult.HANDLED, driven.result)
        val event = driven.resolved.single()
        assertEquals("OPEN", event.syscallName)
        assertEquals(Tid(456), event.tid)
        assertEquals(1, sendCount(transport))
        assertEquals(listOf(continueFlag), transport.replyFlags)
        assertFalse(driven.handler.state is ProfilerState.Terminated)
        for (kind in listOf(SessionEvent.Notified::class.java, SessionEvent.EventSent::class.java, SessionEvent.AckReceived::class.java, SessionEvent.ContinueReplied::class.java)) {
            assertTrue(driven.ledgerHas(kind), "Ledger should contain ${kind.simpleName}")
        }
    }

    @Test
    fun `missing ACK expires the notification with one denial and never continues`() {
        val transport = MockTransport().apply {
            nextReadResult = LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
        }

        val driven = drive(transport, timeoutMillis = 50L)

        assertEquals(NotifResult.TERMINATE, driven.result)
        assertTrue(driven.ledgerHas(SessionEvent.EventSent::class.java), "Event frame must be sent before ACK timeout")
        assertEquals(1, sendCount(transport))
        assertFalse(transport.replyFlags.contains(continueFlag), "A missing ACK must never continue the tracee")
        assertTrue(driven.handler.state is ProfilerState.Terminated)
        assertTrue(driven.ledgerHas(SessionEvent.ErrorReplied::class.java))
        assertFalse(driven.ledgerHas(SessionEvent.ContinueReplied::class.java))
    }

    @Test
    fun `control socket write failure terminates with one denial`() {
        val transport = MockTransport().apply { nextWriteResult = LinuxNative.SyscallResult.Error(5, -1L) }

        val driven = drive(transport)

        assertEquals(NotifResult.TERMINATE, driven.result)
        assertEquals(1, sendCount(transport))
        assertFalse(transport.replyFlags.contains(continueFlag))
        assertTrue(driven.handler.state is ProfilerState.Terminated)
        assertTrue(driven.ledgerHas(SessionEvent.ErrorReplied::class.java))
    }

    @Test
    fun `pass-through command continues the in-flight notification after the final ACK`() {
        var reads = 0
        val transport = object : MockTransport() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                ackByte = if (reads++ == 0) PASS_THROUGH_COMMAND_BYTE else PROTOCOL_ACK_BYTE
                return super.read(fd, buf, count)
            }
        }

        val driven = drive(transport)

        assertEquals(NotifResult.PASS_THROUGH, driven.result)
        assertEquals(2, reads)
        assertEquals(listOf(continueFlag), transport.replyFlags)
        assertTrue(driven.ledgerHas(SessionEvent.ContinueReplied::class.java))
    }

    @Test
    fun `shutdown accompanying the ACK is deferred until after continue`() {
        val transport = MockTransport().apply {
            handshakeBytes = byteArrayOf(PROTOCOL_ACK_BYTE, SHUTDOWN_COMMAND_BYTE)
            nextReadResult = LinuxNative.SyscallResult.Success(2L)
        }
        var continuesSentAtShutdown = -1

        val driven = drive(transport) { continuesSentAtShutdown = sendCount(transport) }

        assertEquals(NotifResult.HANDLED, driven.result)
        assertEquals(1, continuesSentAtShutdown, "Shutdown callback must run after CONTINUE is sent")
    }

    @ParameterizedTest
    @MethodSource("preparationFailures")
    fun `preparation failure terminates with one denial and publishes nothing`(failure: Exception) {
        val transport = MockTransport()
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? = throw failure

            context(arena: NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = null
        }

        val driven = drive(transport, reader)

        assertEquals(NotifResult.TERMINATE, driven.result)
        assertEquals(1, sendCount(transport))
        assertFalse(transport.replyFlags.contains(continueFlag))
        assertEquals(0, transport.handshakeWrites)
        assertTrue(driven.resolved.isEmpty())
        assertTrue(driven.handler.state is ProfilerState.Terminated)
    }

    @Test
    fun `JDK noise path is continued locally without publishing to the listener`() {
        val transport = MockTransport()
        val jdkPath = java.nio.file.Paths
            .get(System.getProperty("java.home"))
            .resolve("lib/rt.jar")
            .toAbsolutePath()
            .toString()
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? = jdkPath

            context(arena: NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = null
        }

        val driven = drive(transport, reader)

        assertEquals(NotifResult.HANDLED, driven.result)
        assertEquals(listOf(continueFlag), transport.replyFlags)
        assertEquals(0, transport.handshakeWrites, "Noise must not be sent to the listener")
        assertFalse(driven.ledgerHas(SessionEvent.EventSent::class.java))
    }

    companion object {
        @JvmStatic
        fun preparationFailures(): List<Exception> = listOf(IllegalArgumentException("structural"), IOException("recoverable"), InterruptedException("interrupted"))
    }

    @Test
    fun `test handleConnection restores interrupt status on InterruptedException`() {
        val transport = object : MockTransport() {
            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? {
                throw InterruptedException("Simulated interruption")
            }
        }
        val engine = transport.daemon()

        // Clear interrupt status if any
        Thread.interrupted()

        engine.handleConnection(
            TestFileDescriptors
            .replace(10),
        )

        assertTrue(Thread.currentThread().isInterrupted, "Thread interrupt status should be restored")
        // Clear interrupt status after test to avoid affecting other tests
        Thread.interrupted()
    }

    @Test
    fun `test handleConnection restores interrupt status on ClosedByInterruptException`() {
        val transport = object : MockTransport() {
            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? {
                throw ClosedByInterruptException()
            }
        }
        val engine = transport.daemon()

        // Clear interrupt status if any
        Thread.interrupted()

        engine.handleConnection(
            TestFileDescriptors
            .replace(10),
        )

        assertTrue(Thread.currentThread().isInterrupted, "Thread interrupt status should be restored")
        // Clear interrupt status after test to avoid affecting other tests
        Thread.interrupted()
    }

    @Test
    fun `expired notification reply (ENOENT) terminates session and records notification-gone`() {
        val transport = MockTransport().apply {
            nextIoctlResult = LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
        }

        val driven = drive(transport)

        assertEquals(1, sendCount(transport))
        assertTrue(driven.handler.state is ProfilerState.Terminated)
        val failure = driven.handler.ledger
            .dump()
            .filterIsInstance<SessionEvent.ReplyFailed>()
            .single()
        assertEquals("notification-gone", failure.operation)
        assertFalse(driven.ledgerHas(SessionEvent.ContinueReplied::class.java))
    }

    @Test
    fun `kernel replies retry repeated EINTR before succeeding`() {
        var attempts = 0
        val transport = MockTransport().apply {
            onNotifSend = {
                attempts++
                if (attempts < 4) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }

        val driven = drive(transport)

        assertEquals(NotifResult.HANDLED, driven.result)
        assertEquals(4, attempts)
        assertEquals(4, sendCount(transport))
        assertTrue(driven.ledgerHas(SessionEvent.ContinueReplied::class.java))
    }

    @Test
    fun `failed kernel reply (EPERM) terminates session and records SECCOMP_IOCTL_NOTIF_SEND failure`() {
        val transport = MockTransport().apply {
            nextIoctlResult = LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
        }

        val driven = drive(transport)

        assertEquals(1, sendCount(transport))
        assertTrue(driven.handler.state is ProfilerState.Terminated)
        val failure = driven.handler.ledger
            .dump()
            .filterIsInstance<SessionEvent.ReplyFailed>()
            .single()
        assertEquals("SECCOMP_IOCTL_NOTIF_SEND", failure.operation)
        assertEquals(NativeConstants.EPERM, failure.errno)
        assertFalse(driven.ledgerHas(SessionEvent.ContinueReplied::class.java))
    }

    @Test
    fun `interrupted listener setup closes the socket and listener exactly once`() {
        val socket = TestFileDescriptors.adopt(10, FileDescriptorRole.UnixSocket)
        val listener = TestFileDescriptors.adopt(20, FileDescriptorRole.SeccompNotif)
        val closedFds = mutableListOf<Int>()
        val interruptListenerSetup: (FileDescriptor<*, FdState.Open, FdOwnership>) -> Unit = { fd ->
            if (fd === listener) throw InterruptedException("Injected listener setup interruption")
        }
        val transport = object : MockTransport(beforeSetFlags = interruptListenerSetup) {
            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> = listener

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                closedFds.add(fd.value)
            }

            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)
        }

        try {
            transport.daemon().handleConnection(socket)

            assertTrue(Thread.currentThread().isInterrupted, "Listener setup should have interrupted the reactor thread")
            assertEquals(listOf(socket.value, listener.value).sorted(), closedFds.sorted())
        } finally {
            Thread.interrupted()
        }
    }
}
