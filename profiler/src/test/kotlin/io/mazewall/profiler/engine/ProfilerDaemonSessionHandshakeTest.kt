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

    @Test
    fun `test handleActiveListener - success path`() {
        val transport = MockTransport()
        // Mock successful poll and read returning ACK
        transport.nextPollResult = LinuxNative.SyscallResult.Success(1L)
        transport.nextReadResult = LinuxNative.SyscallResult.Success(1L)
        transport.ackByte = PROTOCOL_ACK_BYTE

        val reader = MockReader()
        val syscallMap = mapOf(2 to "OPEN")
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            reader,
            syscallMap,
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    val ok = with(arena) {
                        handler.processNotification(notif, resp, listenerFd, socketFd)
                    }

                    assertEquals(io.mazewall.platform.seccomp.daemon.NotifResult.HANDLED, ok)
                    assertEquals(1, transport.sentEvents.size)
                    assertEquals("OPEN", transport.sentEvents[0].syscallName)
                    assertEquals(Tid(456), transport.sentEvents[0].tid)
                    assertTrue(transport.continueSent, "Should have called sendSeccompContinue")
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test handshake - handler sends error on ACK timeout`() {
        val transport = MockTransport()
        transport.nextPollResult = LinuxNative.SyscallResult.Success(0L)

        val reader = MockReader()
        val syscallMap = mapOf(2 to "OPEN")
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            reader,
            syscallMap,
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    val ok = with(arena) {
                        handler.processNotification(notif, resp, listenerFd, socketFd)
                    }

                    assertEquals(io.mazewall.platform.seccomp.daemon.NotifResult.TERMINATE, ok)
                    assertFalse(transport.continueSent, "Should NOT have sent CONTINUE on handshake failure")
                    assertTrue(transport.errorSent, "Should have sent seccomp error on handshake failure")
                    assertTrue(handler.state is ProfilerState.Terminated, "State should be Terminated")
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test handshake - pass-through continues current notification after ACK`() {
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
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)

        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            MockReader(),
            mapOf(2 to "OPEN"),
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    val result = with(arena) {
                        handler.processNotification(notif, resp, listenerFd, socketFd)
                    }

                    assertEquals(NotifResult.PASS_THROUGH, result)
                    assertEquals(2, reads)
                    assertTrue(transport.continueSent, "Pass-through must continue the in-flight notification")
                    assertTrue(handler.ledger.dump().any { it is SessionEvent.ContinueReplied })
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test handshake - shutdown accompanying ACK is deferred until after continue`() {
        val transport = MockTransport().apply {
            handshakeBytes = byteArrayOf(PROTOCOL_ACK_BYTE, SHUTDOWN_COMMAND_BYTE)
            nextReadResult = LinuxNative.SyscallResult.Success(2L)
        }
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        var shutdownObservedContinue = false

        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            MockReader(),
            mapOf(2 to "OPEN"),
        ) { shutdownObservedContinue = transport.continueSent }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    val result = with(arena) {
                        handler.processNotification(notif, resp, listenerFd, socketFd)
                    }

                    assertEquals(NotifResult.HANDLED, result)
                    assertTrue(transport.continueSent)
                    assertTrue(shutdownObservedContinue, "Shutdown callback must run after CONTINUE is sent")
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test SessionEventLedger records CONTINUE and EventSent in handshake mode`() {
        val transport = MockTransport()
        transport.nextPollResult = LinuxNative.SyscallResult.Success(1L)
        transport.nextReadResult = LinuxNative.SyscallResult.Success(1L)
        transport.ackByte = PROTOCOL_ACK_BYTE

        val reader = MockReader()
        val syscallMap = mapOf(2 to "OPEN")
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            reader,
            syscallMap,
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    with(arena) {
                        handler.processNotification(notif, resp, listenerFd, socketFd)
                    }

                    assertFalse(handler.state is ProfilerState.Terminated, "State should not be Terminated")

                    val events = handler.ledger.dump()
                    assertTrue(events.isNotEmpty(), "Ledger should have recorded events")
                    assertTrue(events.any { it is SessionEvent.Notified }, "Ledger should contain Notified event")
                    assertTrue(events.any { it is SessionEvent.VmReadvResolved }, "Ledger should contain VmReadvResolved event")
                    assertTrue(events.any { it is SessionEvent.EventSent }, "Ledger should contain EventSent event")
                    assertTrue(events.any { it is SessionEvent.AckReceived }, "Ledger should contain AckReceived event")
                    assertTrue(events.any { it is SessionEvent.ContinueReplied }, "Ledger should contain ContinueReplied event")
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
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
    fun `test processNotification rethrows InterruptedException`() {
        val transport = MockTransport()
        val reader = object : ProfilerMemoryReader {
            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? {
                throw InterruptedException("Simulated interruption")
            }

            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = null
        }
        val syscallMap = mapOf(2 to "OPEN")
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            reader,
            syscallMap,
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    // Setup notification data
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    // Clear interrupt status
                    Thread.interrupted()

                    org.junit.jupiter.api.assertThrows<InterruptedException> {
                        with(arena) {
                            handler.processNotification(notif, resp, listenerFd, socketFd)
                        }
                    }

                    assertTrue(Thread.currentThread().isInterrupted, "Thread interrupt status should be restored")
                    Thread.interrupted()
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test RealProfilerTransport reports expired notifications explicitly`() {
        val mockEngine = MockNativeEngine()
        mockEngine.ioctlResult = LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)

        LinuxNative.setEngine(mockEngine)

        // Capture logs from RealProfilerTransport
        val logger = java.util.logging.Logger
            .getLogger(RealProfilerTransport::class.java.name)
        val logs = mutableListOf<java.util.logging.LogRecord>()
        val handler = object : java.util.logging.Handler() {
            override fun publish(record: java.util.logging.LogRecord) {
                logs.add(record)
            }

            override fun flush() {}

            override fun close() {}
        }
        logger.addHandler(handler)

        try {
            Arena.ofConfined().use { arena ->
                val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                val listenerFd = TestFileDescriptors
                    .adopt(20, FileDescriptorRole.SeccompNotif)
                val successSession = HandshakeSession.Success(123L, listenerFd)
                val failedSession = HandshakeSession.Failed(123L, listenerFd)

                assertEquals(
                    SeccompReplyResult.NOTIFICATION_GONE,
                    with(arena) {
                        RealProfilerTransport.sendSeccompContinue(successSession, resp)
                    },
                )
                assertEquals(
                    SeccompReplyResult.NOTIFICATION_GONE,
                    with(arena) {
                        RealProfilerTransport.sendSeccompError(failedSession, resp, 5) // EIO = 5
                    },
                )

                assertEquals(2, logs.size, "Should have logged 2 warning messages")
                assertTrue(logs.all { it.level == java.util.logging.Level.WARNING }, "All logs must be WARNING level")
                assertTrue(logs[0].message.contains("SECCOMP_IOCTL_NOTIF_SEND failed with errno=2"), "Log message should mention failure and errno")
                assertTrue(logs[1].message.contains("SECCOMP_IOCTL_NOTIF_SEND failed with errno=2"), "Log message should mention failure and errno")
            }
        } finally {
            logger.removeHandler(handler)
        }
    }

    @Test
    fun `kernel replies retry repeated EINTR before succeeding`() {
        val engine = MockNativeEngine()
        var attempts = 0
        engine.onIoctl = { _, _, _ ->
            attempts++
            if (attempts < 4) {
                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        LinuxNative.setEngine(engine)
        Arena.ofConfined().use { arena ->
            with(arena) {
                RealProfilerTransport.sendSeccompContinue(
                    HandshakeSession.Success(
                        123L,
                        TestFileDescriptors
                        .adopt(20, FileDescriptorRole.SeccompNotif),
                    ),
                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                )
            }
        }
        assertEquals(4, attempts)
    }

    @Test
    fun `throwing noise responder terminates without publication ACK or another reply`() {
        for (failure in listOf(IOException("failed kernel reply"), IllegalStateException("EPERM"), OutOfMemoryError("fatal reply"), null)) {
        var attempts = 0
        val transport = object : MockTransport() {
            context(arena: Arena)
            override fun sendSeccompContinue(
                session: HandshakeSession.Success,
                resp: MemorySegment,
            ): SeccompReplyResult {
                attempts++
                if (failure != null) throw failure
                return SeccompReplyResult.NOTIFICATION_GONE
            }
        }
        val reader = object : ProfilerMemoryReader {
            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String = System.getProperty("java.home") + "/lib/modules"

            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = null
        }
        val socket = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, transport, transport, reader, mapOf(2 to "OPEN")) {}.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
                val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)
                if (failure is Error) {
                    assertSame(failure, assertThrows(Error::class.java) { with(arena) { handler.processNotification(notif, resp, listener, socket) } })
                } else {
                    assertEquals(NotifResult.TERMINATE, with(arena) { handler.processNotification(notif, resp, listener, socket) })
                }
                assertEquals(NotifResult.TERMINATE, with(arena) { handler.processNotification(notif, resp, listener, socket) })
                assertEquals(1, attempts)
                assertTrue(transport.sentEvents.isEmpty())
                assertEquals(0, transport.rawPolls)
                assertFalse(transport.errorSent)
                assertTrue(handler.ledger.dump().none { it is SessionEvent.ContinueReplied || it is SessionEvent.ErrorReplied })
            }
        }
        }
    }

    @Test
    fun `test RealProfilerTransport sendSeccompContinue logs warning and throws for other errors`() {
        val mockEngine = MockNativeEngine()
        mockEngine.ioctlResult = LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)

        LinuxNative.setEngine(mockEngine)

        val logger = java.util.logging.Logger
            .getLogger(RealProfilerTransport::class.java.name)
        val logs = mutableListOf<java.util.logging.LogRecord>()
        val handler = object : java.util.logging.Handler() {
            override fun publish(record: java.util.logging.LogRecord) {
                logs.add(record)
            }

            override fun flush() {}

            override fun close() {}
        }
        logger.addHandler(handler)

        try {
            Arena.ofConfined().use { arena ->
                val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                val successSession = HandshakeSession.Success(
                    123L,
                    TestFileDescriptors
                    .adopt(20, FileDescriptorRole.SeccompNotif),
                )

                org.junit.jupiter.api.assertThrows<IllegalStateException> {
                    with(arena) {
                        RealProfilerTransport.sendSeccompContinue(successSession, resp)
                    }
                }

                assertEquals(1, logs.size, "Should have logged 1 warning message")
                assertEquals(java.util.logging.Level.WARNING, logs[0].level, "Log must be WARNING level")
                assertTrue(logs[0].message.contains("SECCOMP_IOCTL_NOTIF_SEND failed with errno=1"), "Log message should mention failure and errno EPERM")
            }
        } finally {
            logger.removeHandler(handler)
        }
    }

    @Test
    fun `test processNotification handles exception during reply transmission gracefully`() {
        val failingTransport = object : MockTransport() {
            context(arena: Arena)
            override fun sendTraceEvent(
                socketFd: FileDescriptor<*, FdState.Open, FdOwnership>,
                event: SyscallEvent<SyscallEventState.Resolved>,
            ) {
                throw IOException("Simulated socket write failure during event delivery")
            }
        }

        val reader = MockReader()
        val syscallMap = mapOf(2 to "OPEN")
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            failingTransport,
            failingTransport,
            failingTransport,
            reader,
            syscallMap,
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    // Setup notification data
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    val ok = with(arena) {
                        handler.processNotification(notif, resp, listenerFd, socketFd)
                    }

                    // The method must return false (signifying processing failure/session termination)
                    assertEquals(NotifResult.TERMINATE, ok)
                    // It must have fallen back to send the seccomp error response
                    assertTrue(failingTransport.errorSent, "Should have sent seccomp error response on delivery failure")
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test processNotification propagates structural exception`() {
        val transport = MockTransport()
        val reader = object : ProfilerMemoryReader {
            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? {
                throw IllegalArgumentException("Simulated structural error")
            }

            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = null
        }
        val syscallMap = mapOf(2 to "OPEN")
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            reader,
            syscallMap,
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    // Setup notification data
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
                        with(arena) {
                            handler.processNotification(notif, resp, listenerFd, socketFd)
                        }
                    }
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test processNotification handles recoverable IOException`() {
        val transport = MockTransport()
        val reader = object : ProfilerMemoryReader {
            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? {
                throw IOException("Simulated recoverable I/O error")
            }

            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = null
        }
        val syscallMap = mapOf(2 to "OPEN")
        val socketFd = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        val listenerFd = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(
            socketFd,
            listenerFd,
            transport,
            transport,
            transport,
            reader,
            syscallMap,
        ) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    // Setup notification data
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    val ok = with(arena) {
                        handler.processNotification(notif, resp, listenerFd, socketFd)
                    }

                    assertEquals(NotifResult.TERMINATE, ok)
                    assertTrue(transport.errorSent)
                    assertTrue(handler.state is ProfilerState.Terminated)
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
    }

    @Test
    fun `test checkAndBypassNoisePath for JDK and normal paths`() {
        val transport = MockTransport()
        val javaHome = System.getProperty("java.home")
        val jdkPath = java.nio.file.Paths
            .get(javaHome)
            .resolve("lib/rt.jar")
            .toAbsolutePath()
            .toString()

        io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            // Setup notification data with a JDK noise path to bypass
            val customReader = object : ProfilerMemoryReader {
                context(arena: io.mazewall.ffi.memory.NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? {
                    return jdkPath
                }

                context(arena: io.mazewall.ffi.memory.NativeArena)
                override fun resolveLink(
                    tid: Tid,
                    link: String,
                ): String? = null
            }
            val socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(10)
            val listenerFd = TestFileDescriptors
                .replace<FileDescriptorRole.SeccompNotif>(20)

            ProfilerSessionHandler(
                socketFd,
                listenerFd,
                transport,
                transport,
                transport,
                customReader,
                mapOf(2 to "OPEN"),
            ) { }.use { noiseHandler ->
                val notifLease = SegmentPool.SECCOMP_NOTIF_POOL.rent()
                val notif = notifLease.segment
                val respLease = SegmentPool.SECCOMP_NOTIF_RESP_POOL.rent()
                val resp = respLease.segment
                try {
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 123L)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_NR_OFFSET, 2) // nr = 2 (OPEN)
                    notif.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000L)

                    val ok = with(arena) {
                        noiseHandler.processNotification(notif, resp, listenerFd, socketFd)
                    }
                    assertEquals(NotifResult.HANDLED, ok, "processNotification should return HANDLED on skipped noise path")
                    assertTrue(transport.continueSent, "Should have called sendSeccompContinue directly")
                    assertEquals(0, transport.sentEvents.size, "Should NOT send trace event to JVM for noise path")
                } finally {
                    notifLease.close()
                    respLease.close()
                }
            }
        }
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
