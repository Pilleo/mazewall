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
class ProfilerDaemonTest {
    @Test
    fun `pass-through requested before ACK drains the published event first`() = checkPendingPassThrough(expectAck = true)

    @Test
    fun `pass-through requested before ACK expires without a normal terminal frame`() = checkPendingPassThrough(expectAck = false)

    private fun checkPendingPassThrough(expectAck: Boolean) {
        val replies = mutableListOf<Int>()
        val writes = mutableListOf<Int>()
        val terminalFrame = TraceStreamEndWire.encode(SeccompStreamEnd.PASS_THROUGH)
        var terminalFrames = 0
        var socketCloses = 0
        val transport = object : MockTransport() {
            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                writes.add(replies.size + ioctlCalls.size)
                if (count == terminalFrame.size.toLong() && buf.asSlice(0L, count).toArray(ValueLayout.JAVA_BYTE).contentEquals(terminalFrame)) {
                    terminalFrames++
                }
                return LinuxNative.SyscallResult.Success(count)
            }

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                socketCloses++
            }
        }.apply { ackByte = PASS_THROUGH_COMMAND_BYTE }
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        val reader = MockReader()
        var now = System.nanoTime()
        val native = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    SECCOMP_IOCTL_NOTIF_RECV -> {
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000)
                    }
                    SECCOMP_IOCTL_NOTIF_SEND -> replies.add(buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                    else -> error("Unexpected ioctl")
                }
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        ProfilerSessionHandler(socket, listener, transport, transport, transport, reader, mapOf(2 to "OPEN"), preparation = directProfilerPreparation(reader)) {}.use { handler ->
            SeccompSessionHandler(socket, listener, handler, engine = native, socketManager = transport, nanoTime = { now }).use { reactor ->
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val poll = allocate(Layouts.POLLFD, 2)
                        val listenerPoll = PollFdSegment.of(poll.asSlice(0, Layouts.POLLFD_SIZE))
                        listenerPoll.setRevents(NativeConstants.POLLIN)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        listenerPoll.setRevents(0)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertTrue(handler.state is ProfilerState.WaitingForAck)
                        assertTrue(transport.ioctlCalls.isEmpty())
                        assertTrue(replies.isEmpty())
                        assertEquals(listOf(0), writes)
                        assertEquals(0, terminalFrames)
                        assertEquals(0, socketCloses)
                        assertTrue(handler.ledger.dump().none { it is SessionEvent.AckReceived })

                        if (expectAck) {
                            transport.ackByte = PROTOCOL_ACK_BYTE
                            assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                            assertEquals(listOf(SECCOMP_IOCTL_NOTIF_SEND), transport.ioctlCalls)
                            assertEquals(listOf(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()), transport.replyFlags)
                            assertEquals(listOf(0, 1), writes)
                            assertEquals(1, terminalFrames)
                            assertEquals(1, socketCloses)
                            assertEquals(1, handler.ledger.dump().count { it is SessionEvent.AckReceived })
                            listenerPoll.setRevents(NativeConstants.POLLIN)
                            assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                            assertEquals(listOf(0), replies)
                            assertEquals(listOf(0, 1), writes)
                        } else {
                            now += 30_000_000_000L
                            assertEquals(LoopAction.Break, reactor.handleActiveListener(poll))
                            transport.ackByte = PROTOCOL_ACK_BYTE
                            assertEquals(LoopAction.Break, reactor.handleActiveListener(poll))
                            assertEquals(listOf(-NativeConstants.EPERM), replies)
                            assertTrue(transport.ioctlCalls.isEmpty())
                            assertEquals(listOf(0), writes)
                            assertEquals(0, terminalFrames)
                            assertTrue(handler.state is ProfilerState.Terminated)
                        }
                    }
                }
            }
        }
    }

    @Test
    fun `stalled preparation expires in reactor and late evidence cannot publish or reply`() {
        val future = java.util.concurrent.CompletableFuture<SyscallEvent<SyscallEventState.Resolved>>()
        var cancellations = 0
        val preparation = ProfilerPreparation { _, _ ->
            object : ProfilerPreparationJob {
                override val result = future

                override fun close() {
                    cancellations++
                }
            }
        }
        val transport = MockTransport()
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        var now = 0L
        var replies = 0
        val native = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    SECCOMP_IOCTL_NOTIF_RECV -> {
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    }
                    SECCOMP_IOCTL_NOTIF_SEND -> replies++
                    else -> error("Unexpected ioctl")
                }
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        ProfilerSessionHandler(socket, listener, transport, transport, transport, MockReader(), mapOf(2 to "OPEN"), preparation = preparation) {}.use { handler ->
            io.mazewall.platform.seccomp.daemon.SeccompSessionHandler(socket, listener, handler, engine = native, socketManager = transport, nanoTime = { now }).use { reactor ->
                io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val poll = allocate(Layouts.POLLFD, 2)
                        val listenerPoll = io.mazewall.ffi.memory.PollFdSegment
                            .of(poll.asSlice(0, Layouts.POLLFD_SIZE))
                        listenerPoll.setRevents(NativeConstants.POLLIN)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        listenerPoll.setRevents(0)
                        now = 29_999_999_999L
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertEquals(0, transport.handshakeWrites)
                        now = 30_000_000_000L
                        assertEquals(LoopAction.Break, reactor.handleActiveListener(poll))
                        assertEquals(1, replies)
                        assertEquals(1, cancellations)
                        future.complete(SyscallEvent(Tid(456), "OPEN", List(6) { 0L }, listOf("/late")))
                        assertEquals(LoopAction.Break, reactor.handleActiveListener(poll))
                        assertEquals(1, replies)
                        assertEquals(0, transport.handshakeWrites)
                        assertTrue(transport.ioctlCalls.isEmpty())
                        assertTrue(handler.state is ProfilerState.Terminated)
                    }
                }
            }
        }
    }

    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
    }

    private companion object {
        private const val PROTOCOL_ACK_BYTE = 0xAC.toByte()
    }

    @Test
    fun `reactor noise reply failure is terminal without publication or another attempt`() {
        for (errno in listOf(2, 1)) {
            val transport = MockTransport().apply { nextIoctlResult = LinuxNative.SyscallResult.Error(errno, -1L) }
            val reader = object : ProfilerMemoryReader {
                context(arena: io.mazewall.ffi.memory.NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String = System.getProperty("java.home") + "/lib/modules"
            }
            withReactorWork(transport, reader) { handler, work ->
                val ready = work.poll() as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready
                ready.onReply(ready.reply())
                assertTrue(handler.state is ProfilerState.Terminated)
                assertEquals(listOf(SECCOMP_IOCTL_NOTIF_SEND), transport.ioctlCalls)
                assertEquals(0, transport.handshakeWrites)
                assertTrue(handler.ledger.dump().none { it is SessionEvent.EventSent || it is SessionEvent.AckReceived })
                assertThrows(IllegalStateException::class.java) { work.poll() }
                assertEquals(1, transport.ioctlCalls.size)
            }
        }
    }

    @Test
    fun `malformed parser output receives terminal denial for original notification id`() {
        val parser = object : SeccompNotificationParser by RealSeccompNotificationParser {
            override fun readNotif(notif: ManagedSegment): SeccompNotification = throw IllegalArgumentException("malformed structure")
        }
        val transport = MockTransport()
        withReactorWork(transport, MockReader(), parser) { handler, work ->
            val ready = work.poll() as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready
            assertEquals(NotifResult.TERMINATE, ready.result)
            ready.onReply(ready.reply())
            assertTrue(handler.state is ProfilerState.Terminated)
            assertEquals(1, transport.ioctlCalls.size)
            assertEquals(0, transport.handshakeWrites)
        }
    }

    private fun withReactorWork(
        transport: MockTransport,
        reader: ProfilerMemoryReader,
        parser: SeccompNotificationParser = RealSeccompNotificationParser,
        block: context(io.mazewall.ffi.memory.NativeArena) (ProfilerSessionHandler, io.mazewall.platform.seccomp.daemon.NotificationWork) -> Unit,
    ) {
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, transport, transport, reader, mapOf(2 to "OPEN"), parser, directProfilerPreparation(reader)) {}.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val notif = allocate(Layouts.SECCOMP_NOTIF)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000)
                    handler
                        .beginNotification(
                        notif,
                        allocate(Layouts.SECCOMP_NOTIF_RESP),
                        listener,
                        socket,
                        io.mazewall.platform.lifecycle.Deadline
                        .afterMillis(30_000),
                    ).use {
                        block(handler, it)
                    }
                }
            }
        }
    }

    @Test
    fun `notification parsing retains kernel architecture metadata`() {
        io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
            notif.writeInt(Layouts.SECCOMP_NOTIF_ARCH_OFFSET, 0xC00000B7.toInt())
            val parsed = RealSeccompNotificationParser.readNotif(notif)
            assertEquals(
                io.mazewall.platform.seccomp.SeccompNotifications
                .read(notif),
                    parsed,
            )
        }
    }

    @Test
    fun `reactor structural failure offers one terminal denial without publishing`() {
        val transport = MockTransport()
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        val reader = object : ProfilerMemoryReader {
            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun readPathString(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): PathStringRead = throw IllegalArgumentException("private path must not appear in diagnostics")
        }
        ProfilerSessionHandler(socket, listener, transport, transport, transport, reader, mapOf(2 to "OPEN"), preparation = directProfilerPreparation(reader)) {}.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val notif = allocate(Layouts.SECCOMP_NOTIF)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000)
                    val response = allocate(Layouts.SECCOMP_NOTIF_RESP)
                    handler
                        .beginNotification(
                        notif,
                        response,
                        listener,
                        socket,
                        io.mazewall.platform.lifecycle.Deadline
                        .afterMillis(30_000),
                    ).use { work ->
                        val ready = work.poll() as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready
                        assertEquals(NotifResult.TERMINATE, ready.result)
                        ready.onReply(ready.reply())
                        assertTrue(handler.state is ProfilerState.Terminated)
                        assertEquals(listOf(SECCOMP_IOCTL_NOTIF_SEND), transport.ioctlCalls)
                        assertTrue(transport.sentEvents.isEmpty())
                        assertEquals(0, transport.handshakeWrites)
                    }
                }
            }
        }
    }

    @Test
    fun `reactor adapter completes the event and ACK before offering a reply`() {
        val transport = object : MockTransport() {
            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)
        }
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, transport, transport, MockReader(), mapOf(2 to "OPEN"), preparation = directProfilerPreparation(MockReader())) { }.use { handler ->
            io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                with(arena) {
                val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
                notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000)
                handler
                    .beginNotification(
                    notif,
                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                    listener,
                    socket,
                    io.mazewall.platform.lifecycle.Deadline
                    .afterMillis(30_000),
                ).use { work ->
                    var completionSignals = 0
                    work.bindCompletionWakeup(
                        io.mazewall.platform.seccomp.daemon
                        .NotificationCompletionWakeup { completionSignals += 1 },
                    )
                    var progress: io.mazewall.platform.seccomp.daemon.NotificationProgress = work.poll()
                    if (progress is io.mazewall.platform.seccomp.daemon.NotificationProgress.Await) {
                        progress = work.poll()
                    }
                    val ready = progress as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready
                    assertEquals(1, completionSignals)
                    assertTrue(transport.ioctlCalls.isEmpty())
                    assertEquals(io.mazewall.platform.seccomp.UserNotifReplyResult.Sent, ready.reply())
                    assertEquals(listOf(SECCOMP_IOCTL_NOTIF_SEND), transport.ioctlCalls)
                }
            }
            }
        }
    }

    @Test
    fun `transport engine bridge uses the injected raw native operations`() {
        val transport = MockTransport()
        val bridge = TransportNativeEngine(transport, transport.nativeEngine)
        val expected = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(20_001L)
        transport.nativeEngine.syscallResult = expected
        assertSame(transport.raw, bridge.raw)
        assertSame(transport.nativeEngine.fileSystem, bridge.fileSystem)
        assertEquals(expected, bridge.raw.syscall(0L))
    }

    @Test
    fun `production profiler transport reports terminal native close errors`() {
        val realNative = LinuxNative.snapshot()
        val socket = io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val number = realNative.fileSystem
                .open(arena.allocateFrom("/dev/null"), io.mazewall.platform.lifecycle.OpenFlags.RDONLY)
                .getOrThrow("open owned profiler fixture")
            TestFileDescriptors
                .adopt(number.toInt(), FileDescriptorRole.UnixSocket)
        }
        val later = realNative.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("later caller socket", FileDescriptorRole.UnixSocket)
        var consumed = false
        var attempts = 0
        val native = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertEquals(socket, fd)
                attempts++
                realNative.fileSystem.close(fd).getOrThrow("close owned profiler fixture")
                consumed = true
                return LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
            }
        },
        )
        native.pollResult = LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
        LinuxNative.setEngine(native)
        try {
            val daemon = ProfilerDaemonEngine("/tmp/production-cleanup-test.sock")
            daemon.handleConnection(socket)
            daemon.triggerGlobalShutdown("test")
            daemon.handleConnection(later)
            assertTrue(later.isLiveForIo(), "cutoff leaves the caller-owned socket open")
            val delegateField = ProfilerDaemonEngine::class.java.getDeclaredField("delegate").apply { isAccessible = true }
            val delegate = delegateField.get(daemon) as io.mazewall.platform.seccomp.daemon.SeccompDaemonEngine
            val outcome = org.junit.jupiter.api.Assertions.assertInstanceOf(
                io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Incomplete::class.java,
                delegate.cleanupOutcome,
            )
            assertTrue(
                outcome.failures
                .single()
                .message!!
                .contains("EACCES"),
            )
            assertTrue(outcome.retryableOwnership.isEmpty())
            delegate.retryCleanup()
            assertEquals(1, attempts)
        } finally {
            LinuxNative.resetToDefault()
            if (!consumed) realNative.fileSystem.close(socket).getOrThrow("close unused profiler fixture")
            if (later.isLiveForIo()) later.close(realNative.fileSystem)
        }
    }

    @Test
    fun `run invokes setup callback before entering daemon loop`() {
        val engine = MockTransport().daemon()
        val callbackFailure = IllegalStateException("callback invoked")

        val thrown = assertThrows(IllegalStateException::class.java) {
            engine.run { throw callbackFailure }
        }

        assertEquals(callbackFailure, thrown)
    }

    @Test
    fun `test handleNewConnection socket leak prevention on thread start failure`() {
        val closedFds = mutableListOf<Int>()
        val transport = object : MockTransport() {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                closedFds.add(fd.value)
            }
        }

        val engine = transport.daemon()

        // Use reflection to replace clientSockets with a list that throws an OutOfMemoryError on add
        val throwingList = object : java.util.concurrent.CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>() {
            override fun add(element: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): Boolean {
                throw OutOfMemoryError("Simulated OOM on thread spawn limit")
            }
        }

        val delegateField = ProfilerDaemonEngine::class.java.getDeclaredField("delegate")
        delegateField.isAccessible = true
        val delegate = delegateField.get(engine) as io.mazewall.platform.seccomp.daemon.SeccompDaemonEngine

        val clientSocketsField = io.mazewall.platform.seccomp.daemon.SeccompDaemonEngine::class.java.getDeclaredField("clientSockets")
        clientSocketsField.isAccessible = true
        clientSocketsField.set(delegate, throwingList)

        // Call handleNewConnection using reflection
        val handleNewConnectionMethod = ProfilerDaemonEngine::class.java.getDeclaredMethod(
            "handleNewConnection",
            FileDescriptor::class.java,
        )
        handleNewConnectionMethod.isAccessible = true

        // Because we threw OutOfMemoryError (which is an Error), handleNewConnection should rethrow it.
        // Reflection wraps it in InvocationTargetException.
        val exception = org.junit.jupiter.api.assertThrows<java.lang.reflect.InvocationTargetException> {
            handleNewConnectionMethod.invoke(
                engine,
                TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(99),
            )
        }
        assertTrue(exception.cause is OutOfMemoryError, "Cause should be OutOfMemoryError")

        // Verify that the accepted client FD (mock transport accept returns 100) was closed
        assertTrue(closedFds.contains(100), "Socket FD 100 should have been closed to prevent leak")
    }

    @Test
    fun `test handleNewConnection socket leak prevention on generic exception`() {
        val closedFds = mutableListOf<Int>()
        val transport = object : MockTransport() {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                closedFds.add(fd.value)
            }
        }

        val engine = transport.daemon()

        // Use reflection to replace clientSockets with a list that throws an IllegalStateException on add
        val throwingList = object : java.util.concurrent.CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>() {
            override fun add(element: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): Boolean {
                error("Simulated client registration failure")
            }
        }

        val delegateField = ProfilerDaemonEngine::class.java.getDeclaredField("delegate")
        delegateField.isAccessible = true
        val delegate = delegateField.get(engine) as io.mazewall.platform.seccomp.daemon.SeccompDaemonEngine

        val clientSocketsField = io.mazewall.platform.seccomp.daemon.SeccompDaemonEngine::class.java.getDeclaredField("clientSockets")
        clientSocketsField.isAccessible = true
        clientSocketsField.set(delegate, throwingList)

        // Call handleNewConnection using reflection
        val handleNewConnectionMethod = ProfilerDaemonEngine::class.java.getDeclaredMethod(
            "handleNewConnection",
            FileDescriptor::class.java,
        )
        handleNewConnectionMethod.isAccessible = true

        // Generic Exception should be swallowed, so this shouldn't throw.
        org.junit.jupiter.api.assertDoesNotThrow {
            handleNewConnectionMethod.invoke(
                engine,
                TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(99),
            )
        }

        // Verify that the accepted client FD (100) was closed
        assertTrue(closedFds.contains(100), "Socket FD 100 should have been closed on generic exception")
    }
}
