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
import io.mazewall.ffi.memory.readLong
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
import io.mazewall.profiler.ffi.ProfilerTransport
import io.mazewall.profiler.ffi.RealProfilerTransport
import io.mazewall.profiler.ffi.TransportNativeEngine
import io.mazewall.profiler.internal.TraceStreamEndWire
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
    fun `concurrent cgroup cpu_max noise notification bypasses while non-noise awaits ACK`() {
        val queuedNotifs = ArrayDeque(
            listOf(
                Triple(101L, 0x1000L, 0L), // non-noise read open
                Triple(102L, 0x2000L, 0L), // /sys/fs/cgroup/cpu.max read-only noise
            ),
        )
        val replies = mutableListOf<Pair<Long, Int>>()
        var ackReady = false
        val transport = object : MockTransport() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (ackReady) {
                    super.read(fd, buf, count)
                } else {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                }

            override val raw: RawSyscallOperations = wrapRawForReplyCapture(super.raw, replies)
        }
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String =
                when (remoteAddr) {
                    0x1000L -> "/tmp/non-noise-file"
                    0x2000L -> "/sys/fs/cgroup/user.slice/cpu.max"
                    else -> error("unexpected addr $remoteAddr")
                }
        }
        val native = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> {
                        val next = queuedNotifs.removeFirstOrNull()
                        if (next != null) {
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, next.first)
                            buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                            buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, next.second)
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + 8L, next.third)
                            LinuxNative.SyscallResult.Success(0L)
                        } else {
                            LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                        }
                    }
                    NativeConstants.SECCOMP_IOCTL_NOTIF_SEND -> {
                        replies.add(buffer.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET) to buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> error("Unexpected ioctl $command")
                }
            }
        }
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(reader)) {}.let { handler ->
            val wakeup = object : io.mazewall.platform.seccomp.daemon.SessionCompletionWakeup {
                override val pollFd: Int = -1

                override fun signal() = Unit

                override fun drain() = Unit

                override fun retire() = Unit
            }
            SeccompSessionHandler(socket, listener, handler, engine = native, socketManager = transport, providedCompletionWakeup = wakeup).retireAfter { reactor ->
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val poll = allocate(Layouts.POLLFD, 2)
                        val listenerPoll = PollFdSegment.of(poll.asSlice(0, Layouts.POLLFD_SIZE))
                        listenerPoll.setFd(20)

                        // Notification 101 (non-noise) enters WaitingForAck.
                        listenerPoll.setRevents(NativeConstants.POLLIN)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertTrue(handler.state is ProfilerState.WaitingForAck)
                        assertEquals(1, transport.handshakeWrites)
                        assertTrue(replies.isEmpty())

                        // Notification 102 (read-only cpu.max) arrives while 101 is still WaitingForAck and bypasses immediately.
                        listenerPoll.setRevents(NativeConstants.POLLIN)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertEquals(listOf(102L to 0), replies)
                        assertTrue(handler.state is ProfilerState.WaitingForAck, "noise bypass must not clobber WaitingForAck state")
                        assertEquals(1, transport.handshakeWrites)

                        // Once ACK arrives for 101, 101 completes cleanly.
                        ackReady = true
                        listenerPoll.setRevents(0)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertEquals(listOf(102L to 0, 101L to 0), replies)
                        assertTrue(handler.state is ProfilerState.ActiveSession)
                    }
                }
            }
        }
    }

    @Test
    fun `writable cgroup cpu_max open is not dropped as noise`() {
        val transport = MockTransport()
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String = "/sys/fs/cgroup/user.slice/cpu.max"
        }
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(reader)) {}.let { handler ->
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val notif = allocate(Layouts.SECCOMP_NOTIF)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + 8L, 1L) // O_WRONLY
                    handler
                        .beginNotification(
                            notif,
                            allocate(Layouts.SECCOMP_NOTIF_RESP),
                            listener,
                            socket,
                            io.mazewall.platform.lifecycle.Deadline
                                .afterMillis(30_000),
                        ).retireAfter { work ->
                            work.bindCompletionWakeup(
                                io.mazewall.platform.seccomp.daemon
                                    .NotificationCompletionWakeup {},
                            )
                            var progress = work.poll()
                            if (progress is io.mazewall.platform.seccomp.daemon.NotificationProgress.Await) {
                                progress = work.poll()
                            }
                            assertEquals(NotifResult.HANDLED, (progress as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready).result)
                            assertEquals(1, transport.handshakeWrites)
                            assertTrue(handler.ledger.dump().any { it is SessionEvent.AckReceived })
                            assertTrue(handler.state is ProfilerState.ActiveSession)
                        }
                }
            }
        }
    }

    @Test
    fun `two concurrent non-noise notifications serialize cleanly over the control socket`() {
        val queuedNotifs = ArrayDeque(
            listOf(
                Pair(201L, 0x1000L),
                Pair(202L, 0x2000L),
            ),
        )
        val replies = mutableListOf<Pair<Long, Int>>()
        var acksAvailable = 0
        val transport = object : MockTransport() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: MemorySegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (acksAvailable > 0) {
                    acksAvailable--
                    super.read(fd, buf, count)
                } else {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                }

            override val raw: RawSyscallOperations = wrapRawForReplyCapture(super.raw, replies)
        }
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String =
                when (remoteAddr) {
                    0x1000L -> "/tmp/first-event"
                    0x2000L -> "/tmp/second-event"
                    else -> error("unexpected addr $remoteAddr")
                }
        }
        val native = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> {
                        val next = queuedNotifs.removeFirstOrNull()
                        if (next != null) {
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, next.first)
                            buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                            buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, next.second)
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + 8L, 0L)
                            LinuxNative.SyscallResult.Success(0L)
                        } else {
                            LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                        }
                    }
                    NativeConstants.SECCOMP_IOCTL_NOTIF_SEND -> {
                        replies.add(buffer.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET) to buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> error("Unexpected ioctl $command")
                }
            }
        }
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(reader)) {}.let { handler ->
            val wakeup = object : io.mazewall.platform.seccomp.daemon.SessionCompletionWakeup {
                override val pollFd: Int = -1

                override fun signal() = Unit

                override fun drain() = Unit

                override fun retire() = Unit
            }
            SeccompSessionHandler(socket, listener, handler, engine = native, socketManager = transport, providedCompletionWakeup = wakeup).retireAfter { reactor ->
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val poll = allocate(Layouts.POLLFD, 2)
                        val listenerPoll = PollFdSegment.of(poll.asSlice(0, Layouts.POLLFD_SIZE))
                        listenerPoll.setFd(20)

                        // Notification 201 writes its event and awaits ACK.
                        listenerPoll.setRevents(NativeConstants.POLLIN)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertEquals(1, transport.handshakeWrites)
                        assertTrue(replies.isEmpty())

                        // Notification 202 arrives while 201 owns the control socket; must NOT write yet.
                        listenerPoll.setRevents(NativeConstants.POLLIN)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertEquals(1, transport.handshakeWrites, "second non-noise event must wait for first ACK")
                        assertTrue(replies.isEmpty())

                        // Deliver ACK for 201: 201 completes and 202 immediately sends its event.
                        acksAvailable = 1
                        listenerPoll.setRevents(0)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertEquals(listOf(201L to 0), replies)
                        assertEquals(2, transport.handshakeWrites)
                        assertTrue(handler.state is ProfilerState.WaitingForAck)

                        // Deliver ACK for 202: 202 completes cleanly.
                        acksAvailable = 1
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertEquals(listOf(201L to 0, 202L to 0), replies)
                        assertTrue(handler.state is ProfilerState.ActiveSession)
                    }
                }
            }
        }
    }

    private fun wrapRawForReplyCapture(
        delegate: RawSyscallOperations,
        replies: MutableList<Pair<Long, Int>>,
    ): RawSyscallOperations =
        object : RawSyscallOperations by delegate {
            override fun <P : io.mazewall.ffi.IoctlPayload> ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                command: io.mazewall.ffi.IoctlCommand<P>,
                arg: io.mazewall.ffi.TypedSegment<P>,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = ioctl(fd, command.code, arg.segment)

            override fun ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                request: Long,
                arg: ManagedSegment,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (request == NativeConstants.SECCOMP_IOCTL_NOTIF_SEND) {
                    replies.add(
                        arg.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET) to
                            arg.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET),
                    )
                }
                return delegate.ioctl(fd, request, arg)
            }
        }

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
                writes.add(replies.size + ioctlCalls.count { it == NativeConstants.SECCOMP_IOCTL_NOTIF_SEND })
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
                    NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> {
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000)
                    }
                    NativeConstants.SECCOMP_IOCTL_NOTIF_SEND -> replies.add(buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                    else -> error("Unexpected ioctl")
                }
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(reader)) {}.let { handler ->
            SeccompSessionHandler(socket, listener, handler, engine = native, socketManager = transport, nanoTime = { now }).retireAfter { reactor ->
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        val poll = allocate(Layouts.POLLFD, 2)
                        val listenerPoll = PollFdSegment.of(poll.asSlice(0, Layouts.POLLFD_SIZE))
                        listenerPoll.setRevents(NativeConstants.POLLIN)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        listenerPoll.setRevents(0)
                        assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                        assertTrue(handler.state is ProfilerState.WaitingForAck)
                        assertEquals(
                            listOf(
                                NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                                NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            ),
                            transport.ioctlCalls,
                        )
                        assertTrue(replies.isEmpty())
                        assertEquals(listOf(0), writes)
                        assertEquals(0, terminalFrames)
                        assertEquals(0, socketCloses)
                        assertTrue(handler.ledger.dump().none { it is SessionEvent.AckReceived })

                        if (expectAck) {
                            transport.ackByte = PROTOCOL_ACK_BYTE
                            assertEquals(LoopAction.Continue, reactor.handleActiveListener(poll))
                            assertEquals(
                                listOf(
                                    NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                                    NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                                    NativeConstants.SECCOMP_IOCTL_NOTIF_SEND,
                                ),
                                transport.ioctlCalls,
                            )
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
                            assertEquals(
                                listOf(
                                    NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                                    NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                                ),
                                transport.ioctlCalls,
                            )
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

                override fun retire() {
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
                    NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> {
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                        buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    }
                    NativeConstants.SECCOMP_IOCTL_NOTIF_SEND -> replies++
                    else -> error("Unexpected ioctl")
                }
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), preparation) {}.let { handler ->
            io.mazewall.platform.seccomp.daemon.SeccompSessionHandler(socket, listener, handler, engine = native, socketManager = transport, nanoTime = { now }).retireAfter { reactor ->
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
                        assertEquals(listOf(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID), transport.ioctlCalls)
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

    @Test
    fun `pre-prep ID_VALID ENOENT skips preparation and publication and terminates cleanly`() {
        val transport =
            MockTransport().apply {
                onNotifIdValid = { LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L) }
            }
        var submitted = false
        val preparation = ProfilerPreparation { _, _ ->
            submitted = true
            error("Preparation must not be submitted for an expired notification")
        }
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), preparation) {}.let { handler ->
            NativeArena.ofConfined().use { arena ->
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
                        ).retireAfter { work ->
                            val ready = work.poll() as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready
                            assertEquals(NotifResult.TERMINATE, ready.result)
                            assertEquals(io.mazewall.platform.seccomp.UserNotifReplyResult.NotificationGone, ready.reply())
                            ready.onReply(io.mazewall.platform.seccomp.UserNotifReplyResult.NotificationGone)
                            assertFalse(submitted)
                            assertEquals(0, transport.handshakeWrites)
                            assertEquals(listOf(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID), transport.ioctlCalls)
                            assertTrue(handler.state is ProfilerState.Terminated)
                            assertTrue(handler.ledger.dump().any { it is SessionEvent.ReplyFailed && it.operation == "notification-gone" })
                        }
                }
            }
        }
    }

    @Test
    fun `post-prep ID_VALID ENOENT discards prepared event without publication and terminates cleanly`() {
        var idValidChecks = 0
        val transport =
            MockTransport().apply {
                onNotifIdValid = {
                    idValidChecks++
                    if (idValidChecks == 1) {
                        LinuxNative.SyscallResult.Success(0L)
                    } else {
                        LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                    }
                }
            }
        withReactorWork(transport, MockReader()) { handler, work ->
            val ready = work.poll() as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready
            assertEquals(NotifResult.TERMINATE, ready.result)
            assertEquals(io.mazewall.platform.seccomp.UserNotifReplyResult.NotificationGone, ready.reply())
            ready.onReply(io.mazewall.platform.seccomp.UserNotifReplyResult.NotificationGone)
            assertEquals(2, idValidChecks)
            assertEquals(0, transport.handshakeWrites)
            assertEquals(
                listOf(
                    NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                    NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                ),
                transport.ioctlCalls,
            )
            assertTrue(handler.state is ProfilerState.Terminated)
            assertTrue(handler.ledger.dump().any { it is SessionEvent.ReplyFailed && it.operation == "notification-gone" })
        }
    }

    @Test
    fun `reactor write open under bypass path is not dropped as noise`() {
        val transport = MockTransport()
        val reader = object : ProfilerMemoryReader {
            context(arena: io.mazewall.ffi.memory.NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String = System.getProperty("java.home") + "/lib/modules"
        }
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(reader)) {}.let { handler ->
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val notif = allocate(Layouts.SECCOMP_NOTIF)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 123)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 456)
                    notif.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, 2)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET, 0x1000)
                    notif.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + 8L, 1L) // O_WRONLY
                    handler
                        .beginNotification(
                            notif,
                            allocate(Layouts.SECCOMP_NOTIF_RESP),
                            listener,
                            socket,
                            io.mazewall.platform.lifecycle.Deadline
                                .afterMillis(30_000),
                        ).retireAfter { work ->
                            work.bindCompletionWakeup(
                                io.mazewall.platform.seccomp.daemon
                                .NotificationCompletionWakeup {},
                            )
                            var progress = work.poll()
                            if (progress is io.mazewall.platform.seccomp.daemon.NotificationProgress.Await) {
                                progress = work.poll()
                            }
                            assertEquals(NotifResult.HANDLED, (progress as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready).result)
                            assertEquals(1, transport.handshakeWrites)
                            assertTrue(handler.ledger.dump().any { it is SessionEvent.AckReceived })
                            assertTrue(handler.state is ProfilerState.ActiveSession)
                        }
                }
            }
        }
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
                assertEquals(
                    listOf(
                        NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                        NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                        NativeConstants.SECCOMP_IOCTL_NOTIF_SEND,
                    ),
                    transport.ioctlCalls,
                )
                assertEquals(0, transport.handshakeWrites)
                assertTrue(handler.ledger.dump().none { it is SessionEvent.EventSent || it is SessionEvent.AckReceived })
                assertThrows(IllegalStateException::class.java) { work.poll() }
                assertEquals(3, transport.ioctlCalls.size)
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
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(reader), parser) {}.let { handler ->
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
                    ).retireAfter {
                        it.bindCompletionWakeup(
                            io.mazewall.platform.seccomp.daemon
                            .NotificationCompletionWakeup {},
                        )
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
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(reader)) {}.let { handler ->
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
                    ).retireAfter { work ->
                        val ready = work.poll() as io.mazewall.platform.seccomp.daemon.NotificationProgress.Ready
                        assertEquals(NotifResult.TERMINATE, ready.result)
                        ready.onReply(ready.reply())
                        assertTrue(handler.state is ProfilerState.Terminated)
                        assertEquals(
                            listOf(
                                NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                                NativeConstants.SECCOMP_IOCTL_NOTIF_SEND,
                            ),
                            transport.ioctlCalls,
                        )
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
        ProfilerSessionHandler(socket, listener, transport, mapOf(2 to "OPEN"), directProfilerPreparation(MockReader())) { }.let { handler ->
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
                ).retireAfter { work ->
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
                    assertEquals(
                        listOf(
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                        ),
                        transport.ioctlCalls,
                    )
                    assertEquals(io.mazewall.platform.seccomp.UserNotifReplyResult.Sent, ready.reply())
                    assertEquals(
                        listOf(
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID,
                            NativeConstants.SECCOMP_IOCTL_NOTIF_SEND,
                        ),
                        transport.ioctlCalls,
                    )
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
            val outcome = org.junit.jupiter.api.Assertions.assertInstanceOf(
                io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Incomplete::class.java,
                daemon.cleanupOutcome,
            )
            assertTrue(
                outcome.failures
                .single()
                .message!!
                .contains("EACCES"),
            )
            assertTrue(outcome.retryableOwnership.isEmpty())
            daemon.retryCleanupForTest()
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

        val engine = transport.daemon(
            connectionExecutor = throwingConnectionExecutor {
                throw OutOfMemoryError("Simulated OOM on thread spawn limit")
            },
        )

        // Because we threw OutOfMemoryError (which is an Error), handleNewConnection should rethrow it.
        org.junit.jupiter.api.assertThrows<OutOfMemoryError> {
            engine.handleNewConnection(
                TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(99),
            )
        }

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

        val engine = transport.daemon(
            connectionExecutor = throwingConnectionExecutor {
                error("Simulated client registration failure")
            },
        )

        // Generic Exception should be swallowed, so this shouldn't throw.
        org.junit.jupiter.api.assertDoesNotThrow {
            engine.handleNewConnection(
                TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(99),
            )
        }

        // Verify that the accepted client FD (100) was closed
        assertTrue(closedFds.contains(100), "Socket FD 100 should have been closed on generic exception")
    }

    @Test
    fun `RealProfilerTransport uses nonblocking accept4 with EINTR retry`() {
        val closedFds = mutableListOf<Int>()
        var accept4Calls = 0
        val expectedFlags = NativeConstants.SOCK_CLOEXEC or NativeConstants.O_NONBLOCK.toInt()
        val networking = MockNativeNetworking().apply {
            onAccept4 = { _, _, _, flags ->
                assertEquals(expectedFlags, flags)
                accept4Calls++
                if (accept4Calls == 1) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                } else {
                    LinuxNative.SyscallResult.Success(100L)
                }
            }
        }
        val mockEngine = MockNativeEngine(networking = networking)
        val sockets = object : io.mazewall.platform.socket.SocketManager by MockTransport() {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                closedFds.add(fd.value)
            }
        }
        val engine = ProfilerDaemonEngine(
            socketPath = "/tmp/nonblocking-accept-test.sock",
            transport = RealProfilerTransport,
            engine = mockEngine,
            socketManager = sockets,
            connectionExecutor = throwingConnectionExecutor { error("reject after accept") },
        )
        engine.handleNewConnection(TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(99))
        assertEquals(2, accept4Calls)
        assertTrue(closedFds.contains(100), "Accepted FD 100 should have been closed on executor failure")
    }

    private fun throwingConnectionExecutor(onExecute: () -> Unit): java.util.concurrent.ExecutorService =
        object : java.util.concurrent.AbstractExecutorService() {
            override fun shutdown() = Unit

            override fun shutdownNow(): MutableList<Runnable> = mutableListOf()

            override fun isShutdown(): Boolean = false

            override fun isTerminated(): Boolean = false

            override fun awaitTermination(
                timeout: Long,
                unit: java.util.concurrent.TimeUnit,
            ): Boolean = true

            override fun execute(command: Runnable) {
                onExecute()
            }
        }
}
