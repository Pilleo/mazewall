package dev.mazewall.profiler.internal.engine

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.LoopAction
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.SeccompSessionHandler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.Isolated
import java.lang.foreign.MemorySegment

@Isolated
@dev.mazewall.platform.lifecycle.GuardProcessDescriptors
class ProfilerDaemonConcurrencyTest {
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
            val wakeup = object : dev.mazewall.platform.seccomp.daemon.SessionCompletionWakeup {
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
                            dev.mazewall.platform.lifecycle.Deadline
                                .afterMillis(30_000),
                        ).retireAfter { work ->
                            work.bindCompletionWakeup(
                                dev.mazewall.platform.seccomp.daemon
                                    .NotificationCompletionWakeup {},
                            )
                            var progress = work.poll()
                            if (progress is dev.mazewall.platform.seccomp.daemon.NotificationProgress.Await) {
                                progress = work.poll()
                            }
                            assertEquals(NotifResult.HANDLED, (progress as dev.mazewall.platform.seccomp.daemon.NotificationProgress.Ready).result)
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
            val wakeup = object : dev.mazewall.platform.seccomp.daemon.SessionCompletionWakeup {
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
            override fun <P : dev.mazewall.ffi.IoctlPayload> ioctl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                command: dev.mazewall.ffi.IoctlCommand<P>,
                arg: dev.mazewall.ffi.TypedSegment<P>,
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
}
