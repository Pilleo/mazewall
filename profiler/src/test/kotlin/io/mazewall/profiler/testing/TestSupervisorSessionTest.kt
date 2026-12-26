package io.mazewall.profiler.testing

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.ffi.IoctlCommand
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.ffi.memory.readShort
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.internal.testing.ObservedTestSyscall
import io.mazewall.profiler.internal.testing.SupervisorCommand
import io.mazewall.profiler.internal.testing.SupervisorEvent
import io.mazewall.profiler.internal.testing.TestSupervisorDaemonMode
import io.mazewall.profiler.internal.testing.TestSupervisorProtocol
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.util.ArrayDeque
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class TestSupervisorSessionTest {
    @Test
    fun `holds 2 concurrent notifications, bypasses inspectorTid, discards stale ENOENT, counts futex, enforces deadline, and enters pass-through`() {
        val arch = Arch.current()
        val writeNr = ObservedTestSyscall.WRITE.numberFor(arch)
        val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch)

        val nowNanos = AtomicLong(1_000_000_000L)
        val parentExited = AtomicBoolean(false)
        val incomingNotifs = LinkedBlockingQueue<FakeNotif>()
        val clientToDaemon = LinkedBlockingQueue<ByteArray>()
        val daemonToClient = ByteArrayOutputStream()
        val sentReplies = CopyOnWriteArrayList<SentReply>()
        val invalidIds = mutableSetOf<Long>()
        val validCalls = mutableMapOf<Long, Int>()
        val lock = Any()
        val clientReadBuffer = ArrayDeque<Byte>()
        val eventsOut = CopyOnWriteArrayList<SupervisorEvent>()

        val engine = MockNativeEngine()
        engine.raw.let { _ -> }
        engine.memory.onRead = { _, buf, count ->
            synchronized(lock) {
                while (true) {
                    val chunk = clientToDaemon.poll() ?: break
                    chunk.forEach { clientReadBuffer.addLast(it) }
                }
                if (clientReadBuffer.isEmpty()) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    val n = minOf(count.toInt(), clientReadBuffer.size)
                    val arr = ByteArray(n) { clientReadBuffer.removeFirst() }
                    ManagedSegment.copy(arr, 0, buf, 0L, n)
                    LinuxNative.SyscallResult.Success(n.toLong())
                }
            }
        }
        engine.memory.onWrite = { _, buf, count ->
            synchronized(lock) {
                val arr = ByteArray(count.toInt())
                ManagedSegment.copy(buf, 0L, arr, 0, arr.size)
                daemonToClient.write(arr)
                LinuxNative.SyscallResult.Success(count)
            }
        }
        engine.onIoctl = { _, req, arg ->
            when (req) {
                IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                    val existing = ByteArray(Layouts.SECCOMP_NOTIF_SIZE.toInt())
                    ManagedSegment.copy(arg, 0L, existing, 0, existing.size)
                    if (existing.any { it != 0.toByte() }) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                    } else {
                        val next = incomingNotifs.poll()
                        if (next == null) {
                            LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                        } else {
                            arg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, next.id)
                            arg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, next.pid)
                            arg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, next.nr)
                            for (i in 0 until 6) {
                                arg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, next.args.getOrElse(i) { 0L })
                            }
                            LinuxNative.SyscallResult.Success(0L)
                        }
                    }
                }
                IoctlCommand.SECCOMP_IOCTL_NOTIF_ID_VALID.code -> {
                    val id = arg.readLong(0L)
                    val count =
                        synchronized(lock) {
                            val c = (validCalls[id] ?: 0) + 1
                            validCalls[id] = c
                            c
                        }
                    val stale = synchronized(lock) { id in invalidIds && count >= 2 }
                    if (stale) {
                        LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                    val id = arg.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET)
                    val flags = arg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET)
                    sentReplies += SentReply(id, flags)
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            }
        }
        engine.onPoll = { fds, nfds, _ ->
            var ready = 0
            val stride = Layouts.POLLFD_SIZE
            for (i in 0 until nfds.toInt()) {
                val off = i * stride
                val fd = fds.readInt(off + Layouts.POLLFD_FD_OFFSET)
                val events = fds.readShort(off + Layouts.POLLFD_EVENTS_OFFSET).toInt()
                var revents = 0
                if (fd == LISTENER_FD && incomingNotifs.isNotEmpty() && (events and NativeConstants.POLLIN.toInt()) != 0) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                }
                if (fd == SOCKET_FD) {
                    val hasIn = synchronized(lock) { clientReadBuffer.isNotEmpty() || clientToDaemon.isNotEmpty() }
                    if (hasIn && (events and NativeConstants.POLLIN.toInt()) != 0) {
                        revents = revents or NativeConstants.POLLIN.toInt()
                    }
                    if ((events and NativeConstants.POLLOUT.toInt()) != 0) {
                        revents = revents or NativeConstants.POLLOUT.toInt()
                    }
                }
                if (fd == PARENT_PIDFD && parentExited.get()) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                }
                fds.writeShort(off + Layouts.POLLFD_REVENTS_OFFSET, revents.toShort())
                if (revents != 0) ready++
            }
            if (ready == 0) Thread.sleep(2L)
            LinuxNative.SyscallResult.Success(ready.toLong())
        }

        val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(SOCKET_FD, FileDescriptorRole.UnixSocket)
        val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(LISTENER_FD, FileDescriptorRole.SeccompNotif)
        val mode = TestSupervisorDaemonMode(engine, clockNanos = nowNanos::get, arch = arch)
        val thread =
            Thread({
                mode.runLoop(socketFd, listenerFd, PARENT_PIDFD, initialBypassTids = setOf(900))
            }).apply {
                isDaemon = true
                start()
            }

        try {
            fun drainEvents() {
                val bytes =
                    synchronized(lock) {
                        val b = daemonToClient.toByteArray()
                        daemonToClient.reset()
                        b
                    }
                if (bytes.isEmpty()) return
                val decoded = TestSupervisorProtocol.decodeEventsStream(bytes)
                eventsOut.addAll(decoded)
            }

            fun awaitCondition(predicate: () -> Boolean) {
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (System.nanoTime() < deadline) {
                    drainEvents()
                    if (predicate()) return
                    Thread.sleep(5L)
                }
                drainEvents()
                throw AssertionError("Condition timed out; events=$eventsOut replies=$sentReplies")
            }

            // Enable active rule mask (non-zero, forwardFutex=false)
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true)))
            Thread.sleep(15L)

            // 1. inspectorTid=900 bypasses immediately with 0 EVENT_NOTIF
            incomingNotifs.add(FakeNotif(id = 1L, pid = 900, nr = writeNr))
            awaitCondition { sentReplies.any { it.id == 1L } }
            assertEquals(NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt(), sentReplies.first { it.id == 1L }.flags)
            assertTrue(eventsOut.none { it is SupervisorEvent.Notification && it.notifId == 1L })

            // 2. Concurrent notifications #10 and #11 both received & #10 held while #11 commits HOLD_BARRIER
            incomingNotifs.add(FakeNotif(id = 10L, pid = 101, nr = writeNr))
            incomingNotifs.add(FakeNotif(id = 11L, pid = 102, nr = writeNr))
            awaitCondition { eventsOut.count { it is SupervisorEvent.Notification && (it.notifId == 10L || it.notifId == 11L) } == 2 }
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(10L, TestSupervisorProtocol.DECISION_HOLD_BARRIER, timeoutMs = 500)))
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(11L, TestSupervisorProtocol.DECISION_HOLD_BARRIER, timeoutMs = 500)))
            awaitCondition { eventsOut.count { it is SupervisorEvent.CommitOk } == 2 }
            assertTrue(sentReplies.none { it.id == 10L || it.id == 11L })

            // 3. Stale ENOENT on #12 during post-read commit returns RESP_COMMIT_STALE
            synchronized(lock) { invalidIds.add(12L) }
            incomingNotifs.add(FakeNotif(id = 12L, pid = 103, nr = writeNr))
            awaitCondition { eventsOut.any { it is SupervisorEvent.Notification && it.notifId == 12L } }
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(12L, TestSupervisorProtocol.DECISION_HOLD_BARRIER, timeoutMs = 500)))
            awaitCondition { eventsOut.any { it is SupervisorEvent.CommitStale && it.notifId == 12L } }

            // 4. Zero-IPC FUTEX counting
            incomingNotifs.add(FakeNotif(id = 20L, pid = 200, nr = futexNr))
            incomingNotifs.add(FakeNotif(id = 21L, pid = 200, nr = futexNr))
            awaitCondition { sentReplies.count { it.id == 20L || it.id == 21L } == 2 }
            assertTrue(eventsOut.none { it is SupervisorEvent.Notification && (it.notifId == 20L || it.notifId == 21L) })
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.QueryFutex(requestId = 77L, tids = listOf(200))))
            awaitCondition { eventsOut.any { it is SupervisorEvent.FutexCounts && it.requestId == 77L } }
            val counts = eventsOut.filterIsInstance<SupervisorEvent.FutexCounts>().first { it.requestId == 77L }
            assertEquals(mapOf(200 to 2L), counts.counts)

            // 5. Expired barrier deadline auto-releases #10 and #11 with CONTINUE
            nowNanos.addAndGet(TimeUnit.MILLISECONDS.toNanos(600))
            awaitCondition { sentReplies.any { it.id == 10L } && sentReplies.any { it.id == 11L } }

            // 6. CMD_ENTER_PASS_THROUGH keeps servicing listenerFd with CONTINUE until parent exits
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.EnterPassThrough))
            Thread.sleep(15L)
            incomingNotifs.add(FakeNotif(id = 30L, pid = 104, nr = writeNr))
            awaitCondition { sentReplies.any { it.id == 30L } }
            assertTrue(eventsOut.none { it is SupervisorEvent.Notification && it.notifId == 30L })
        } finally {
            parentExited.set(true)
            thread.join(2000L)
            if (socketFd.isLiveForIo()) socketFd.close(engine.fileSystem)
            if (listenerFd.isLiveForIo()) listenerFd.close(engine.fileSystem)
        }
    }

    @Test
    fun `processes SetMode and QueryFutex without starvation when listenerFd never returns EAGAIN`() {
        val arch = Arch.current()
        val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch)
        val parentExited = AtomicBoolean(false)
        val clientToDaemon = LinkedBlockingQueue<ByteArray>()
        val daemonToClient = ByteArrayOutputStream()
        val lock = Any()
        val clientReadBuffer = ArrayDeque<Byte>()
        val nextId = AtomicLong(1L)
        val eventsOut = CopyOnWriteArrayList<SupervisorEvent>()

        val engine = MockNativeEngine()
        engine.memory.onRead = { _, buf, count ->
            synchronized(lock) {
                while (true) {
                    val chunk = clientToDaemon.poll() ?: break
                    chunk.forEach { clientReadBuffer.addLast(it) }
                }
                if (clientReadBuffer.isEmpty()) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    val n = minOf(count.toInt(), clientReadBuffer.size)
                    val arr = ByteArray(n) { clientReadBuffer.removeFirst() }
                    ManagedSegment.copy(arr, 0, buf, 0L, n)
                    LinuxNative.SyscallResult.Success(n.toLong())
                }
            }
        }
        engine.memory.onWrite = { _, buf, count ->
            synchronized(lock) {
                val arr = ByteArray(count.toInt())
                ManagedSegment.copy(buf, 0L, arr, 0, arr.size)
                daemonToClient.write(arr)
                LinuxNative.SyscallResult.Success(count)
            }
        }
        engine.onIoctl = { _, req, arg ->
            when (req) {
                IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                    val existing = ByteArray(Layouts.SECCOMP_NOTIF_SIZE.toInt())
                    ManagedSegment.copy(arg, 0L, existing, 0, existing.size)
                    if (existing.any { it != 0.toByte() }) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                    } else {
                        arg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, nextId.getAndIncrement())
                        arg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, 303)
                        arg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, futexNr)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> LinuxNative.SyscallResult.Success(0L)
                else -> LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            }
        }
        engine.onPoll = { fds, nfds, _ ->
            var ready = 0
            val stride = Layouts.POLLFD_SIZE
            for (i in 0 until nfds.toInt()) {
                val off = i * stride
                val fd = fds.readInt(off + Layouts.POLLFD_FD_OFFSET)
                val events = fds.readShort(off + Layouts.POLLFD_EVENTS_OFFSET).toInt()
                var revents = 0
                if (fd == LISTENER_FD && (events and NativeConstants.POLLIN.toInt()) != 0) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                }
                if (fd == SOCKET_FD) {
                    val hasIn = synchronized(lock) { clientReadBuffer.isNotEmpty() || clientToDaemon.isNotEmpty() }
                    if (hasIn && (events and NativeConstants.POLLIN.toInt()) != 0) {
                        revents = revents or NativeConstants.POLLIN.toInt()
                    }
                }
                if (fd == PARENT_PIDFD && parentExited.get()) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                }
                fds.writeShort(off + Layouts.POLLFD_REVENTS_OFFSET, revents.toShort())
                if (revents != 0) ready++
            }
            LinuxNative.SyscallResult.Success(ready.toLong())
        }

        val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(SOCKET_FD, FileDescriptorRole.UnixSocket)
        val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(LISTENER_FD, FileDescriptorRole.SeccompNotif)
        val mode = TestSupervisorDaemonMode(engine, arch = arch)
        val thread =
            Thread({
                mode.runLoop(socketFd, listenerFd, PARENT_PIDFD)
            }).apply {
                isDaemon = true
                start()
            }
        try {
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.SetMode(ruleMask = 1, forwardFutex = false, resetFutexCounts = true)))
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.QueryFutex(requestId = 99L, tids = listOf(303))))
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while (System.nanoTime() < deadline) {
                val bytes =
                    synchronized(lock) {
                        val b = daemonToClient.toByteArray()
                        daemonToClient.reset()
                        b
                    }
                if (bytes.isNotEmpty()) {
                    eventsOut.addAll(TestSupervisorProtocol.decodeEventsStream(bytes))
                }
                if (eventsOut.any { it is SupervisorEvent.FutexCounts && it.requestId == 99L }) break
                Thread.sleep(5L)
            }
            assertTrue(eventsOut.any { it is SupervisorEvent.FutexCounts && it.requestId == 99L }, "QueryFutex starved under continuous listenerFd traffic")
        } finally {
            parentExited.set(true)
            thread.join(2000L)
            if (socketFd.isLiveForIo()) socketFd.close(engine.fileSystem)
            if (listenerFd.isLiveForIo()) listenerFd.close(engine.fileSystem)
        }
    }

    @Test
    fun `forwards only ruleMask-interested syscalls during RULE_BARRIER and RULE_CONTENTION`() {
        val arch = Arch.current()
        val writeNr = ObservedTestSyscall.WRITE.numberFor(arch)
        val readNr = ObservedTestSyscall.READ.numberFor(arch)
        val newfstatatNr = ObservedTestSyscall.NEWFSTATAT.numberFor(arch)
        val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch)

        val parentExited = AtomicBoolean(false)
        val incomingNotifs = LinkedBlockingQueue<FakeNotif>()
        val clientToDaemon = LinkedBlockingQueue<ByteArray>()
        val daemonToClient = ByteArrayOutputStream()
        val sentReplies = CopyOnWriteArrayList<SentReply>()
        val lock = Any()
        val clientReadBuffer = ArrayDeque<Byte>()
        val eventsOut = CopyOnWriteArrayList<SupervisorEvent>()

        val engine = MockNativeEngine()
        engine.memory.onRead = { _, buf, count ->
            synchronized(lock) {
                while (true) {
                    val chunk = clientToDaemon.poll() ?: break
                    chunk.forEach { clientReadBuffer.addLast(it) }
                }
                if (clientReadBuffer.isEmpty()) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    val n = minOf(count.toInt(), clientReadBuffer.size)
                    val arr = ByteArray(n) { clientReadBuffer.removeFirst() }
                    ManagedSegment.copy(arr, 0, buf, 0L, n)
                    LinuxNative.SyscallResult.Success(n.toLong())
                }
            }
        }
        engine.memory.onWrite = { _, buf, count ->
            synchronized(lock) {
                val arr = ByteArray(count.toInt())
                ManagedSegment.copy(buf, 0L, arr, 0, arr.size)
                daemonToClient.write(arr)
                LinuxNative.SyscallResult.Success(count)
            }
        }
        engine.onIoctl = { _, req, arg ->
            when (req) {
                IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                    val next = incomingNotifs.poll()
                    if (next == null) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    } else {
                        arg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, next.id)
                        arg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, next.pid)
                        arg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, next.nr)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                IoctlCommand.SECCOMP_IOCTL_NOTIF_ID_VALID.code -> LinuxNative.SyscallResult.Success(0L)
                IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                    sentReplies += SentReply(arg.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET), arg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            }
        }
        engine.onPoll = { fds, nfds, _ ->
            var ready = 0
            val stride = Layouts.POLLFD_SIZE
            for (i in 0 until nfds.toInt()) {
                val off = i * stride
                val fd = fds.readInt(off + Layouts.POLLFD_FD_OFFSET)
                val events = fds.readShort(off + Layouts.POLLFD_EVENTS_OFFSET).toInt()
                var revents = 0
                if (fd == LISTENER_FD && incomingNotifs.isNotEmpty() && (events and NativeConstants.POLLIN.toInt()) != 0) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                }
                if (fd == SOCKET_FD && synchronized(lock) { clientReadBuffer.isNotEmpty() || clientToDaemon.isNotEmpty() }) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                }
                if (fd == PARENT_PIDFD && parentExited.get()) {
                    revents = revents or NativeConstants.POLLIN.toInt()
                }
                fds.writeShort(off + Layouts.POLLFD_REVENTS_OFFSET, revents.toShort())
                if (revents != 0) ready++
            }
            if (ready == 0) Thread.sleep(2L)
            LinuxNative.SyscallResult.Success(ready.toLong())
        }

        val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(SOCKET_FD, FileDescriptorRole.UnixSocket)
        val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(LISTENER_FD, FileDescriptorRole.SeccompNotif)
        val mode = TestSupervisorDaemonMode(engine, arch = arch)
        val thread =
            Thread({
                mode.runLoop(socketFd, listenerFd, PARENT_PIDFD)
            }).apply {
                isDaemon = true
                start()
            }
        try {
            fun awaitCondition(predicate: () -> Boolean) {
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                while (System.nanoTime() < deadline) {
                    val bytes = synchronized(lock) { daemonToClient.toByteArray().also { daemonToClient.reset() } }
                    if (bytes.isNotEmpty()) eventsOut.addAll(TestSupervisorProtocol.decodeEventsStream(bytes))
                    if (predicate()) return
                    Thread.sleep(5L)
                }
                throw AssertionError("Timed out; events=$eventsOut replies=$sentReplies")
            }

            // RULE_BARRIER (1 shl 2): newfstatat and read get instant CONTINUE; write is forwarded.
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.SetMode(ruleMask = 1 shl 2, forwardFutex = false, resetFutexCounts = true)))
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.QueryFutex(requestId = 1L, tids = emptyList())))
            awaitCondition { eventsOut.any { it is SupervisorEvent.FutexCounts && it.requestId == 1L } }
            incomingNotifs.add(FakeNotif(id = 100L, pid = 500, nr = newfstatatNr))
            incomingNotifs.add(FakeNotif(id = 101L, pid = 500, nr = readNr))
            incomingNotifs.add(FakeNotif(id = 102L, pid = 500, nr = writeNr))
            awaitCondition {
                sentReplies.any { it.id == 100L } &&
                    sentReplies.any { it.id == 101L } &&
                    eventsOut.any { it is SupervisorEvent.Notification && it.notifId == 102L }
            }
            assertTrue(eventsOut.none { it is SupervisorEvent.Notification && (it.notifId == 100L || it.notifId == 101L) })

            // RULE_CONTENTION (1 shl 3): write gets instant CONTINUE; futex increments counter.
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.SetMode(ruleMask = 1 shl 3, forwardFutex = false, resetFutexCounts = true)))
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.QueryFutex(requestId = 2L, tids = emptyList())))
            awaitCondition { eventsOut.any { it is SupervisorEvent.FutexCounts && it.requestId == 2L } }
            incomingNotifs.add(FakeNotif(id = 200L, pid = 600, nr = writeNr))
            incomingNotifs.add(FakeNotif(id = 201L, pid = 600, nr = futexNr))
            awaitCondition { sentReplies.any { it.id == 200L } && sentReplies.any { it.id == 201L } }
            assertTrue(eventsOut.none { it is SupervisorEvent.Notification && it.notifId == 200L })
            clientToDaemon.add(TestSupervisorProtocol.encodeCommand(SupervisorCommand.QueryFutex(requestId = 3L, tids = listOf(600))))
            awaitCondition { eventsOut.any { it is SupervisorEvent.FutexCounts && it.requestId == 3L } }
            val counts = eventsOut.filterIsInstance<SupervisorEvent.FutexCounts>().first { it.requestId == 3L }
            assertEquals(mapOf(600 to 1L), counts.counts)
        } finally {
            parentExited.set(true)
            thread.join(2000L)
            if (socketFd.isLiveForIo()) socketFd.close(engine.fileSystem)
            if (listenerFd.isLiveForIo()) listenerFd.close(engine.fileSystem)
        }
    }

    private class FakeNotif(
        val id: Long,
        val pid: Int,
        val nr: Int,
        val args: LongArray = LongArray(6),
    )

    private class SentReply(
        val id: Long,
        val flags: Int,
    )

    private companion object {
        const val SOCKET_FD = 40
        const val LISTENER_FD = 41
        const val PARENT_PIDFD = 42
    }
}
