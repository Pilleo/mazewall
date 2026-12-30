@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeFileSystem
import io.mazewall.enforcer.api.MockProcess
import io.mazewall.enforcer.api.MockProcessLauncher
import io.mazewall.enforcer.api.MockSocketManager
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeIntUnaligned
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.memory.writeLongUnaligned
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BarrierTimeoutException
import io.mazewall.profiler.api.FaultNotTriggeredException
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.ProfilerAssertionError
import io.mazewall.profiler.api.SbobAssertionError
import io.mazewall.profiler.internal.DaemonContext
import io.mazewall.profiler.internal.ProfilerDaemonManager
import io.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL
import io.mazewall.profiler.internal.engine.SubprocessProfileRunner
import io.mazewall.profiler.internal.testing.InspectedNotifContext
import io.mazewall.profiler.internal.testing.InspectedNotifHandler
import io.mazewall.profiler.internal.testing.NotifDecision
import io.mazewall.profiler.internal.testing.RuntimeScopeCoordinator
import io.mazewall.profiler.internal.testing.SupervisorCommand
import io.mazewall.profiler.internal.testing.SupervisorEvent
import io.mazewall.profiler.internal.testing.TestInspectorBridge
import io.mazewall.profiler.internal.testing.TestSupervisorProtocol
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport

// @ref: docs/architecture/proposal-testing-profiler.md

class TestProfilerRuntimeHardeningTest {
    @Test
    fun `ProfilerAssertionError supports exhaustive when and preserves null message`() {
        val sbob = SbobAssertionError("sbob failure")
        val mazewall = MazewallAssertionError("checkout", emptyList(), message = null)
        val barrier = BarrierTimeoutException(arrivedParties = 0, expectedParties = 2, observedTlsCiphertext = false, message = "barrier timeout")

        assertEquals(listOf("sbob", "mazewall", "barrier"), listOf(sbob, mazewall, barrier).map(::classifyAssertionError))
        assertNull(mazewall.message, "AssertionError(String, Throwable) must preserve null message instead of converting to \"null\"")
        assertNull(mazewall.cause)
    }

    @Test
    fun `CompositeInspectedNotifHandler forwards onInspectionExpired to all nested handlers`() {
        val coord = RuntimeScopeCoordinator()
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val expiredEvents = CopyOnWriteArrayList<String>()
        val outer = expiryRecordingHandler("outer", expiredEvents)
        val middle = expiryRecordingHandler("middle", expiredEvents)
        val inner = expiryRecordingHandler("inner", expiredEvents)

        coord.withActiveScope(1, false, false, outer, { _, _, _ -> }, {}, { activeHandler.set(it) }) {
            coord.withActiveScope(2, false, false, middle, { _, _, _ -> }, {}, { activeHandler.set(it) }) {
                coord.withActiveScope(4, false, false, inner, { _, _, _ -> }, {}, { activeHandler.set(it) }) {
                    activeHandler.get()!!.onInspectionExpired(99L)
                }
            }
        }

        assertEquals(listOf("outer:99", "middle:99", "inner:99"), expiredEvents.toList())
        assertNull(activeHandler.get())
    }

    @Test
    fun `TestInspectorBridge bounds stalled-peer EAGAIN drain during shutdown`() {
        val arch = Arch.current()
        val fs = MockNativeFileSystem()
        val writeEntered = CountDownLatch(1)
        val releaseFirstWrite = CountDownLatch(1)
        val stopRequested = AtomicBoolean(false)
        val stopWakeupSeen = CountDownLatch(1)
        val stopping = AtomicBoolean(false)
        val stoppedWriteCalls = AtomicInteger(0)
        val maxStoppedPollTimeout = AtomicInteger(0)

        val engine =
            createStubBridgeEngine(
                arch = arch,
                fs = fs,
                onClientRead = { _ -> LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L) },
                onClientWrite = { _, _ ->
                    writeEntered.countDown()
                    releaseFirstWrite.await(5L, TimeUnit.SECONDS)
                    if (stopping.get()) stoppedWriteCalls.incrementAndGet()
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                },
                onPoll = { timeoutMs ->
                    if (stopping.get()) {
                        maxStoppedPollTimeout.accumulateAndGet(timeoutMs) { a, b -> maxOf(a, b) }
                    }
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(timeoutMs.coerceIn(1, 2).toLong()))
                    LinuxNative.SyscallResult.Success(0L)
                },
                hasClientEvent = { false },
                onWakeupWrite = { if (stopRequested.get()) stopWakeupSeen.countDown() },
            )
        val clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(CLIENT_FD, FileDescriptorRole.UnixSocket)
        val bridge = TestInspectorBridge(engine, arch)
        val stopResult = AtomicReference<Boolean?>(null)
        try {
            assertTrue(bridge.startAndCaptureTid() > 0)
            bridge.beginLoop(clientFd)
            bridge.enqueueCommand(SupervisorCommand.RegisterBypassTid(7, enabled = true))
            assertTrue(writeEntered.await(5L, TimeUnit.SECONDS), "Expected bridge to block inside first CLIENT_FD write")

            bridge.enqueueCommand(SupervisorCommand.EnterPassThrough)
            stopRequested.set(true)
            val stopThread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("inspector-stopper")
                    .start { stopResult.set(bridge.stopAndJoin()) }
            assertTrue(stopWakeupSeen.await(5L, TimeUnit.SECONDS), "Expected stopAndJoin to signal wakeupFd")

            stopping.set(true)
            val startNanos = System.nanoTime()
            releaseFirstWrite.countDown()
            stopThread.join(5_000L)
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)

            assertTrue(!stopThread.isAlive, "stopAndJoin thread must terminate")
            assertEquals(true, stopResult.get(), "Inspector thread must stop cleanly despite persistent EAGAIN")
            assertTrue(elapsedMs < 1_500L, "Expected bounded shutdown drain (<1500ms), got ${elapsedMs}ms")
            assertTrue(stoppedWriteCalls.get() > 0, "Expected stopped drain to retry write before timing out")
            assertTrue(maxStoppedPollTimeout.get() <= 2, "Expected bounded poll timeout (<=2ms), got ${maxStoppedPollTimeout.get()}ms")
        } finally {
            releaseFirstWrite.countDown()
            if (clientFd.isLiveForIo()) clientFd.close(fs)
        }
    }

    @Test
    fun `TestInspectorBridge failLoop clears stale outbound commands before EnterPassThrough`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val fs = MockNativeFileSystem()
        val delivered = AtomicBoolean(false)
        val capturedBytes = ByteArrayOutputStream()
        val captureLock = Any()

        val engine =
            createStubBridgeEngine(
                arch = arch,
                fs = fs,
                onClientRead = { buf ->
                    if (delivered.compareAndSet(false, true)) {
                        val frame = TestSupervisorProtocol.encodeEvent(SupervisorEvent.Notification(1L, 100, writeNr, LongArray(6)))
                        ManagedSegment.copy(frame, 0, buf, 0L, frame.size)
                        LinuxNative.SyscallResult.Success(frame.size.toLong())
                    } else {
                        LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    }
                },
                onClientWrite = { buf, count ->
                    val arr = ByteArray(count.toInt())
                    ManagedSegment.copy(buf, 0L, arr, 0, arr.size)
                    synchronized(captureLock) { capturedBytes.write(arr) }
                    LinuxNative.SyscallResult.Success(count)
                },
                onPoll = { _ -> LinuxNative.SyscallResult.Success(0L) },
                hasClientEvent = { !delivered.get() },
                onWakeupWrite = {},
            )
        val clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(CLIENT_FD, FileDescriptorRole.UnixSocket)
        val bridge = TestInspectorBridge(engine, arch)
        bridge.activeHandler.set(
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision {
                    bridge.enqueueCommand(SupervisorCommand.RegisterBypassTid(99, enabled = true))
                    throw IllegalStateException("forced-handler-failure")
                }

                override fun onInspectionExpired(notifId: Long) = Unit
            },
        )
        try {
            val pending = bridge.submitFutexQuery(1L, emptyList())
            assertTrue(bridge.startAndCaptureTid() > 0)
            bridge.beginLoop(clientFd)
            val ex = assertThrows(ExecutionException::class.java) { pending.get(5L, TimeUnit.SECONDS) }
            assertEquals("forced-handler-failure", ex.cause?.message)
            assertTrue(bridge.stopAndJoin())

            val decoder = TestSupervisorProtocol.FrameStreamDecoder()
            val bytes = synchronized(captureLock) { capturedBytes.toByteArray() }
            decoder.append(bytes, bytes.size)
            val decoded =
                buildList {
                    while (true) {
                        val frame = decoder.nextFrame() ?: break
                        add(TestSupervisorProtocol.decodeCommand(frame.type, frame.payload))
                    }
                }
            assertTrue(decoded.none { it is SupervisorCommand.RegisterBypassTid }, "Stale queued command must be cleared on failLoop")
            assertEquals(listOf(SupervisorCommand.EnterPassThrough), decoded.filterIsInstance<SupervisorCommand.EnterPassThrough>())
            assertEquals(SupervisorCommand.EnterPassThrough, decoded.last())
        } finally {
            if (clientFd.isLiveForIo()) clientFd.close(fs)
        }
    }

    @Test
    fun `ProfilerDaemonManager rejects foreign daemon cleanup without disturbing owned daemon`() {
        val launcher = MockProcessLauncher(MockProcess(8888L, "$DAEMON_READY_SENTINEL\n"))
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        val owned = manager.getOrSpawnSharedDaemon()
        val foreign =
            DaemonContext(
                socketPath = "/tmp/foreign-profiler.sock",
                socketDir = Path.of("/tmp"),
                daemonProcess = MockProcess(9999L, ""),
                shutdownHook = Thread("foreign-hook"),
            )
        try {
            assertThrows(IllegalArgumentException::class.java) { manager.cleanupDaemon(foreign) }
            assertSame(owned, manager.getOrSpawnSharedDaemon())
            assertTrue(owned.daemonProcess.isAlive)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `ProfilerDaemonManager clears sharedDaemonContext in finally when ownedResources is null`() {
        val manager = ProfilerDaemonManager(MockNativeEngine(), MockSocketManager(), MockProcessLauncher(MockProcess(7777L, "")))
        val orphan =
            DaemonContext(
                socketPath = "/tmp/orphan-profiler.sock",
                socketDir = Path.of("/tmp"),
                daemonProcess = MockProcess(7777L, ""),
                shutdownHook = Thread("orphan-hook"),
            )
        manager.setSharedContextForTest(orphan)
        manager.cleanupDaemon(orphan)
        assertEquals(null, manager.sharedContextForTest())
    }

    @Test
    fun `StreamCaptureState append and snapshot are race-free across concurrent access`() {
        val maxBytes = 4_096
        val totalToWrite = maxBytes * 3
        val state = SubprocessProfileRunner.StreamCaptureState()
        val start = CountDownLatch(1)
        val writerDone = AtomicBoolean(false)
        val writerFailure = AtomicReference<Throwable?>(null)

        val writer =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("stream-capture-writer")
                .start {
                    try {
                        start.await()
                        var written = 0
                        var chunkSize = 1
                        while (written < totalToWrite) {
                            val n = minOf(chunkSize, totalToWrite - written)
                            val chunk = ByteArray(n) { i -> ((written + i) % BYTE_MOD).toByte() }
                            state.append(chunk, n, maxBytes)
                            written += n
                            chunkSize = (chunkSize % MAX_CHUNK_BYTES) + 1
                        }
                    } catch (t: Error) {
                        writerFailure.set(t)
                        throw t
                    } catch (t: Exception) {
                        writerFailure.set(t)
                    } finally {
                        writerDone.set(true)
                    }
                }

        start.countDown()
        var snapshots = 0
        while (!writerDone.get() || snapshots == 0) {
            assertSnapshotInvariants(state.snapshot(), maxBytes)
            snapshots++
        }
        writer.join(5_000L)
        assertTrue(!writer.isAlive)
        assertNull(writerFailure.get())

        val finalSnap = state.snapshot()
        assertSnapshotInvariants(finalSnap, maxBytes)
        assertEquals(maxBytes, finalSnap.bytes.size)
        assertTrue(finalSnap.truncated)
    }

    @Test
    fun `CompositeInspectedNotifHandler forwards 4-arg onInspectionExpired with tid and syscall metadata`() {
        val coord = RuntimeScopeCoordinator()
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val expiredEvents = CopyOnWriteArrayList<String>()
        val outer = expiryRecordingHandler("outer", expiredEvents)
        val inner = expiryRecordingHandler("inner", expiredEvents)

        coord.withActiveScope(1, false, false, outer, { _, _, _ -> }, {}, { activeHandler.set(it) }) {
            coord.withActiveScope(2, false, false, inner, { _, _, _ -> }, {}, { activeHandler.set(it) }) {
                activeHandler.get()!!.onInspectionExpired(99L, 777, 42, "connect")
            }
        }

        assertEquals(listOf("outer:99:777:42:connect", "inner:99:777:42:connect"), expiredEvents.toList())
    }

    @Test
    fun `TestInspectorBridge resolves syscall name when forwarding InspectionExpired`() {
        val arch = Arch.current()
        val connectNr = arch[Syscall.CONNECT]
        val fs = MockNativeFileSystem()
        val delivered = AtomicBoolean(false)
        val expiredLatch = CountDownLatch(1)
        val recorded = CopyOnWriteArrayList<String>()
        val engine =
            createStubBridgeEngine(
                arch = arch,
                fs = fs,
                onClientRead = { buf ->
                    if (delivered.compareAndSet(false, true)) {
                        val frame = TestSupervisorProtocol.encodeEvent(SupervisorEvent.InspectionExpired(55L, 4242, connectNr))
                        ManagedSegment.copy(frame, 0, buf, 0L, frame.size)
                        LinuxNative.SyscallResult.Success(frame.size.toLong())
                    } else {
                        LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    }
                },
                onClientWrite = { _, count -> LinuxNative.SyscallResult.Success(count) },
                onPoll = { LinuxNative.SyscallResult.Success(0L) },
                hasClientEvent = { !delivered.get() },
                onWakeupWrite = {},
            )
        val clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(CLIENT_FD, FileDescriptorRole.UnixSocket)
        val bridge = TestInspectorBridge(engine, arch)
        bridge.activeHandler.set(
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.ContinueUnstaged

                override fun onInspectionExpired(notifId: Long) {
                    recorded.add("1arg:$notifId")
                    expiredLatch.countDown()
                }

                override fun onInspectionExpired(
                    notifId: Long,
                    tid: Int,
                    syscallNr: Int,
                    syscallName: String?,
                ) {
                    recorded.add("4arg:$notifId:$tid:$syscallNr:$syscallName")
                    expiredLatch.countDown()
                }
            },
        )
        try {
            assertTrue(bridge.startAndCaptureTid() > 0)
            bridge.beginLoop(clientFd)
            assertTrue(expiredLatch.await(5L, TimeUnit.SECONDS), "Expected bridge to dispatch InspectionExpired")
            assertEquals(listOf("4arg:55:4242:$connectNr:${Syscall.CONNECT.linuxName}"), recorded.toList())
        } finally {
            assertTrue(bridge.stopAndJoin())
            if (clientFd.isLiveForIo()) clientFd.close(fs)
        }
    }

    @Test
    fun `prewarmInspectorRuntime completes cleanly under MockNativeEngine and clears fdTable`() {
        val arch = Arch.current()
        val fs = MockNativeFileSystem()
        val fstatCalls = AtomicInteger(0)
        val fcntlSetflCalls = AtomicInteger(0)
        val fdFlags = java.util.concurrent.ConcurrentHashMap<Int, Long>()
        val fstatEnabled = AtomicBoolean(true)
        fs.onFstat = { fd, statBuf ->
            if (!fstatEnabled.get()) {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
            } else {
                fstatCalls.incrementAndGet()
                val isWarmSock = fd.value.toLong() == WARM_SOCKET_FD
                val mode = if (isWarmSock) NativeConstants.S_IFSOCK else NativeConstants.S_IFREG
                statBuf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
                statBuf.writeLong(Layouts.STAT_INO_OFFSET, 100L + fd.value.toLong())
                statBuf.writeInt(Layouts.STAT_MODE_OFFSET, mode)
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val engine =
            createStubBridgeEngine(
                arch = arch,
                fs = fs,
                onClientRead = { _ -> LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L) },
                onClientWrite = { _, count -> LinuxNative.SyscallResult.Success(count) },
                onPoll = { LinuxNative.SyscallResult.Success(0L) },
                hasClientEvent = { false },
                onWakeupWrite = {},
            )
        engine.onFcntl = { fd, cmd, arg ->
            when (cmd) {
                NativeConstants.F_GETFL -> LinuxNative.SyscallResult.Success(fdFlags.getOrDefault(fd.value, 0L))
                NativeConstants.F_SETFL -> {
                    fcntlSetflCalls.incrementAndGet()
                    fdFlags[fd.value] = arg
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            }
        }
        engine.networking.onGetsockopt = { _, level, optname, optval, optlen ->
            if (level == NativeConstants.SOL_SOCKET && optname == NativeConstants.SO_TYPE) {
                optval.writeInt(0L, NativeConstants.SOCK_DGRAM)
                optlen.writeInt(0L, Int.SIZE_BYTES)
                LinuxNative.SyscallResult.Success(0L)
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOPROTOOPT, -1L)
            }
        }
        val fdTable =
            io.mazewall.profiler.internal.testing
                .FdDescriptorTable(engine)
        val payloadReader =
            io.mazewall.profiler.internal.testing.PayloadMemoryReader(
                io.mazewall.ffi.memory.TraceeMemoryReader
                    .captured(engine),
            )
        io.mazewall.profiler.internal.testing
            .prewarmInspectorRuntime(engine, arch, fdTable, payloadReader, engine.process.gettid().value)
        assertTrue(fstatCalls.get() > 0, "Expected prewarm to populate fdTable via fstat")
        assertTrue(fcntlSetflCalls.get() > 0, "Expected prewarm to toggle O_NONBLOCK via fcntl(F_SETFL)")
        fstatEnabled.set(false)
        val config =
            io.mazewall.profiler.internal.testing
                .FdClassifierConfig()
        assertNull(fdTable.inspectMetadata(WARM_SOCKET_FD.toInt(), config))
        assertNull(fdTable.inspectMetadata(0, config))
        assertNull(fdTable.inspectMetadata(1, config))
        assertEquals(
            0L,
            io.mazewall.profiler.internal.testing.ActiveTaskRegistry
                .currentScopeId(),
        )
    }

    private fun createStubBridgeEngine(
        arch: Arch,
        fs: MockNativeFileSystem,
        onClientRead: (ManagedSegment) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        onClientWrite: (ManagedSegment, Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        onPoll: (Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        hasClientEvent: () -> Boolean,
        onWakeupWrite: () -> Unit,
    ): MockNativeEngine {
        val socketNr = arch[Syscall.SOCKET].toLong()
        val wakeupSignaled = AtomicBoolean(false)
        val engine = MockNativeEngine(fileSystem = fs)
        engine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (nr == socketNr) {
                LinuxNative.SyscallResult.Success(WARM_SOCKET_FD)
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
            }
        }
        engine.memory.onRead = { fd, buf, _ ->
            if (fd.value == WAKEUP_FD) {
                wakeupSignaled.set(false)
                LinuxNative.SyscallResult.Success(8L)
            } else {
                onClientRead(buf)
            }
        }
        engine.memory.onWrite = { fd, buf, count ->
            when (fd.value) {
                WAKEUP_FD -> {
                    wakeupSignaled.set(true)
                    onWakeupWrite()
                    LinuxNative.SyscallResult.Success(count)
                }
                CLIENT_FD -> onClientWrite(buf, count)
                else -> LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
            }
        }
        engine.onPoll = { _, _, timeoutMs -> onPoll(timeoutMs) }
        engine.subprocess.onEpollCreate1 = { LinuxNative.SyscallResult.Success(EPOLL_FD.toLong()) }
        engine.subprocess.onEventfd = { _, _ -> LinuxNative.SyscallResult.Success(WAKEUP_FD.toLong()) }
        engine.subprocess.onEpollCtl = { _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
        engine.subprocess.onEpollWait = { _, events, _, _ ->
            when {
                wakeupSignaled.get() -> {
                    events.writeIntUnaligned(Layouts.EPOLL_EVENT_EVENTS_OFFSET, NativeConstants.EPOLLIN)
                    events.writeLongUnaligned(Layouts.EPOLL_EVENT_DATA_OFFSET, EPOLL_TOKEN_WAKEUP)
                    LinuxNative.SyscallResult.Success(1L)
                }
                hasClientEvent() -> {
                    events.writeIntUnaligned(Layouts.EPOLL_EVENT_EVENTS_OFFSET, NativeConstants.EPOLLIN)
                    events.writeLongUnaligned(Layouts.EPOLL_EVENT_DATA_OFFSET, EPOLL_TOKEN_CLIENT)
                    LinuxNative.SyscallResult.Success(1L)
                }
                else -> {
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(2L))
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }
        return engine
    }

    private fun classifyAssertionError(err: ProfilerAssertionError): String =
        when (err) {
            is SbobAssertionError -> "sbob"
            is MazewallAssertionError -> "mazewall"
            is BarrierTimeoutException -> "barrier"
            is FaultNotTriggeredException -> "fault"
        }

    private fun expiryRecordingHandler(
        name: String,
        expiredEvents: MutableList<String>,
    ): InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.Continue

            override fun onInspectionExpired(notifId: Long) {
                expiredEvents.add("$name:$notifId")
            }

            override fun onInspectionExpired(
                notifId: Long,
                tid: Int,
                syscallNr: Int,
                syscallName: String?,
            ) {
                expiredEvents.add("$name:$notifId:$tid:$syscallNr:$syscallName")
            }
        }

    private fun assertSnapshotInvariants(
        snap: SubprocessProfileRunner.StreamCaptureSnapshot,
        maxBytes: Int,
    ) {
        assertTrue(snap.bytes.size <= maxBytes, "Snapshot exceeded maxBytes: ${snap.bytes.size} > $maxBytes")
        if (snap.truncated) {
            assertEquals(maxBytes, snap.bytes.size, "Truncated snapshot must be full length")
        }
        for (i in snap.bytes.indices) {
            assertEquals((i % BYTE_MOD).toByte(), snap.bytes[i], "Byte mismatch at index $i")
        }
    }

    private companion object {
        const val CLIENT_FD = 60
        const val WARM_SOCKET_FD = 61L
        const val EPOLL_FD = 62
        const val WAKEUP_FD = 63
        const val EPOLL_TOKEN_CLIENT = 1L
        const val EPOLL_TOKEN_WAKEUP = 2L
        const val BYTE_MOD = 256
        const val MAX_CHUNK_BYTES = 128
    }
}
