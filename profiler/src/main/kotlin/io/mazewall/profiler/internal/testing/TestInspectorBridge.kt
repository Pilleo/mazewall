@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.EpollEventSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BarrierArrival
import io.mazewall.profiler.api.BarrierTimeoutDiagnostics
import io.mazewall.profiler.api.BarrierTimeoutException
import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.IoBoundarySpec
import io.mazewall.profiler.api.KernelViolation
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.NonBlockingSpec
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.SyscallMatchContext
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.api.ViolationThread
import io.mazewall.profiler.api.ViolationTiming
import io.mazewall.profiler.internal.SockaddrDecoder
import io.mazewall.profiler.internal.engine.OpenHowFlagDecoder
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/** Dedicated bypass-registered inspector loop exchanging frames with `ProfilerDaemon --test-supervisor`. */
internal class TestInspectorBridge(
    private val native: NativeEngine,
    private val arch: Arch,
) {
    val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
    val fdTable = FdDescriptorTable(native)
    val pendingQueries = ConcurrentHashMap<Long, CompletableFuture<Map<Int, Long>>>()
    private val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
    private val syscallByNr = TestSyscallCatalog.byNumber(arch)
    private val outbound = ConcurrentLinkedQueue<ByteArray>()
    private val tidReady = CompletableFuture<Int>()
    private val loopStart = CountDownLatch(1)
    private val loopState = AtomicReference<InspectorLoopState>(InspectorLoopState.Running)
    private val socketRef = AtomicReference<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?>(null)
    private val pollerState = PollerState()

    @Volatile
    private var thread: Thread? = null

    fun startAndCaptureTid(): Int {
        val t =
            Thread
                .ofPlatform()
                .daemon(true)
                .inheritInheritableThreadLocals(false)
                .name("mazewall-test-inspector")
                .start { runLoop() }
        thread = t
        return tidReady.get(STARTUP_READY_TIMEOUT_SEC, TimeUnit.SECONDS)
    }

    fun beginLoop(clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        socketRef.set(clientFd)
        loopStart.countDown()
    }

    fun enqueueCommand(cmd: SupervisorCommand) {
        outbound.offer(TestSupervisorProtocol.encodeCommand(cmd))
        signalWakeupIfExternal()
    }

    fun submitFutexQuery(
        reqId: Long,
        tids: List<Int>,
    ): CompletableFuture<Map<Int, Long>> {
        val future = CompletableFuture<Map<Int, Long>>()
        val preErr = terminalFailureOrNull()
        if (preErr != null) {
            future.completeExceptionally(preErr)
        } else {
            pendingQueries[reqId] = future
            val postErr = terminalFailureOrNull()
            if (postErr != null) {
                pendingQueries.remove(reqId)?.completeExceptionally(postErr)
            } else {
                enqueueCommand(SupervisorCommand.QueryFutex(reqId, tids))
            }
        }
        return future
    }

    fun stopAndJoin() {
        val transitioned = loopState.compareAndSet(InspectorLoopState.Running, InspectorLoopState.Stopped)
        val t = thread
        if (transitioned && t != null && t.isAlive && Thread.currentThread() !== t) {
            writeWakeupFd()
        }
        loopStart.countDown()
        if (t != null) {
            try {
                t.join(INSPECTOR_JOIN_MS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            if (!t.isAlive) {
                closePollerFds()
            }
        } else {
            closePollerFds()
        }
        pendingQueries.values.forEach { it.complete(emptyMap()) }
        pendingQueries.clear()
    }

    internal fun failLoopStateForTest(cause: Throwable) {
        recordFailure(cause)
        failPendingQueries(cause)
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Inspector loop must capture any failure so pending callers fail fast instead of hanging.
    @Suppress("TooGenericExceptionCaught")
    private fun runLoop() {
        try {
            prewarmInspectionClasses()
            // Open epoll + eventfd before tidReady so they exist prior to any IoBoundary beforeFds snapshot.
            openPollerFds()
            pollerState.pollerRef.get()?.let { poller ->
                prewarmPollerFds(native, poller.epfd, poller.wakeupFd)
            }
            tidReady.complete(native.process.gettid().value)
            awaitStart()
            val clientFd = socketRef.get() ?: return
            val poller = pollerState.pollerRef.get() ?: return
            registerClientFd(poller.epfd, clientFd)
            val decoder = TestSupervisorProtocol.FrameStreamDecoder()
            NativeArena.ofConfined().use { arena ->
                val events = EpollEventSegment.allocateArray(arena, EPOLL_EVENT_CAPACITY)
                val wakeupBuf = arena.allocate(Long.SIZE_BYTES.toLong(), ALIGN_8)
                val readBuf = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
                val writeBuf = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
                val writePfd = arena.allocate(Layouts.POLLFD_SIZE, ALIGN_8)
                while (isRunning()) {
                    pollerState.wakeupPending.set(false)
                    drainOutbound(clientFd, writeBuf, writePfd)
                    waitAndDispatch(poller.epfd, clientFd, events, wakeupBuf, readBuf, writeBuf, writePfd, decoder)
                }
                drainOutbound(clientFd, writeBuf, writePfd, allowWhenStopped = true)
            }
        } catch (t: Error) {
            failLoop(t)
            throw t
        } catch (t: Exception) {
            failLoop(t)
        }
    }

    private fun failLoop(cause: Throwable) {
        recordFailure(cause)
        tidReady.completeExceptionally(cause)
        System.err.println("mazewall-test-inspector failed: ${cause.javaClass.simpleName}: ${cause.message.orEmpty()}")
        failPendingQueries(cause)
        val clientFd = socketRef.get()
        if (clientFd != null && clientFd.isLiveForIo()) {
            outbound.offer(TestSupervisorProtocol.encodeCommand(SupervisorCommand.EnterPassThrough))
            NativeArena.ofConfined().use { arena ->
                val writeBuf = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
                val writePfd = arena.allocate(Layouts.POLLFD_SIZE, ALIGN_8)
                drainOutbound(clientFd, writeBuf, writePfd, allowWhenStopped = true)
            }
        }
    }

    private fun isRunning(): Boolean = loopState.get() is InspectorLoopState.Running

    private fun requestStop() {
        loopState.compareAndSet(InspectorLoopState.Running, InspectorLoopState.Stopped)
    }

    private fun recordFailure(cause: Throwable) {
        while (true) {
            val current = loopState.get()
            if (current is InspectorLoopState.Failed) return
            if (loopState.compareAndSet(current, InspectorLoopState.Failed(cause))) return
        }
    }

    private fun terminalFailureOrNull(): Throwable? =
        when (val current = loopState.get()) {
            InspectorLoopState.Running -> null
            InspectorLoopState.Stopped -> IllegalStateException("mazewall-test-inspector loop is stopped")
            is InspectorLoopState.Failed -> current.cause
        }

    private fun failPendingQueries(cause: Throwable) {
        val iterator = pendingQueries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            iterator.remove()
            entry.value.completeExceptionally(cause)
        }
    }

    private fun prewarmInspectionClasses() {
        val selfTid = native.process.gettid().value
        prewarmInspectorRuntime(native, arch, fdTable, payloadReader, selfTid)
    }

    private fun awaitStart() {
        try {
            loopStart.await()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun openPollerFds() {
        val createdEpfd =
            native.subprocess
                .epollCreate1(NativeConstants.EPOLL_CLOEXEC)
                .getFdOrThrow("epoll_create1(inspector)", FileDescriptorRole.Epoll)
        val createdWakeup =
            ResourceRetirement.runWithRollback(
                action = {
                    native.subprocess
                        .eventfd(0, NativeConstants.EFD_NONBLOCK or NativeConstants.EFD_CLOEXEC)
                        .getFdOrThrow("eventfd(inspector)", FileDescriptorRole.Generic)
                },
                rollback = {
                    if (createdEpfd.isLiveForIo()) createdEpfd.close(native.fileSystem)
                },
            )
        val _ =
            ResourceRetirement.runWithRollback(
                action = {
                    NativeArena.ofConfined().use { arena ->
                        val ev = EpollEventSegment.allocate(arena)
                        ev.setEvents(NativeConstants.EPOLLIN)
                        ev.setData(EPOLL_TOKEN_WAKEUP)
                        native.subprocess
                            .epollCtl(createdEpfd, NativeConstants.EPOLL_CTL_ADD, createdWakeup.value, ev.managed)
                            .getOrThrow("epoll_ctl(ADD, wakeupFd)")
                    }
                },
                rollback = {
                    if (createdWakeup.isLiveForIo()) createdWakeup.close(native.fileSystem)
                    if (createdEpfd.isLiveForIo()) createdEpfd.close(native.fileSystem)
                },
            )
        pollerState.pollerRef.set(PollerFds(createdEpfd, createdWakeup))
    }

    private fun registerClientFd(
        activeEpfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        NativeArena.ofConfined().use { arena ->
            val ev = EpollEventSegment.allocate(arena)
            ev.setEvents(NativeConstants.EPOLLIN or NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR)
            ev.setData(EPOLL_TOKEN_CLIENT)
            native.subprocess
                .epollCtl(activeEpfd, NativeConstants.EPOLL_CTL_ADD, clientFd.value, ev.managed)
                .getOrThrow("epoll_ctl(ADD, clientFd)")
        }
    }

    private fun closePollerFds() {
        val poller = pollerState.pollerRef.getAndSet(null) ?: return
        if (poller.wakeupFd.isLiveForIo()) poller.wakeupFd.close(native.fileSystem)
        if (poller.epfd.isLiveForIo()) poller.epfd.close(native.fileSystem)
    }

    private fun signalWakeupIfExternal() {
        val t = thread
        val shouldSignal =
            t != null &&
                Thread.currentThread() !== t &&
                loopState.get() is InspectorLoopState.Running &&
                t.isAlive &&
                pollerState.wakeupPending.compareAndSet(false, true)
        if (shouldSignal) {
            writeWakeupFd()
        }
    }

    private fun writeWakeupFd() {
        val w = pollerState.pollerRef.get()?.wakeupFd ?: return
        if (!w.isLiveForIo()) return
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(Long.SIZE_BYTES.toLong(), ALIGN_8)
            buf.writeLong(0L, 1L)
            val _ = native.memory.write(w, buf, Long.SIZE_BYTES.toLong())
        }
    }

    private fun drainWakeupFd(wakeupBuf: ManagedSegment) {
        val w = pollerState.pollerRef.get()?.wakeupFd ?: return
        if (!w.isLiveForIo()) return
        val _ = native.memory.read(w, wakeupBuf, Long.SIZE_BYTES.toLong())
    }

    private fun waitAndDispatch(
        activeEpfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        events: EpollEventSegment,
        wakeupBuf: ManagedSegment,
        readBuf: ManagedSegment,
        writeBuf: ManagedSegment,
        writePfd: ManagedSegment,
        decoder: TestSupervisorProtocol.FrameStreamDecoder,
    ) {
        val res = native.subprocess.epollWait(activeEpfd, events.managed, EPOLL_EVENT_CAPACITY, INSPECTOR_EPOLL_WAIT_MS)
        if (res !is LinuxNative.SyscallResult.Success || res.value <= 0L) return
        val count = res.value.toInt().coerceAtMost(EPOLL_EVENT_CAPACITY)
        for (i in 0 until count) {
            val token = events.getData(i)
            val revents = events.getEvents(i)
            if (token == EPOLL_TOKEN_WAKEUP) {
                drainWakeupFd(wakeupBuf)
            } else if (token == EPOLL_TOKEN_CLIENT) {
                if ((revents and NativeConstants.EPOLLIN) != 0) {
                    readAvailable(clientFd, readBuf, writeBuf, writePfd, decoder)
                }
                if ((revents and (NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR)) != 0) {
                    requestStop()
                }
            }
        }
    }

    private fun readAvailable(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        readBuf: ManagedSegment,
        writeBuf: ManagedSegment,
        writePfd: ManagedSegment,
        decoder: TestSupervisorProtocol.FrameStreamDecoder,
    ) {
        while (isRunning()) {
            val res = native.memory.read(clientFd, readBuf, readBuf.byteSize())
            when (res) {
                is LinuxNative.SyscallResult.Success -> {
                    val n = res.value.toInt()
                    if (n <= 0) {
                        requestStop()
                        return
                    }
                    val chunk = ByteArray(n)
                    ManagedSegment.copy(readBuf, 0L, chunk, 0, n)
                    decoder.append(chunk, n)
                    handleDecodedEvents(decoder)
                    drainOutbound(clientFd, writeBuf, writePfd)
                    if (n < readBuf.byteSize()) return
                }
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno != NativeConstants.EAGAIN && res.errno != NativeConstants.EINTR) {
                        requestStop()
                    }
                    return
                }
            }
        }
    }

    private fun handleDecodedEvents(decoder: TestSupervisorProtocol.FrameStreamDecoder) {
        while (true) {
            val frame = decoder.nextFrame() ?: break
            when (val event = TestSupervisorProtocol.decodeEvent(frame.type, frame.payload)) {
                is SupervisorEvent.Notification -> handleNotificationEvent(event)
                is SupervisorEvent.FutexCounts -> pendingQueries.remove(event.requestId)?.complete(event.counts)
                is SupervisorEvent.CommitOk -> activeHandler.get()?.onCommit(event.notifId, valid = true)
                is SupervisorEvent.CommitStale -> activeHandler.get()?.onCommit(event.notifId, valid = false)
            }
        }
    }

    private fun handleNotificationEvent(event: SupervisorEvent.Notification) {
        val handler = activeHandler.get()
        val syscall = syscallByNr[event.nr]
        val w = pollerState.pollerRef.get()?.wakeupFd
        val isInternalWakeupWrite =
            syscall == Syscall.WRITE &&
                event.args.isNotEmpty() &&
                w != null &&
                w.isLiveForIo() &&
                event.args[0] == w.value.toLong()
        val decision =
            when {
                isInternalWakeupWrite -> NotifDecision.ContinueUnstaged
                handler == null || syscall == null -> NotifDecision.ContinueUnstaged
                else ->
                    handler.handle(
                        InspectedNotifContext(
                            notifId = event.notifId,
                            tid = event.pid,
                            syscall = syscall,
                            syscallNumber = event.nr,
                            args = event.args,
                            native = native,
                            fdTable = fdTable,
                            payloadReader = payloadReader,
                        ),
                    )
            }
        val commitCmd =
            when (decision) {
                NotifDecision.Continue -> SupervisorCommand.ValidateAndCommit(event.notifId, CommitDecision.CONTINUE, 0)
                NotifDecision.ContinueUnstaged -> SupervisorCommand.ValidateAndCommit(event.notifId, CommitDecision.CONTINUE_NO_ACK, 0)
                is NotifDecision.HoldBarrier -> SupervisorCommand.ValidateAndCommit(event.notifId, CommitDecision.HOLD_BARRIER, decision.timeoutMs)
            }
        enqueueCommand(commitCmd)
    }

    private fun drainOutbound(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writeBuf: ManagedSegment,
        writePfd: ManagedSegment,
        allowWhenStopped: Boolean = false,
    ) {
        while (allowWhenStopped || isRunning()) {
            val frame = outbound.poll() ?: return
            if (!writeFrame(clientFd, writeBuf, writePfd, frame, allowWhenStopped)) return
        }
    }

    private fun writeFrame(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writeBuf: ManagedSegment,
        writePfd: ManagedSegment,
        frame: ByteArray,
        allowWhenStopped: Boolean,
    ): Boolean {
        var offset = 0
        while (offset < frame.size && (allowWhenStopped || isRunning())) {
            val len = (frame.size - offset).coerceAtMost(writeBuf.byteSize().toInt())
            ManagedSegment.copy(frame, offset, writeBuf, 0L, len)
            val res = native.memory.write(clientFd, writeBuf, len.toLong())
            when (res) {
                is LinuxNative.SyscallResult.Success ->
                    if (res.value > 0L) {
                        offset += res.value.toInt()
                    } else {
                        requestStop()
                        return false
                    }
                is LinuxNative.SyscallResult.Error ->
                    when (res.errno) {
                        NativeConstants.EINTR -> Thread.onSpinWait()
                        NativeConstants.EAGAIN -> awaitPollOut(clientFd, writePfd)
                        else -> {
                            requestStop()
                            return false
                        }
                    }
            }
        }
        return offset >= frame.size
    }

    private fun awaitPollOut(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writePfd: ManagedSegment,
    ) {
        writePfd.writeInt(Layouts.POLLFD_FD_OFFSET, clientFd.value)
        writePfd.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLOUT)
        writePfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
        val _ = native.raw.poll(writePfd, 1L, INSPECTOR_POLL_MS)
    }

    private class PollerState {
        val wakeupPending = AtomicBoolean(false)
        val pollerRef = AtomicReference<PollerFds?>(null)
    }

    private class PollerFds(
        val epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>,
        val wakeupFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
    )

    private sealed interface InspectorLoopState {
        data object Running : InspectorLoopState

        data object Stopped : InspectorLoopState

        class Failed(
            val cause: Throwable,
        ) : InspectorLoopState
    }

    private companion object {
        private const val STARTUP_READY_TIMEOUT_SEC = 30L
        private const val INSPECTOR_POLL_MS = 2
        private const val INSPECTOR_EPOLL_WAIT_MS = 500
        private const val EPOLL_EVENT_CAPACITY = 4
        private const val EPOLL_TOKEN_CLIENT = 1L
        private const val EPOLL_TOKEN_WAKEUP = 2L
        private const val INSPECTOR_JOIN_MS = 2_000L
        private const val IO_BUFFER_BYTES = 16_384L
        private const val ALIGN_8 = 8L
    }
}

private const val TLS_PREWARM_BYTES = 5
private const val PREWARM_PATH_BYTES = 16L
private const val PREWARM_TIMESPEC_BYTES = 16L
private const val PREWARM_SOCKADDR_BYTES = 16
private const val SIN_PORT_HI_OFFSET = 2
private const val SIN_PORT_LO_OFFSET = 3
private const val SIN_ADDR_FIRST_OFFSET = 4
private const val SIN_ADDR_LAST_OFFSET = 7
private const val LOOPBACK_PORT_HI: Byte = 0x15
private const val LOOPBACK_PORT_LO: Byte = 0x38
private const val LOOPBACK_OCTET_127: Byte = 127
private const val LOOPBACK_OCTET_1: Byte = 1
private const val PREWARM_DB_PORT = 5432
private const val PREWARM_EPOLL_EVENT_CAPACITY = 4
private const val PREWARM_ALIGN_8 = 8L

private fun prewarmInspectorRuntime(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    val _ = LiveStackCorrelator.readOsThreadComm(selfTid)
    val _ = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false)
    val _ = InternalSnapshotGuard.isActive(0L, -1)
    val _ = FdDescriptorTable.classifyFilePath("/dev/null")
    val _ = fdTable.inspect(0, FdClassifierConfig())
    val _ = PayloadMemoryReader.looksLikeTlsAppData(ByteArray(TLS_PREWARM_BYTES))
    val _ = LiveStackCorrelator.captureStackTrace(Thread.currentThread())
    val _ = java.nio.charset.StandardCharsets.ISO_8859_1
    val _ =
        java.nio.ByteBuffer
            .allocate(1)
            .order(java.nio.ByteOrder.nativeOrder())
    // Instant.now() initializes InstantSource / Clock, which Class.forName(Instant) alone skips.
    val _ = Instant.now()
    prewarmProtocolPaths()
    prewarmSocketAndMemoryPaths(native, arch, fdTable, payloadReader, selfTid)
    prewarmIoEvaluatorPaths()
    prewarmNonBlockingEvaluatorPaths(native, arch, fdTable, payloadReader, selfTid)
    for (cls in PREWARM_CLASSES) {
        val _ = Class.forName(cls.name, true, cls.classLoader)
    }
}

private fun prewarmProtocolPaths() {
    val _ = TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(1L, CommitDecision.CONTINUE_NO_ACK, 0))
    val _ = TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(1L, CommitDecision.CONTINUE, 0))
    val _ = TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(1L, CommitDecision.HOLD_BARRIER, 0))
    val syntheticEvents =
        listOf(
            SupervisorEvent.Notification(1L, 0, 0, LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT)),
            SupervisorEvent.CommitOk(1L),
            SupervisorEvent.CommitStale(1L),
            SupervisorEvent.FutexCounts(1L, emptyMap()),
        )
    for (event in syntheticEvents) {
        val _ = TestSupervisorProtocol.decodeEventsStream(TestSupervisorProtocol.encodeEvent(event))
    }
}

private fun prewarmNonBlockingEvaluatorPaths(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    val spec =
        NonBlockingSpec
            .builder()
            .threadNameRegex(Regex(".*"))
            .excludedThreadNameRegex(Regex("^$"))
            .includeUnboundMatchingThreads(true)
            .forbidContendedFutex(true)
            .allowBlockingCallsInside(TestInspectorBridge::class.java, "prewarmNonBlockingEvaluatorPaths")
            .build()
    val evaluator = NonBlockingPurityEvaluator(spec)
    val config = FdClassifierConfig()
    val startNanos = AtomicLong(System.nanoTime())
    for (syscall in PREWARM_NONBLOCKING_SYSCALLS) {
        val args =
            if (syscall == Syscall.POLL) {
                longArrayOf(0L, 0L, 1L, 0L, 0L, 0L)
            } else {
                LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT)
            }
        val ctx =
            InspectedNotifContext(
                notifId = 1L,
                tid = selfTid,
                syscall = syscall,
                syscallNumber = syscall.numberFor(arch),
                args = args,
                native = native,
                fdTable = fdTable,
                payloadReader = payloadReader,
            )
        NonBlockingPurityEvaluator.inspectAndEvaluate(ctx, config, evaluator, spec, startNanos)
    }
    evaluator.onCommit(1L, valid = true)
}

private fun prewarmPollerFds(
    native: NativeEngine,
    epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>,
    wakeupFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
) {
    NativeArena.ofConfined().use { arena ->
        val events = EpollEventSegment.allocateArray(arena, PREWARM_EPOLL_EVENT_CAPACITY)
        val wakeupBuf = arena.allocate(Long.SIZE_BYTES.toLong(), PREWARM_ALIGN_8)
        val _ = native.subprocess.epollWait(epfd, events.managed, PREWARM_EPOLL_EVENT_CAPACITY, 0)
        if (wakeupFd.isLiveForIo()) {
            wakeupBuf.writeLong(0L, 1L)
            val _ = native.memory.write(wakeupFd, wakeupBuf, Long.SIZE_BYTES.toLong())
            val _ = native.memory.read(wakeupFd, wakeupBuf, Long.SIZE_BYTES.toLong())
        }
    }
}

private fun prewarmSocketAndMemoryPaths(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    val warmSock =
        native.raw
            .syscall(
                arch[Syscall.SOCKET].toLong(),
                NativeArg.LongArg(NativeConstants.AF_UNIX.toLong()),
                NativeArg.LongArg((NativeConstants.SOCK_DGRAM or NativeConstants.SOCK_CLOEXEC).toLong()),
                NativeArg.LongArg(0L),
            ).getFdOrThrow("prewarm inspector socket", FileDescriptorRole.UnixSocket)
    try {
        val _ = fdTable.inspectMetadata(warmSock.value, FdClassifierConfig())
    } finally {
        warmSock.close(native.fileSystem)
    }
    NativeArena.ofConfined().use { arena ->
        val pathSeg = arena.allocate(PREWARM_PATH_BYTES)
        val pathBytes = "/dev/null\u0000".toByteArray(java.nio.charset.StandardCharsets.UTF_8)
        ManagedSegment.copy(pathBytes, 0, pathSeg, 0L, pathBytes.size)
        val _ = with(arena) { payloadReader.readPathOperand(Tid(selfTid), Syscall.OPEN, longArrayOf(pathSeg.address())) }
        val tsSeg = arena.allocate(PREWARM_TIMESPEC_BYTES)
        tsSeg.writeInt(0L, 0)
        val _ = with(arena) { payloadReader.readTimespecNonZero(Tid(selfTid), tsSeg.address()) }
        val pollSeg = arena.allocate(Layouts.POLLFD_SIZE, PREWARM_ALIGN_8)
        pollSeg.writeInt(Layouts.POLLFD_FD_OFFSET, -1)
        val _ = with(arena) { payloadReader.readPollFds(Tid(selfTid), pollSeg.address(), 1L) }
        val _ = with(arena) { payloadReader.hasPathWriteIntent(Tid(selfTid), Syscall.OPENAT, longArrayOf(0L, 0L, 0L), arch) }
        val _ =
            with(arena) {
                payloadReader.hasFailClosedPathWriteIntent(Tid(selfTid), Syscall.OPENAT2, longArrayOf(0L, 0L, 0L, 0L), arch)
            }
    }
    val loopbackSockaddr = ByteArray(PREWARM_SOCKADDR_BYTES)
    loopbackSockaddr[0] = NativeConstants.AF_INET.toByte()
    loopbackSockaddr[SIN_PORT_HI_OFFSET] = LOOPBACK_PORT_HI
    loopbackSockaddr[SIN_PORT_LO_OFFSET] = LOOPBACK_PORT_LO
    loopbackSockaddr[SIN_ADDR_FIRST_OFFSET] = LOOPBACK_OCTET_127
    loopbackSockaddr[SIN_ADDR_LAST_OFFSET] = LOOPBACK_OCTET_1
    val _ = SockaddrDecoder.decode(loopbackSockaddr)
}

private fun prewarmIoEvaluatorPaths() {
    val evaluator =
        IoBoundaryEvaluator(
            IoBoundarySpec
                .builder()
                .dbPorts(PREWARM_DB_PORT)
                .forbidConcurrentFdSharing(true)
                .build(),
        )
    val corr = TaskCorrelation(0L, -1L, "prewarm", false, false, emptyList(), "prewarm")
    val dbMeta =
        ObservedFdMetadata(
            fd = 0,
            kind = FdKind.DB_SOCKET,
            nonBlocking = true,
            path = null,
            peer = NetworkEndpoint("127.0.0.1", PREWARM_DB_PORT),
            soCookie = 1L,
            device = 1L,
            inode = 1L,
        )
    val obs =
        IoSyscallObservation(
            syscall = Syscall.WRITE,
            syscallNumber = 0,
            fdMeta = dbMeta,
            pathOperand = null,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta = IoEventMeta(tid = 0, notifId = 1L),
        )
    evaluator.evaluateSyscall(obs)
    evaluator.onCommit(1L, valid = true)
    val _ = evaluator.totalDbRoundtrips()
}

private val PREWARM_NONBLOCKING_SYSCALLS: List<Syscall> =
    listOf(
        Syscall.PREAD64,
        Syscall.READ,
        Syscall.WRITE,
        Syscall.OPENAT,
        Syscall.CONNECT,
        Syscall.POLL,
        Syscall.NANOSLEEP,
        Syscall.FUTEX,
    )

private val PREWARM_CLASSES: List<Class<*>> =
    listOf(
        CopyOnWriteArrayList::class.java,
        Instant::class.java,
        ObservedFdMetadata::class.java,
        FdKind::class.java,
        NetworkEndpoint::class.java,
        ConnectResolution.Resolved::class.java,
        SockaddrDecoder::class.java,
        PayloadSample::class.java,
        TaskCorrelation::class.java,
        ViolationRule::class.java,
        ViolationThread::class.java,
        ViolationTiming::class.java,
        KernelViolation::class.java,
        MazewallAssertionError::class.java,
        BarrierArrival::class.java,
        BarrierTimeoutDiagnostics::class.java,
        BarrierTimeoutException::class.java,
        SyscallMatchContext::class.java,
        StackTraceFormatter::class.java,
        ViolationDiagnostics::class.java,
        NotifDecision.Continue::class.java,
        NotifDecision.ContinueUnstaged::class.java,
        NotifDecision.HoldBarrier::class.java,
        SupervisorCommand.ValidateAndCommit::class.java,
        SupervisorEvent.Notification::class.java,
        SupervisorEvent.CommitOk::class.java,
        SupervisorEvent.CommitStale::class.java,
        SupervisorEvent.FutexCounts::class.java,
        IoBoundaryEvaluator::class.java,
        IoSyscallObservation::class.java,
        IoEventMeta::class.java,
        NonBlockingPurityEvaluator::class.java,
        NonBlockingObservation::class.java,
        NonBlockingEventMeta::class.java,
        InternalSnapshotGuard::class.java,
        OpenHowFlagDecoder::class.java,
    )
