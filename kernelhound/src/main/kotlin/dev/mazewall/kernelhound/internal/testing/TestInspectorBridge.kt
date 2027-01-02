@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.EpollEventSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/** Dedicated bypass-registered inspector loop exchanging frames with `TestSupervisorDaemonMain --fd3`. */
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
    private val loopState = AtomicReference<InspectorLoopState>(InspectorBridgeMachine.initialState())
    private val socketRef = AtomicReference<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?>(null)
    private val pollerState = PollerState()
    private val faultInjectedNotifs = ConcurrentHashMap.newKeySet<Long>()

    @Volatile
    private var thread: Thread? = null

    fun startAndCaptureTid(): Int {
        loopState.updateAndGet(InspectorBridgeMachine::onStartRequested)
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

    fun isStopped(): Boolean = InspectorBridgeMachine.isStopped(loopState.get())

    fun stopAndJoin(): Boolean {
        val prev = loopState.getAndUpdate(InspectorBridgeMachine::onStopRequested)
        val transitioned = InspectorBridgeMachine.isActiveOrStarting(prev)
        val t = thread
        if (transitioned && t != null && t.isAlive && Thread.currentThread() !== t) {
            writeWakeupFd()
        }
        loopStart.countDown()
        var stopped = true
        if (t != null) {
            try {
                t.join(INSPECTOR_JOIN_MS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            stopped = !t.isAlive
            if (stopped) {
                closePollerFds()
                faultInjectedNotifs.clear()
            }
        } else {
            closePollerFds()
            faultInjectedNotifs.clear()
        }
        val failure = terminalFailureOrNull() ?: IllegalStateException("mazewall-test-inspector loop is stopped")
        failPendingQueries(failure)
        return stopped
    }

    internal fun failLoopStateForTest(cause: Throwable) {
        loopState.updateAndGet { current -> InspectorBridgeMachine.onFailed(current, cause) }
        failPendingQueries(cause)
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Inspector loop must capture any failure so pending callers fail fast instead of hanging.
    @Suppress("TooGenericExceptionCaught")
    private fun runLoop() {
        try {
            val entered = loopState.updateAndGet(InspectorBridgeMachine::onLoopEntered)
            if (!InspectorBridgeMachine.isRunning(entered)) {
                val err = InspectorBridgeMachine.terminalFailureOrNull(entered) ?: IllegalStateException("mazewall-test-inspector loop is stopped")
                tidReady.completeExceptionally(err)
                return
            }
            prewarmInspectionClasses()
            if (!isRunning()) {
                val err = terminalFailureOrNull() ?: IllegalStateException("mazewall-test-inspector loop is stopped")
                tidReady.completeExceptionally(err)
                return
            }
            // Open epoll + eventfd before tidReady so they exist prior to any IoBoundary beforeFds snapshot.
            openPollerFds()
            pollerState.pollerRef.get()?.let { poller -> prewarmPollerFds(native, poller.epfd, poller.wakeupFd) }
            tidReady.complete(native.process.gettid().value)
            awaitStart()
            if (isRunning()) driveActiveLoop()
        } catch (t: Error) {
            failLoop(t)
            throw t
        } catch (t: Exception) {
            failLoop(t)
        }
    }

    private fun driveActiveLoop() {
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
    }

    private fun failLoop(cause: Throwable) {
        loopState.updateAndGet { current -> InspectorBridgeMachine.onFailed(current, cause) }
        tidReady.completeExceptionally(cause)
        System.err.println("mazewall-test-inspector failed: ${cause.javaClass.simpleName}: ${cause.message.orEmpty()}")
        failPendingQueries(cause)
        faultInjectedNotifs.clear()
        val clientFd = socketRef.get()
        if (clientFd != null && clientFd.isLiveForIo()) {
            outbound.clear()
            outbound.offer(TestSupervisorProtocol.encodeCommand(SupervisorCommand.EnterPassThrough))
            NativeArena.ofConfined().use { arena ->
                val writeBuf = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
                val writePfd = arena.allocate(Layouts.POLLFD_SIZE, ALIGN_8)
                drainOutbound(clientFd, writeBuf, writePfd, allowWhenStopped = true)
            }
        }
    }

    private fun isRunning(): Boolean = InspectorBridgeMachine.isRunning(loopState.get())

    private fun requestStop() {
        loopState.updateAndGet(InspectorBridgeMachine::onStopRequested)
    }

    private fun terminalFailureOrNull(): Throwable? = InspectorBridgeMachine.terminalFailureOrNull(loopState.get())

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
        synchronized(pollerState.ioLock) {
            val poller = pollerState.pollerRef.getAndSet(null) ?: return
            if (poller.wakeupFd.isLiveForIo()) poller.wakeupFd.close(native.fileSystem)
            if (poller.epfd.isLiveForIo()) poller.epfd.close(native.fileSystem)
        }
    }

    private fun signalWakeupIfExternal() {
        val t = thread
        val shouldSignal =
            t != null &&
                Thread.currentThread() !== t &&
                InspectorBridgeMachine.isRunning(loopState.get()) &&
                t.isAlive &&
                pollerState.wakeupPending.compareAndSet(false, true)
        if (shouldSignal) {
            writeWakeupFd()
        }
    }

    private fun writeWakeupFd() {
        synchronized(pollerState.ioLock) {
            val w = pollerState.pollerRef.get()?.wakeupFd ?: return
            if (!w.isLiveForIo()) return
            NativeArena.ofConfined().use { arena ->
                val buf = arena.allocate(Long.SIZE_BYTES.toLong(), ALIGN_8)
                buf.writeLong(0L, 1L)
                val _ = native.memory.write(w, buf, Long.SIZE_BYTES.toLong())
            }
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
                is SupervisorEvent.CommitOk -> {
                    val aborted = faultInjectedNotifs.remove(event.notifId)
                    activeHandler.get()?.onCommit(event.notifId, valid = true, abortedByFault = aborted)
                }
                is SupervisorEvent.CommitStale -> {
                    faultInjectedNotifs.remove(event.notifId)
                    activeHandler.get()?.onCommit(event.notifId, valid = false, abortedByFault = false)
                }
                is SupervisorEvent.InspectionExpired -> {
                    faultInjectedNotifs.remove(event.notifId)
                    val syscallName = if (event.nr >= 0) syscallByNr[event.nr]?.linuxName else null
                    activeHandler.get()?.onInspectionExpired(event.notifId, event.pid, event.nr, syscallName)
                }
            }
        }
    }

    private fun handleNotificationEvent(event: SupervisorEvent.Notification) {
        val handler = activeHandler.get()
        val syscall = syscallByNr[event.nr]
        val w = pollerState.pollerRef.get()?.wakeupFd
        val isInternalWakeupWrite =
            isInternalWakeupWrite(
                syscall = syscall,
                args = event.args,
                wakeupFd = w?.value,
                wakeupFdLive = w != null && w.isLiveForIo(),
                tid = event.pid,
                isExternalChild = IoBoundaryEffectRules::isExternalChildProcess,
            )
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
                is NotifDecision.FailWithErrno -> {
                    faultInjectedNotifs.add(event.notifId)
                    SupervisorCommand.ValidateAndCommit(event.notifId, CommitDecision.FAIL_ERRNO, decision.errno)
                }
            }
        enqueueCommand(commitCmd)
    }

    private fun drainOutbound(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writeBuf: ManagedSegment,
        writePfd: ManagedSegment,
        allowWhenStopped: Boolean = false,
        deadlineNanos: Long? = if (allowWhenStopped) System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(STOPPED_DRAIN_TIMEOUT_MS) else null,
    ) {
        while ((allowWhenStopped || isRunning()) && (deadlineNanos == null || System.nanoTime() - deadlineNanos < 0L)) {
            val frame = outbound.poll() ?: return
            if (!writeFrame(clientFd, writeBuf, writePfd, frame, allowWhenStopped, deadlineNanos)) return
        }
    }

    private fun writeFrame(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writeBuf: ManagedSegment,
        writePfd: ManagedSegment,
        frame: ByteArray,
        allowWhenStopped: Boolean,
        deadlineNanos: Long? = null,
    ): Boolean {
        var offset = 0
        while (offset < frame.size && (allowWhenStopped || isRunning())) {
            if (deadlineNanos != null && System.nanoTime() - deadlineNanos >= 0L) return false
            val len = (frame.size - offset).coerceAtMost(writeBuf.byteSize().toInt())
            ManagedSegment.copy(frame, offset, writeBuf, 0L, len)
            val advanced = handleWriteOutcome(native.memory.write(clientFd, writeBuf, len.toLong()), clientFd, writePfd, deadlineNanos)
            if (advanced < 0) return false
            offset += advanced
        }
        return offset >= frame.size
    }

    private fun handleWriteOutcome(
        res: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writePfd: ManagedSegment,
        deadlineNanos: Long?,
    ): Int =
        when (res) {
            is LinuxNative.SyscallResult.Success ->
                if (res.value > 0L) {
                    res.value.toInt()
                } else {
                    requestStop()
                    -1
                }
            is LinuxNative.SyscallResult.Error ->
                when (res.errno) {
                    NativeConstants.EINTR -> {
                        Thread.onSpinWait()
                        0
                    }
                    NativeConstants.EAGAIN -> if (awaitPollOut(clientFd, writePfd, deadlineNanos)) 0 else -1
                    else -> {
                        requestStop()
                        -1
                    }
                }
        }

    private fun awaitPollOut(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writePfd: ManagedSegment,
        deadlineNanos: Long?,
    ): Boolean {
        val timeoutMs =
            if (deadlineNanos == null) {
                INSPECTOR_POLL_MS
            } else {
                val remainingNanos = deadlineNanos - System.nanoTime()
                if (remainingNanos <= 0L) return false
                TimeUnit.NANOSECONDS
                    .toMillis(remainingNanos)
                    .coerceIn(1L, INSPECTOR_POLL_MS.toLong())
                    .toInt()
            }
        writePfd.writeInt(Layouts.POLLFD_FD_OFFSET, clientFd.value)
        writePfd.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLOUT)
        writePfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
        val _ = native.raw.poll(writePfd, 1L, timeoutMs)
        return true
    }

    private class PollerState {
        val ioLock = Any()
        val wakeupPending = AtomicBoolean(false)
        val pollerRef = AtomicReference<PollerFds?>(null)
    }

    private class PollerFds(
        val epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>,
        val wakeupFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
    )

    internal companion object {
        private const val STARTUP_READY_TIMEOUT_SEC = 30L
        private const val INSPECTOR_POLL_MS = 2
        private const val STOPPED_DRAIN_TIMEOUT_MS = 500L
        private const val INSPECTOR_EPOLL_WAIT_MS = 500
        private const val EPOLL_EVENT_CAPACITY = 4
        private const val EPOLL_TOKEN_CLIENT = 1L
        private const val EPOLL_TOKEN_WAKEUP = 2L
        private const val INSPECTOR_JOIN_MS = 2_000L
        private const val IO_BUFFER_BYTES = 16_384L
        private const val ALIGN_8 = 8L

        internal fun isInternalWakeupWrite(
            syscall: Syscall?,
            args: LongArray,
            wakeupFd: Int?,
            wakeupFdLive: Boolean,
            tid: Int,
            isExternalChild: (Int) -> Boolean,
        ): Boolean =
            syscall == Syscall.WRITE &&
                args.isNotEmpty() &&
                wakeupFd != null &&
                wakeupFdLive &&
                args[0] == wakeupFd.toLong() &&
                !isExternalChild(tid)
    }
}
