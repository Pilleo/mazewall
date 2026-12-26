package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.ffi.memory.readShort
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.syscall.Arch
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/** Dedicated bypass-registered inspector loop exchanging frames with `ProfilerDaemon --test-supervisor`. */
internal class TestInspectorBridge(
    private val native: NativeEngine,
    arch: Arch,
) {
    val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
    val fdTable = FdDescriptorTable(native)
    val pendingQueries = ConcurrentHashMap<Long, CompletableFuture<Map<Int, Long>>>()
    private val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
    private val syscallByNr = ObservedTestSyscall.byNumber(arch)
    private val outbound = ConcurrentLinkedQueue<ByteArray>()
    private val tidReady = CompletableFuture<Int>()
    private val loopStart = CountDownLatch(1)
    private val stopRequested = AtomicBoolean(false)
    private val socketRef = AtomicReference<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?>(null)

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
    }

    fun stopAndJoin() {
        stopRequested.set(true)
        loopStart.countDown()
        val t = thread ?: return
        try {
            t.join(INSPECTOR_JOIN_MS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        pendingQueries.values.forEach { it.complete(emptyMap()) }
        pendingQueries.clear()
    }

    private fun runLoop() {
        tidReady.complete(native.process.gettid().value)
        awaitStart()
        val clientFd = socketRef.get() ?: return
        val decoder = TestSupervisorProtocol.FrameStreamDecoder()
        NativeArena.ofConfined().use { arena ->
            val pfd = arena.allocate(Layouts.POLLFD_SIZE, ALIGN_8)
            val readBuf = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
            val writeBuf = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
            while (!stopRequested.get()) {
                drainOutbound(clientFd, writeBuf)
                pollAndRead(clientFd, pfd, readBuf, decoder)
            }
            drainOutbound(clientFd, writeBuf)
        }
    }

    private fun awaitStart() {
        try {
            loopStart.await()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun pollAndRead(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pfd: ManagedSegment,
        readBuf: ManagedSegment,
        decoder: TestSupervisorProtocol.FrameStreamDecoder,
    ) {
        pfd.writeInt(Layouts.POLLFD_FD_OFFSET, clientFd.value)
        pfd.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
        pfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
        val pollRes = native.raw.poll(pfd, 1L, INSPECTOR_POLL_MS)
        if (pollRes !is LinuxNative.SyscallResult.Success || pollRes.value <= 0L) return
        val revents = pfd.readShort(Layouts.POLLFD_REVENTS_OFFSET).toInt()
        if ((revents and NativeConstants.POLLIN.toInt()) != 0) {
            readAvailable(clientFd, readBuf, decoder)
        }
        if ((revents and (NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt())) != 0) {
            stopRequested.set(true)
        }
    }

    private fun readAvailable(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        readBuf: ManagedSegment,
        decoder: TestSupervisorProtocol.FrameStreamDecoder,
    ) {
        while (!stopRequested.get()) {
            val res = native.memory.read(clientFd, readBuf, readBuf.byteSize())
            when (res) {
                is LinuxNative.SyscallResult.Success -> {
                    val n = res.value.toInt()
                    if (n <= 0) {
                        stopRequested.set(true)
                        return
                    }
                    val chunk = ByteArray(n)
                    ManagedSegment.copy(readBuf, 0L, chunk, 0, n)
                    decoder.append(chunk, n)
                    handleDecodedEvents(decoder)
                }
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno != NativeConstants.EAGAIN && res.errno != NativeConstants.EINTR) {
                        stopRequested.set(true)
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
        val decision =
            if (handler == null || syscall == null) {
                NotifDecision.Continue
            } else {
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
                NotifDecision.Continue -> SupervisorCommand.ValidateAndCommit(event.notifId, TestSupervisorProtocol.DECISION_CONTINUE, 0)
                is NotifDecision.HoldBarrier -> SupervisorCommand.ValidateAndCommit(event.notifId, TestSupervisorProtocol.DECISION_HOLD_BARRIER, decision.timeoutMs)
            }
        enqueueCommand(commitCmd)
    }

    private fun drainOutbound(
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        writeBuf: ManagedSegment,
    ) {
        while (true) {
            val frame = outbound.poll() ?: return
            var offset = 0
            while (offset < frame.size) {
                val len = (frame.size - offset).coerceAtMost(writeBuf.byteSize().toInt())
                ManagedSegment.copy(frame, offset, writeBuf, 0L, len)
                val res = native.memory.write(clientFd, writeBuf, len.toLong())
                if (res is LinuxNative.SyscallResult.Success && res.value > 0L) {
                    offset += res.value.toInt()
                } else if (res is LinuxNative.SyscallResult.Error && (res.errno == NativeConstants.EAGAIN || res.errno == NativeConstants.EINTR)) {
                    Thread.onSpinWait()
                } else {
                    stopRequested.set(true)
                    return
                }
            }
        }
    }

    private companion object {
        private const val STARTUP_READY_TIMEOUT_SEC = 30L
        private const val INSPECTOR_POLL_MS = 2
        private const val INSPECTOR_JOIN_MS = 2_000L
        private const val IO_BUFFER_BYTES = 16_384L
        private const val ALIGN_8 = 8L
    }
}
