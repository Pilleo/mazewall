@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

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
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BarrierTimeoutException
import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.IoBoundarySpec
import io.mazewall.profiler.api.KernelViolation
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.SyscallMatchContext
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.api.ViolationThread
import io.mazewall.profiler.api.ViolationTiming
import io.mazewall.profiler.internal.SockaddrDecoder
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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

    internal fun failLoopStateForTest(cause: Throwable) {
        failPendingQueries(cause)
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Inspector loop must capture any failure so pending callers fail fast instead of hanging.
    @Suppress("TooGenericExceptionCaught")
    private fun runLoop() {
        try {
            prewarmInspectionClasses()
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
        } catch (t: Throwable) {
            failLoop(t)
        }
    }

    private fun failLoop(cause: Throwable) {
        stopRequested.set(true)
        tidReady.completeExceptionally(cause)
        System.err.println("mazewall-test-inspector failed: ${cause.javaClass.simpleName}: ${cause.message.orEmpty()}")
        failPendingQueries(cause)
        val clientFd = socketRef.get()
        if (clientFd != null && clientFd.isLiveForIo()) {
            outbound.offer(TestSupervisorProtocol.encodeCommand(SupervisorCommand.EnterPassThrough))
            NativeArena.ofConfined().use { arena ->
                val writeBuf = arena.allocate(IO_BUFFER_BYTES, ALIGN_8)
                drainOutbound(clientFd, writeBuf)
            }
        }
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
        val _ = LiveStackCorrelator.readOsThreadComm(selfTid)
        val _ = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false)
        val _ = fdTable.inspect(0, FdClassifierConfig())
        val _ = PayloadMemoryReader.looksLikeTlsAppData(ByteArray(TLS_PREWARM_BYTES))
        val _ = LiveStackCorrelator.captureStackTrace(Thread.currentThread())
        val _ = java.nio.charset.StandardCharsets.ISO_8859_1
        val _ =
            java.nio.ByteBuffer
                .allocate(1)
                .order(java.nio.ByteOrder.nativeOrder())
        prewarmSocketAndMemoryPaths(selfTid)
        prewarmIoEvaluatorPaths()
        for (cls in PREWARM_CLASSES) {
            val _ = Class.forName(cls.name, true, cls.classLoader)
        }
    }

    private fun prewarmSocketAndMemoryPaths(selfTid: Int) {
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
            val _ = with(arena) { payloadReader.readPathOperand(Tid(selfTid), ObservedTestSyscall.OPEN, longArrayOf(pathSeg.address())) }
            val tsSeg = arena.allocate(PREWARM_TIMESPEC_BYTES)
            tsSeg.writeInt(0L, 0)
            val _ = with(arena) { payloadReader.readTimespecNonZero(Tid(selfTid), tsSeg.address()) }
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
        val evaluator = IoBoundaryEvaluator(IoBoundarySpec.builder().build())
        val corr = TaskCorrelation(0L, -1L, "prewarm", false, false, emptyList(), "prewarm")
        val obs =
            IoSyscallObservation(
                syscall = ObservedTestSyscall.READ,
                syscallNumber = 0,
                fdMeta = null,
                pathOperand = null,
                correlation = corr,
                offsetMillis = 0.0,
                afterScopeClose = false,
                isScopeAffiliated = true,
                eventMeta = IoEventMeta(tid = 0, notifId = 1L),
            )
        evaluator.evaluateSyscall(obs)
        evaluator.onCommit(1L, valid = false)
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
                BarrierTimeoutException::class.java,
                SyscallMatchContext::class.java,
                NotifDecision.Continue::class.java,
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
            )
    }
}
