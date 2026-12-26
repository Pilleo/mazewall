@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.readShort
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeShort
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.ChildProcessResources
import io.mazewall.platform.process.ChildStartupTransaction
import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.SocketIo
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.profiler.api.OnUnsupportedPlatform
import io.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL
import io.mazewall.profiler.internal.engine.ProfilerDaemon
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal sealed interface NotifDecision {
    data object Continue : NotifDecision

    class HoldBarrier(
        val timeoutMs: Int,
    ) : NotifDecision
}

internal class InspectedNotifContext(
    val notifId: Long,
    val tid: Int,
    val syscall: ObservedTestSyscall,
    val syscallNumber: Int,
    val args: LongArray,
    val native: NativeEngine,
    val fdTable: FdDescriptorTable,
    val payloadReader: PayloadMemoryReader,
)

internal interface InspectedNotifHandler {
    fun handle(ctx: InspectedNotifContext): NotifDecision

    fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {}
}

/**
 * Install-once multiplexed `seccomp_unotify` runtime driving `ProfilerDaemon --test-supervisor`.
 *
 * Uses a direct pure-user-space `Thread.onSpinWait()` handshake between Step 1 (`NEW_LISTENER`) and
 * Step 2 (`TSYNC`) so installing `TestProfilerBpfFilter` (which traps `FUTEX_WAIT`) can never deadlock.
 */
internal object TestProfilerRuntime {
    const val RULE_IO_BOUNDARY: Int = 1 shl 0
    const val RULE_NON_BLOCKING: Int = 1 shl 1
    const val RULE_BARRIER: Int = 1 shl 2
    const val RULE_CONTENTION: Int = 1 shl 3

    private const val STARTUP_READY_TIMEOUT_SEC = 30L
    private const val HANDSHAKE_TIMEOUT_MS = 10_000L
    private const val INSPECTOR_POLL_MS = 2
    private const val INSPECTOR_JOIN_MS = 2_000L
    private const val COMMAND_SYNC_TIMEOUT_SEC = 10L
    private const val IO_BUFFER_BYTES = 16_384L
    private const val ALIGN_8 = 8L

    private val lifecycleLock = Any()
    private val sessionRef = AtomicReference<RuntimeSession?>(null)
    private val requestIds = AtomicLong(1L)

    fun isSupported(): Boolean {
        if (!isLinuxOs()) return false
        val arch = resolveArchOrNull() ?: return false
        val native = LinuxNative.snapshot()
        val res =
            native.raw.syscall(
                arch.seccompSyscallNumber.toLong(),
                NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()),
                NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER),
                NativeArg.NullArg,
            )
        return res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EFAULT
    }

    fun checkPlatformGate(policy: OnUnsupportedPlatform): Boolean =
        evaluatePlatformGate(
            policy = policy,
            isLinux = isLinuxOs(),
            userNotifSupported = isSupported(),
        )

    internal fun evaluatePlatformGate(
        policy: OnUnsupportedPlatform,
        isLinux: Boolean,
        userNotifSupported: Boolean,
    ): Boolean {
        if (isLinux && userNotifSupported) return true
        return when (policy) {
            OnUnsupportedPlatform.SKIP_ALWAYS -> skipOrFalse("TestProfiler requires Linux 5.0+ with SECCOMP_RET_USER_NOTIF.")
            OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX ->
                if (!isLinux) {
                    skipOrFalse("TestProfiler requires Linux (current OS: ${System.getProperty("os.name")}).")
                } else {
                    throw UnsupportedKernelFeatureException("Linux kernel lacks SECCOMP_RET_USER_NOTIF support required by TestProfiler.")
                }
            OnUnsupportedPlatform.FAIL_ALWAYS -> throw unsupportedException(isLinux)
        }
    }

    private fun unsupportedException(isLinux: Boolean): RuntimeException =
        if (!isLinux) {
            UnsupportedPlatformException("TestProfiler requires Linux (current OS: ${System.getProperty("os.name")}).")
        } else {
            UnsupportedKernelFeatureException("Linux kernel lacks SECCOMP_RET_USER_NOTIF support required by TestProfiler.")
        }

    fun <T> withActiveHandler(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean = false,
        handler: InspectedNotifHandler,
        block: () -> T,
    ): T {
        val session = ensureStarted()
        val previous = session.activeHandler.getAndSet(handler)
        session.setModeAndSync(ruleMask, forwardFutex, resetFutexCounts)
        return try {
            block()
        } finally {
            if (previous == null) {
                session.setModeAndSync(ruleMask = 0, forwardFutex = false, resetFutexCounts = false)
            } else {
                val _ = session.queryFutexCounts(emptyList())
            }
            val _ = session.queryFutexCounts(emptyList())
            session.activeHandler.set(previous)
        }
    }

    fun setModeAndSync(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean,
    ) {
        ensureStarted().setModeAndSync(ruleMask, forwardFutex, resetFutexCounts)
    }

    fun releaseNotifs(notifIds: LongArray) {
        if (notifIds.isEmpty()) return
        sessionRef.get()?.enqueueCommand(SupervisorCommand.ReleaseNotifs(notifIds))
    }

    fun queryFutexCounts(tids: List<Int>): Map<Int, Long> = ensureStarted().queryFutexCounts(tids)

    fun registerBypassTid(
        tid: Int,
        enabled: Boolean,
    ) {
        sessionRef.get()?.enqueueCommand(SupervisorCommand.RegisterBypassTid(tid, enabled))
    }

    fun snapshotLiveDescriptors(): Set<DescriptorKey> {
        val session = sessionRef.get()
        val table = session?.fdTable ?: FdDescriptorTable(LinuxNative.snapshot())
        return table.snapshotLiveDescriptors()
    }

    fun shutdown() {
        val session =
            synchronized(lifecycleLock) {
                sessionRef.getAndSet(null)
            }
        session?.enterPassThroughAndStop()
        LiveStackCorrelator.stopSamplerForShutdown()
    }

    private fun ensureStarted(): RuntimeSession {
        sessionRef.get()?.let { return it }
        synchronized(lifecycleLock) {
            sessionRef.get()?.let { return it }
            val created = startRuntimeSession()
            sessionRef.set(created)
            return created
        }
    }

    private fun startRuntimeSession(): RuntimeSession {
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val samplerTid = LiveStackCorrelator.ensureSamplerStarted()
        val startup = ChildStartupTransaction(RealProcessLauncher, "mazewall-test-prof-", "test-prof.sock")
        val resources = launchDaemon(startup)
        val inspector = InspectorBridge(native, arch)
        var tsyncInstalled = false
        val clientFd =
            try {
                val inspectorTid = inspector.startAndCaptureTid()
                val fd = installFilterAndHandshake(native, arch, resources.endpoint.path, inspectorTid, samplerTid)
                tsyncInstalled = true
                fd
            } finally {
                if (!tsyncInstalled) {
                    inspector.stopAndJoin()
                    resources.retire()
                }
            }
        detachShutdownHookAndEndpoint(resources)
        val session = RuntimeSession(resources, inspector, clientFd)
        inspector.beginLoop(clientFd)
        return session
    }

    private fun detachShutdownHookAndEndpoint(resources: ChildProcessResources) {
        try {
            Runtime.getRuntime().removeShutdownHook(resources.shutdownHook)
        } catch (_: IllegalStateException) {
            // JVM shutdown already in progress.
        }
        resources.endpoint.retire()
    }

    private fun launchDaemon(startup: ChildStartupTransaction): ChildProcessResources =
        startup.runStartup { tx ->
            val spec =
                JvmChildSpec(
                    mainClass = ProfilerDaemon::class.java.name,
                    mainArgs = listOf("--test-supervisor", tx.endpoint.path),
                    maxHeap = "64m",
                    javaAgents = JavaAgentSelection.JacocoOnly,
                    extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS,
                )
            val _ = tx.start(spec)
            tx.startOutputPump(sentinel = DAEMON_READY_SENTINEL, onLine = {}, threadName = "mazewall-test-daemon-out")
            tx.registerShutdownHook { tx.endpoint.retire() }
            tx.awaitReady(STARTUP_READY_TIMEOUT_SEC)
            tx.commit()
        }

    private fun installFilterAndHandshake(
        native: NativeEngine,
        arch: Arch,
        socketPath: String,
        inspectorTid: Int,
        samplerTid: Int,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val handshake = TsyncHandshakeState()
        val installer =
            Thread
                .ofPlatform()
                .daemon(true)
                .inheritInheritableThreadLocals(false)
                .name("mazewall-test-tsync-installer")
                .start { runTwoStepTsyncInstaller(native, arch, handshake) }

        awaitStep1(handshake)
        val rawListenerFd = handshake.rawListenerFd.get()
        val step1Failure = handshake.failure.get()
        if (step1Failure != null) throw IllegalStateException("Step 1 NEW_LISTENER failed", step1Failure)
        check(rawListenerFd >= 0) { "Missing listenerFd after Step 1 seccomp install" }
        val listenerFd = adoptAndNormalizeListener(native, rawListenerFd, handshake)
        val clientFd = connectAndSendHello(native, socketPath, listenerFd, inspectorTid, samplerTid, handshake)
        handshake.command.set(TSYNC_CMD_PROCEED)
        installer.join(HANDSHAKE_TIMEOUT_MS)
        handshake.failure.get()?.let { throw IllegalStateException("Step 2 TSYNC failed", it) }
        val tsyncRes = handshake.tsyncOutcome.get()
        check(tsyncRes == TSYNC_OUTCOME_OK) { "Two-step TSYNC installer did not complete cleanly (outcome=$tsyncRes)" }
        return clientFd
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Installer thread must capture any failure to unblock awaitStep1 and exit cleanly.
    @Suppress("TooGenericExceptionCaught")
    private fun runTwoStepTsyncInstaller(
        native: NativeEngine,
        arch: Arch,
        handshake: TsyncHandshakeState,
    ) {
        try {
            NativeArena.ofConfined().use { arena ->
                val testFilter = TestProfilerBpfFilter.compile(arch)
                val dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch)
                val packedTest = with(arena) { native.memory.newSockFProg(testFilter.instructions) }
                val packedDummy = with(arena) { native.memory.newSockFProg(dummyAllow.instructions) }
                val seccompNr = arch.seccompSyscallNumber.toLong()
                val modeArg = NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong())
                val newListenerArg = NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER)
                val tsyncArg = NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong())
                val testProgArg = NativeArg.MemoryArg(packedTest)
                val dummyProgArg = NativeArg.MemoryArg(packedDummy)
                // Pre-touch atomics and wait primitive before installing seccomp filter.
                val _ = handshake.rawListenerFd.get()
                val _ = handshake.command.get()
                val _ = handshake.tsyncOutcome.get()
                Thread.onSpinWait()
                native.process
                    .prctl(PrctlCommand.SetNoNewPrivs(enabled = true))
                    .getOrThrow("prctl(PR_SET_NO_NEW_PRIVS)")
                val listenerRaw = installRawListener(native, seccompNr, modeArg, newListenerArg, testProgArg)
                if (listenerRaw < 0) {
                    handshake.tsyncOutcome.set(listenerRaw.toLong())
                    handshake.command.set(TSYNC_CMD_ABORT)
                    handshake.rawListenerFd.set(TSYNC_FAILED_FD)
                    return
                }
                handshake.rawListenerFd.set(listenerRaw)
                // Pure user-space spin: zero classloading, allocations, or syscalls until READY_ACK.
                while (handshake.command.get() == TSYNC_CMD_WAIT) {
                    Thread.onSpinWait()
                }
                if (handshake.command.get() == TSYNC_CMD_PROCEED) {
                    handshake.tsyncOutcome.set(runRawTsync(native, seccompNr, modeArg, tsyncArg, dummyProgArg))
                }
            }
        } catch (t: Throwable) {
            handshake.failure.set(t)
            if (handshake.rawListenerFd.get() == TSYNC_PENDING_FD) {
                handshake.rawListenerFd.set(TSYNC_FAILED_FD)
            }
        }
    }

    private fun installRawListener(
        native: NativeEngine,
        seccompNr: Long,
        modeArg: NativeArg.LongArg,
        newListenerArg: NativeArg.LongArg,
        testProgArg: NativeArg.MemoryArg,
    ): Int {
        while (true) {
            val res = native.raw.syscall(seccompNr, modeArg, newListenerArg, testProgArg)
            if (res is LinuxNative.SyscallResult.Error) {
                if (res.errno == NativeConstants.EINTR) continue
                return -res.errno
            }
            if (res is LinuxNative.SyscallResult.Success) {
                return res.value.toInt()
            }
        }
    }

    private fun runRawTsync(
        native: NativeEngine,
        seccompNr: Long,
        modeArg: NativeArg.LongArg,
        tsyncArg: NativeArg.LongArg,
        dummyProgArg: NativeArg.MemoryArg,
    ): Long {
        while (true) {
            val res = native.raw.syscall(seccompNr, modeArg, tsyncArg, dummyProgArg)
            if (res is LinuxNative.SyscallResult.Error) {
                if (res.errno == NativeConstants.EINTR) continue
                return -res.errno.toLong()
            }
            if (res is LinuxNative.SyscallResult.Success) {
                return if (res.value <= 0L) TSYNC_OUTCOME_OK else res.value
            }
        }
    }

    private fun adoptAndNormalizeListener(
        native: NativeEngine,
        rawFd: Int,
        handshake: TsyncHandshakeState,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        val listener = FileDescriptor.acquired(rawFd, FileDescriptorRole.SeccompNotif)
        var ok = false
        try {
            native.raw.fcntl(listener, NativeConstants.F_SETFD, NativeConstants.FD_CLOEXEC.toLong()).getOrThrow("fcntl(listener, FD_CLOEXEC)")
            val flags = native.raw.fcntl(listener, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(listener, F_GETFL)")
            native.raw.fcntl(listener, NativeConstants.F_SETFL, flags or NativeConstants.O_NONBLOCK).getOrThrow("fcntl(listener, O_NONBLOCK)")
            ok = true
            return listener
        } finally {
            if (!ok) {
                handshake.command.set(TSYNC_CMD_ABORT)
                if (listener.isLiveForIo()) listener.close(native.fileSystem)
            }
        }
    }

    private fun awaitStep1(handshake: TsyncHandshakeState) {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(HANDSHAKE_TIMEOUT_MS)
        while (handshake.rawListenerFd.get() == TSYNC_PENDING_FD && System.nanoTime() < deadline) {
            Thread.sleep(1L)
        }
        handshake.failure.get()?.let { throw IllegalStateException("Step 1 NEW_LISTENER failed", it) }
        val fd = handshake.rawListenerFd.get()
        if (fd == TSYNC_FAILED_FD) {
            error("Step 1 NEW_LISTENER failed with outcome=${handshake.tsyncOutcome.get()}")
        }
        check(fd >= 0) { "Timed out waiting for Step 1 NEW_LISTENER install (fd=$fd)" }
    }

    private fun connectAndSendHello(
        native: NativeEngine,
        socketPath: String,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        inspectorTid: Int,
        samplerTid: Int,
        handshake: TsyncHandshakeState,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val clientFd = SupervisorSocketUtils.connectDescriptorWithRetry(socketPath, native)
        var committed = false
        try {
            val helloBytes = TestSupervisorProtocol.encodeHello(TestSupervisorHello(inspectorTid, samplerTid))
            NativeArena.ofConfined().use { arena ->
                val helloSeg = arena.allocate(helloBytes.size.toLong())
                ManagedSegment.copy(helloBytes, 0, helloSeg, 0L, helloBytes.size)
                SocketIo.writeFully(native.memory, clientFd, helloSeg, helloBytes.size.toLong()).getOrThrow("send HELLO")
            }
            check(SupervisorSocketUtils.sendDescriptor(clientFd, listenerFd, native.networking)) {
                "Failed to send listenerFd via SCM_RIGHTS to --test-supervisor"
            }
            if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
            awaitReadyAck(native, clientFd)
            val flags = native.raw.fcntl(clientFd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL)")
            native.raw.fcntl(clientFd, NativeConstants.F_SETFL, flags or NativeConstants.O_NONBLOCK).getOrThrow("fcntl(F_SETFL, O_NONBLOCK)")
            committed = true
            return clientFd
        } finally {
            if (!committed) {
                handshake.command.set(TSYNC_CMD_ABORT)
                if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
                if (clientFd.isLiveForIo()) clientFd.close(native.fileSystem)
            }
        }
    }

    private fun awaitReadyAck(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        NativeArena.ofConfined().use { arena ->
            val ack = arena.allocate(1L)
            val pfd = arena.allocate(Layouts.POLLFD_SIZE, ALIGN_8)
            pfd.writeInt(Layouts.POLLFD_FD_OFFSET, clientFd.value)
            pfd.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            SocketIo
                .readFully(native.memory, clientFd, ack, 1L, Deadline.afterMillis(HANDSHAKE_TIMEOUT_MS)) { timeoutMs ->
                    pfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
                    native.raw.poll(pfd, 1L, timeoutMs)
                }.getOrThrow("read READY_ACK")
            check(ack.readByte(0L) == TestSupervisorProtocol.READY_ACK_BYTE) { "Unexpected READY_ACK byte" }
        }
    }

    private fun isLinuxOs(): Boolean =
        System
            .getProperty("os.name")
            .orEmpty()
            .lowercase(Locale.ROOT)
            .contains("linux")

    private fun resolveArchOrNull(): Arch? =
        try {
            Arch.current()
        } catch (_: UnsupportedOperationException) {
            null
        }

    private fun skipOrFalse(message: String): Boolean {
        val aborted =
            try {
                Class
                    .forName("org.opentest4j.TestAbortedException")
                    .getConstructor(String::class.java)
                    .newInstance(message) as? RuntimeException
            } catch (_: ReflectiveOperationException) {
                null
            }
        if (aborted != null) throw aborted
        return false
    }

    private const val TSYNC_PENDING_FD = -1
    private const val TSYNC_FAILED_FD = -2
    private const val TSYNC_CMD_WAIT = 0
    private const val TSYNC_CMD_PROCEED = 1
    private const val TSYNC_CMD_ABORT = 2
    private const val TSYNC_OUTCOME_OK = 0L

    private class TsyncHandshakeState {
        val rawListenerFd: AtomicInteger = AtomicInteger(TSYNC_PENDING_FD)
        val command: AtomicInteger = AtomicInteger(TSYNC_CMD_WAIT)
        val tsyncOutcome: AtomicLong = AtomicLong(Long.MIN_VALUE)
        val failure: AtomicReference<Throwable?> = AtomicReference(null)
    }

    private class RuntimeSession(
        private val resources: ChildProcessResources,
        private val inspector: InspectorBridge,
        private val clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        val activeHandler: AtomicReference<InspectedNotifHandler?> get() = inspector.activeHandler
        val fdTable: FdDescriptorTable get() = inspector.fdTable

        fun enqueueCommand(cmd: SupervisorCommand) {
            inspector.enqueueCommand(cmd)
        }

        fun setModeAndSync(
            ruleMask: Int,
            forwardFutex: Boolean,
            resetFutexCounts: Boolean,
        ) {
            inspector.enqueueCommand(SupervisorCommand.SetMode(ruleMask, forwardFutex, resetFutexCounts))
            val _ = queryFutexCounts(emptyList())
        }

        fun queryFutexCounts(tids: List<Int>): Map<Int, Long> {
            val reqId = requestIds.getAndIncrement()
            val future = CompletableFuture<Map<Int, Long>>()
            inspector.pendingQueries[reqId] = future
            inspector.enqueueCommand(SupervisorCommand.QueryFutex(reqId, tids))
            return future.get(COMMAND_SYNC_TIMEOUT_SEC, TimeUnit.SECONDS)
        }

        fun enterPassThroughAndStop() {
            inspector.enqueueCommand(SupervisorCommand.EnterPassThrough)
            inspector.stopAndJoin()
            if (clientFd.isLiveForIo()) {
                clientFd.close(LinuxNative.snapshot().fileSystem)
            }
            // Keep daemon alive via ParentPidfd until JVM exits so TSYNC filter never sees ENOSYS.
            val _ = resources
        }
    }

    private class InspectorBridge(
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
    }
}
