@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeShort
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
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
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.OnUnsupportedPlatform
import io.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL
import io.mazewall.profiler.internal.engine.ProfilerDaemon
import java.util.Locale
import java.util.concurrent.CompletableFuture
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
 * Uses a dedicated BPF-bypassed `FUTEX_WAIT_BITSET_PRIVATE` handshake gate between Step 1 (`NEW_LISTENER`)
 * and Step 2 (`TSYNC`) so the installer sleeps in HotSpot `_thread_in_native` with zero OSR compilation
 * or `FUTEX_WAIT` self-deadlocks.
 */
internal object TestProfilerRuntime {
    const val RULE_IO_BOUNDARY: Int = 1 shl 0
    const val RULE_NON_BLOCKING: Int = 1 shl 1
    const val RULE_BARRIER: Int = 1 shl 2
    const val RULE_CONTENTION: Int = 1 shl 3
    const val RULE_BARRIER_OPEN: Int = 1 shl 4

    private const val STARTUP_READY_TIMEOUT_SEC = 30L
    private const val HANDSHAKE_TIMEOUT_MS = 10_000L
    private const val STEP1_FAST_SPIN_MS = 50L
    private const val COMMAND_SYNC_TIMEOUT_SEC = 10L
    private const val ALIGN_8 = 8L

    private val lifecycleLock = Any()
    private val lifecycleGate = RuntimeLifecycleGate()
    private val scopeCoordinator = RuntimeScopeCoordinator()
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
            OnUnsupportedPlatform.FAIL_ALWAYS ->
                throw if (!isLinux) {
                    UnsupportedPlatformException("TestProfiler requires Linux (current OS: ${System.getProperty("os.name")}).")
                } else {
                    UnsupportedKernelFeatureException("Linux kernel lacks SECCOMP_RET_USER_NOTIF support required by TestProfiler.")
                }
        }
    }

    fun <T> withActiveHandler(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean = false,
        handler: InspectedNotifHandler,
        block: () -> T,
    ): T {
        val session = ensureStarted()
        return scopeCoordinator.withActiveScope(
            ruleMask = ruleMask,
            forwardFutex = forwardFutex,
            resetFutexCounts = resetFutexCounts,
            handler = handler,
            applyMode = { mask, futex, reset -> session.setModeAndSync(mask, futex, reset) },
            drainSync = {
                val _ = session.queryFutexCounts(emptyList())
            },
            setActiveHandler = { session.activeHandler.set(it) },
            block = block,
        )
    }

    fun <T> withExclusiveScope(block: () -> T): T {
        val session = ensureStarted()
        return scopeCoordinator.withActiveScope(
            ruleMask = 0,
            forwardFutex = false,
            resetFutexCounts = false,
            handler = NOOP_HANDLER,
            applyMode = { mask, futex, reset -> session.setModeAndSync(mask, futex, reset) },
            drainSync = {
                val _ = session.queryFutexCounts(emptyList())
            },
            setActiveHandler = { session.activeHandler.set(it) },
            block = block,
        )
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
                val existing = sessionRef.getAndSet(null)
                lifecycleGate.markShutdown(hadSession = existing != null)
                existing
            }
        session?.enterPassThroughAndStop()
        LiveStackCorrelator.stopSamplerForShutdown()
    }

    private fun ensureStarted(): RuntimeSession {
        sessionRef.get()?.let { return it }
        synchronized(lifecycleLock) {
            lifecycleGate.ensureUsable()
            sessionRef.get()?.let { return it }
            val created = startRuntimeSession()
            sessionRef.set(created)
            return created
        }
    }

    private val NOOP_HANDLER: InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.Continue
        }

    private fun startRuntimeSession(): RuntimeSession {
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val samplerTid = LiveStackCorrelator.ensureSamplerStarted()
        val startup = ChildStartupTransaction(RealProcessLauncher, "mazewall-test-prof-", "test-prof.sock")
        val resources = launchDaemon(startup)
        val inspector = TestInspectorBridge(native, arch)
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
        val clientFd = openClientAndSendHello(native, socketPath, inspectorTid, samplerTid)
        val handshake = TsyncHandshakeState()
        val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch).toLong()
        var committed = false
        try {
            NativeArena.ofShared().use { gateArena ->
                val gateSegment = gateArena.allocate(Int.SIZE_BYTES.toLong(), Int.SIZE_BYTES.toLong())
                gateSegment.writeInt(0L, 0)
                val installer =
                    Thread
                        .ofPlatform()
                        .daemon(true)
                        .inheritInheritableThreadLocals(false)
                        .name("mazewall-test-tsync-installer")
                        .start { runTwoStepTsyncInstaller(native, arch, handshake, gateSegment) }
                try {
                    val step1Result = awaitStep1(handshake)
                    val listenerFd = adoptAndNormalizeListener(step1Result, handshake)
                    transferListenerAndAwaitAck(native, clientFd, listenerFd, handshake)
                    wakeHandshakeGate(native, futexNr, handshake, gateSegment, TSYNC_CMD_PROCEED)
                    installer.join(HANDSHAKE_TIMEOUT_MS)
                    check(!installer.isAlive) { "Timed out waiting for Step 2 TSYNC installer exit" }
                    handshake.failure.get()?.let { throw IllegalStateException("Step 2 TSYNC failed", it) }
                    val tsyncRes = handshake.tsyncOutcome.get()
                    check(tsyncRes == TSYNC_OUTCOME_OK) { "Two-step TSYNC installer did not complete cleanly (outcome=$tsyncRes)" }
                    committed = true
                    return clientFd
                } finally {
                    if (!committed) {
                        wakeHandshakeGate(native, futexNr, handshake, gateSegment, TSYNC_CMD_ABORT)
                    }
                    installer.join(HANDSHAKE_TIMEOUT_MS)
                }
            }
        } finally {
            if (!committed && clientFd.isLiveForIo()) {
                clientFd.close(native.fileSystem)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Installer thread must capture any failure to unblock awaitStep1 and exit cleanly.
    @Suppress("TooGenericExceptionCaught")
    private fun runTwoStepTsyncInstaller(
        native: NativeEngine,
        arch: Arch,
        handshake: TsyncHandshakeState,
        gateSegment: ManagedSegment,
    ) {
        try {
            NativeArena.ofConfined().use { arena ->
                val testFilter = TestProfilerBpfFilter.compile(arch)
                val dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch)
                val packedTest = with(arena) { native.memory.newSockFProg(testFilter.instructions) }
                val packedDummy = with(arena) { native.memory.newSockFProg(dummyAllow.instructions) }
                val seccompNr = arch.seccompSyscallNumber.toLong()
                val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch).toLong()
                val modeArg = NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong())
                val newListenerArg = NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER)
                val tsyncArg = NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong())
                val testProgArg = NativeArg.MemoryArg(packedTest)
                val dummyProgArg = NativeArg.MemoryArg(packedDummy)
                prewarmInstallerThread(native, arch, seccompNr, modeArg, newListenerArg, tsyncArg, handshake, gateSegment)
                native.process
                    .prctl(PrctlCommand.SetNoNewPrivs(enabled = true))
                    .getOrThrow("prctl(PR_SET_NO_NEW_PRIVS)")
                val res = installRawListener(native, seccompNr, modeArg, newListenerArg, testProgArg)
                handshake.listenerResult.set(res)
                if (res !is LinuxNative.SyscallResult.Success) {
                    handshake.command.set(TSYNC_CMD_ABORT)
                    return
                }
                // Sleep in kernel space via BPF-bypassed FUTEX_WAIT_BITSET_PRIVATE (HotSpot _thread_in_native).
                val cmd = awaitHandshakeGate(native, futexNr, handshake, gateSegment)
                if (cmd == TSYNC_CMD_PROCEED) {
                    handshake.tsyncOutcome.set(runRawTsync(native, seccompNr, modeArg, tsyncArg, dummyProgArg))
                }
            }
        } catch (t: Throwable) {
            handshake.failure.set(t)
        }
    }

    private fun prewarmInstallerThread(
        native: NativeEngine,
        arch: Arch,
        seccompNr: Long,
        modeArg: NativeArg.LongArg,
        newListenerArg: NativeArg.LongArg,
        tsyncArg: NativeArg.LongArg,
        handshake: TsyncHandshakeState,
        gateSegment: ManagedSegment,
    ) {
        val _ = handshake.listenerResult.get()
        val _ = handshake.command.get()
        val _ = handshake.tsyncOutcome.get()
        handshake.listenerResult.set(null)
        handshake.tsyncOutcome.set(Long.MIN_VALUE)
        // Warm the exact descriptor-creating raw.syscall Success path (recordDescriptorAcquisition + NativeDescriptorReceipt).
        val warmSock =
            native.raw.syscall(
                arch[Syscall.SOCKET].toLong(),
                NativeArg.LongArg(NativeConstants.AF_UNIX.toLong()),
                NativeArg.LongArg((NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC).toLong()),
                NativeArg.LongArg(0L),
            )
        warmSock.getFdOrThrow("prewarm socket", FileDescriptorRole.UnixSocket).close(native.fileSystem)
        val _ = native.raw.syscall(seccompNr, modeArg, newListenerArg, NativeArg.NullArg)
        val _ = native.raw.syscall(seccompNr, modeArg, tsyncArg, NativeArg.NullArg)
        // Dry-run the handshake futex (returns EAGAIN while word == 0) to warm the 6-arg downcall handle.
        val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch).toLong()
        gateSegment.writeInt(0L, 0)
        val _ =
            native.raw.syscall(
                futexNr,
                NativeArg.LongArg(gateSegment.address()),
                NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_OP.toLong()),
                NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL.toLong()),
                NativeArg.NullArg,
                NativeArg.NullArg,
                NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_BITSET.toLong()),
            )
        val _ = gateSegment.readInt(0L)
        gateSegment.writeInt(0L, TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL)
    }

    private fun awaitHandshakeGate(
        native: NativeEngine,
        futexNr: Long,
        handshake: TsyncHandshakeState,
        gateSegment: ManagedSegment,
    ): Int {
        val gateAddr = NativeArg.LongArg(gateSegment.address())
        val waitOp = NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_OP.toLong())
        val waitVal = NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL.toLong())
        val bitset = NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_BITSET.toLong())
        var cmd = handshake.command.get()
        while (cmd == TSYNC_CMD_WAIT && gateSegment.readInt(0L) == TestProfilerBpfFilter.HANDSHAKE_FUTEX_VAL) {
            val _ = native.raw.syscall(futexNr, gateAddr, waitOp, waitVal, NativeArg.NullArg, NativeArg.NullArg, bitset)
            cmd = handshake.command.get()
        }
        return cmd
    }

    private fun wakeHandshakeGate(
        native: NativeEngine,
        futexNr: Long,
        handshake: TsyncHandshakeState,
        gateSegment: ManagedSegment,
        command: Int,
    ) {
        gateSegment.writeInt(0L, 0)
        handshake.command.set(command)
        val _ =
            native.raw.syscall(
                futexNr,
                NativeArg.LongArg(gateSegment.address()),
                NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_WAKE_OP.toLong()),
                NativeArg.LongArg(1L),
                NativeArg.NullArg,
                NativeArg.NullArg,
                NativeArg.LongArg(TestProfilerBpfFilter.HANDSHAKE_FUTEX_BITSET.toLong()),
            )
    }

    private fun installRawListener(
        native: NativeEngine,
        seccompNr: Long,
        modeArg: NativeArg.LongArg,
        newListenerArg: NativeArg.LongArg,
        testProgArg: NativeArg.MemoryArg,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        while (true) {
            val res = native.raw.syscall(seccompNr, modeArg, newListenerArg, testProgArg)
            if (res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EINTR) continue
            return res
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
        step1Result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        handshake: TsyncHandshakeState,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        var listenerAcquired = false
        return try {
            step1Result.getFdOrThrow("seccomp(NEW_LISTENER)", FileDescriptorRole.SeccompNotif).also {
                listenerAcquired = true
            }
        } finally {
            if (!listenerAcquired) handshake.command.set(TSYNC_CMD_ABORT)
        }
    }

    private fun awaitStep1(handshake: TsyncHandshakeState): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        val now = System.nanoTime()
        val fastSpinUntil = now + TimeUnit.MILLISECONDS.toNanos(STEP1_FAST_SPIN_MS)
        val deadline = now + TimeUnit.MILLISECONDS.toNanos(HANDSHAKE_TIMEOUT_MS)
        while (handshake.listenerResult.get() == null && handshake.failure.get() == null && System.nanoTime() < deadline) {
            if (System.nanoTime() < fastSpinUntil) {
                Thread.onSpinWait()
            } else {
                Thread.sleep(1L)
            }
        }
        handshake.failure.get()?.let { throw IllegalStateException("Step 1 NEW_LISTENER failed", it) }
        return checkNotNull(handshake.listenerResult.get()) { "Timed out waiting for Step 1 NEW_LISTENER install" }
    }

    private fun openClientAndSendHello(
        native: NativeEngine,
        socketPath: String,
        inspectorTid: Int,
        samplerTid: Int,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val clientFd = SupervisorSocketUtils.connectDescriptorWithRetry(socketPath, native)
        var ok = false
        try {
            val helloBytes = TestSupervisorProtocol.encodeHello(TestSupervisorHello(inspectorTid, samplerTid))
            NativeArena.ofConfined().use { arena ->
                val helloSeg = arena.allocate(helloBytes.size.toLong())
                ManagedSegment.copy(helloBytes, 0, helloSeg, 0L, helloBytes.size)
                SocketIo.writeFully(native.memory, clientFd, helloSeg, helloBytes.size.toLong()).getOrThrow("send HELLO")
            }
            ok = true
            return clientFd
        } finally {
            if (!ok && clientFd.isLiveForIo()) {
                clientFd.close(native.fileSystem)
            }
        }
    }

    private fun transferListenerAndAwaitAck(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        handshake: TsyncHandshakeState,
    ) {
        var committed = false
        try {
            check(SupervisorSocketUtils.sendDescriptor(clientFd, listenerFd, native.networking)) {
                "Failed to send listenerFd via SCM_RIGHTS to --test-supervisor"
            }
            if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
            awaitReadyAck(native, clientFd)
            val flags = native.raw.fcntl(clientFd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL)")
            native.raw.fcntl(clientFd, NativeConstants.F_SETFL, flags or NativeConstants.O_NONBLOCK).getOrThrow("fcntl(F_SETFL, O_NONBLOCK)")
            committed = true
        } finally {
            if (!committed) {
                handshake.command.set(TSYNC_CMD_ABORT)
                if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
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

    private const val TSYNC_CMD_WAIT = 0
    private const val TSYNC_CMD_PROCEED = 1
    private const val TSYNC_CMD_ABORT = 2
    private const val TSYNC_OUTCOME_OK = 0L

    private class TsyncHandshakeState {
        val listenerResult: AtomicReference<LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>?> = AtomicReference(null)
        val command: AtomicInteger = AtomicInteger(TSYNC_CMD_WAIT)
        val tsyncOutcome: AtomicLong = AtomicLong(Long.MIN_VALUE)
        val failure: AtomicReference<Throwable?> = AtomicReference(null)
    }

    private class RuntimeSession(
        private val resources: ChildProcessResources,
        private val inspector: TestInspectorBridge,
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
}

internal class RuntimeLifecycleGate {
    private val shutdownAfterInstall = AtomicBoolean(false)

    fun markShutdown(hadSession: Boolean) {
        if (hadSession) {
            shutdownAfterInstall.set(true)
        }
    }

    fun ensureUsable() {
        check(!shutdownAfterInstall.get()) {
            "TestProfiler.shutdown() has already transitioned the process-wide seccomp supervisor into pass-through mode; " +
                "call TestProfiler.shutdown() at most once per JVM (e.g., in @AfterAll)."
        }
    }
}

internal class RuntimeScopeCoordinator {
    private val monitor = Any()
    private val stack = ArrayDeque<ScopeFrame>()
    private val waiters = ArrayDeque<CountDownLatch>()
    private var ownerThread: Thread? = null

    fun <T> withActiveScope(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean,
        handler: InspectedNotifHandler,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        block: () -> T,
    ): T {
        val current = Thread.currentThread()
        acquireOwnership(current)
        var pushed = false
        try {
            val frame = ScopeFrame(handler, ruleMask, forwardFutex)
            synchronized(monitor) { stack.addLast(frame) }
            pushed = true
            setActiveHandler(handler)
            applyMode(ruleMask, forwardFutex, resetFutexCounts)
            return block()
        } finally {
            try {
                val parent =
                    if (pushed) {
                        synchronized(monitor) {
                            stack.removeLast()
                            stack.lastOrNull()
                        }
                    } else {
                        synchronized(monitor) { stack.lastOrNull() }
                    }
                if (pushed) {
                    if (parent == null) {
                        applyMode(0, false, false)
                        drainSync()
                        setActiveHandler(null)
                    } else {
                        applyMode(parent.ruleMask, parent.forwardFutex, false)
                        drainSync()
                        setActiveHandler(parent.handler)
                    }
                }
            } finally {
                releaseOwnership(current)
            }
        }
    }

    private fun acquireOwnership(current: Thread) {
        var interrupted = false
        while (true) {
            val waitLatch =
                synchronized(monitor) {
                    if (ownerThread == null || ownerThread == current) {
                        ownerThread = current
                        null
                    } else {
                        CountDownLatch(1).also { waiters.addLast(it) }
                    }
                } ?: break
            try {
                waitLatch.await()
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) current.interrupt()
    }

    private fun releaseOwnership(current: Thread) {
        val toWake =
            synchronized(monitor) {
                if (stack.isEmpty() && ownerThread == current) {
                    ownerThread = null
                    waiters.toList().also { waiters.clear() }
                } else {
                    emptyList()
                }
            }
        toWake.forEach { it.countDown() }
    }

    private class ScopeFrame(
        val handler: InspectedNotifHandler,
        val ruleMask: Int,
        val forwardFutex: Boolean,
    )
}
