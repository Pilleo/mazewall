@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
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
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.SocketIo
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.OnUnsupportedPlatform
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStatus
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal sealed interface NotifDecision {
    data object Continue : NotifDecision

    data object ContinueUnstaged : NotifDecision

    class HoldBarrier(
        val timeoutMs: Int,
    ) : NotifDecision
}

internal class InspectedNotifContext(
    val notifId: Long,
    val tid: Int,
    val syscall: Syscall,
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

    fun onInspectionExpired(notifId: Long)
}

internal object InternalSnapshotGuard {
    private val activeDepths = ConcurrentHashMap<Long, AtomicInteger>()
    private val activePlatformTids = ConcurrentHashMap<Int, AtomicInteger>()

    fun isActive(
        logicalThreadId: Long,
        tid: Int = -1,
    ): Boolean {
        val logicalActive = logicalThreadId > 0L && (activeDepths[logicalThreadId]?.get() ?: 0) > 0
        val tidActive = tid > 0 && (activePlatformTids[tid]?.get() ?: 0) > 0
        return logicalActive || tidActive
    }

    fun <T> guarded(block: () -> T): T {
        val logicalId = Thread.currentThread().threadId()
        val osTid = ActiveTaskRegistry.currentPlatformTidOrNull()
        val logicalCounter = activeDepths.computeIfAbsent(logicalId) { AtomicInteger(0) }
        logicalCounter.incrementAndGet()
        val tidEntry = osTid?.let { it to activePlatformTids.computeIfAbsent(it) { AtomicInteger(0) } }
        tidEntry?.second?.incrementAndGet()
        return try {
            block()
        } finally {
            if (tidEntry != null && tidEntry.second.decrementAndGet() <= 0) {
                activePlatformTids.remove(tidEntry.first, tidEntry.second)
            }
            if (logicalCounter.decrementAndGet() <= 0) {
                activeDepths.remove(logicalId, logicalCounter)
            }
        }
    }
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

    internal sealed interface SupportProbeResult {
        data object Supported : SupportProbeResult

        data class Unsupported(
            val featureMessage: String,
        ) : SupportProbeResult
    }

    internal fun probeSupport(
        isLinux: Boolean,
        userNotifSupported: Boolean,
        tsyncSupported: Boolean,
        landlockAbi: Int,
        hasAddChdirNp: Boolean,
    ): SupportProbeResult =
        when {
            !isLinux -> SupportProbeResult.Unsupported("Linux with SECCOMP_RET_USER_NOTIF and Landlock ABI v1+")
            !userNotifSupported -> SupportProbeResult.Unsupported("SECCOMP_RET_USER_NOTIF")
            !tsyncSupported -> SupportProbeResult.Unsupported("SECCOMP_FILTER_FLAG_TSYNC")
            landlockAbi < 1 -> SupportProbeResult.Unsupported("Landlock ABI v1+ (Linux 5.13+)")
            !hasAddChdirNp -> SupportProbeResult.Unsupported("glibc posix_spawn_file_actions_addchdir_np")
            else -> SupportProbeResult.Supported
        }

    private fun probeCurrentSupport(): SupportProbeResult {
        val isLinux = TestSupervisorLauncher.isLinuxOs()
        if (!isLinux) {
            return probeSupport(
                isLinux = false,
                userNotifSupported = false,
                tsyncSupported = false,
                landlockAbi = 0,
                hasAddChdirNp = false,
            )
        }
        val arch =
            try {
                Arch.current()
            } catch (_: UnsupportedOperationException) {
                return SupportProbeResult.Unsupported("supported CPU architecture (x86_64/aarch64)")
            }
        val native = LinuxNative.snapshot()
        val seccompNr = arch.seccompSyscallNumber.toLong()
        val modeArg = NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong())
        val userNotifRes =
            native.raw.syscall(
                seccompNr,
                modeArg,
                NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER),
                NativeArg.NullArg,
            )
        val tsyncRes =
            native.raw.syscall(
                seccompNr,
                modeArg,
                NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()),
                NativeArg.NullArg,
            )
        // Direct syscall avoids Platform.featureSnapshot reading /proc/cpuinfo inside forbidDiskIo scopes.
        val landlockRes =
            native.raw.syscall(
                NativeConstants.LANDLOCK_CREATE_RULESET_NR,
                NativeArg.NullArg,
                NativeArg.LongArg(0L),
                NativeArg.LongArg(NativeConstants.LANDLOCK_CREATE_RULESET_VERSION),
            )
        val landlockAbi =
            if (landlockRes is LinuxNative.SyscallResult.Success) {
                landlockRes.value.toInt()
            } else {
                0
            }
        return probeSupport(
            isLinux = true,
            userNotifSupported = userNotifRes is LinuxNative.SyscallResult.Error && userNotifRes.errno == NativeConstants.EFAULT,
            tsyncSupported = tsyncRes is LinuxNative.SyscallResult.Error && tsyncRes.errno == NativeConstants.EFAULT,
            landlockAbi = landlockAbi,
            hasAddChdirNp = native.subprocess.spawnCapabilities().hasAddChdirNp,
        )
    }

    private val lifecycleLock = Any()
    private val lifecycleGate = RuntimeLifecycleGate()
    private val scopeCoordinator = RuntimeScopeCoordinator()
    private val sessionRef = AtomicReference<RuntimeSession?>(null)
    private val sessionStarter = SingleFlightSessionStarter(lifecycleLock, lifecycleGate, sessionRef) { it.enterPassThroughAndStop() }

    @Volatile
    private var cachedListenerFailure: String? = null

    fun isSupported(): Boolean = cachedListenerFailure == null && probeCurrentSupport() is SupportProbeResult.Supported

    fun checkPlatformGate(policy: OnUnsupportedPlatform): Boolean {
        val listenerFailure = cachedListenerFailure
        val isLinux = TestSupervisorLauncher.isLinuxOs()
        return if (listenerFailure != null) {
            evaluateFeatureGate(policy, isLinux, supported = false, featureMessage = listenerFailure)
        } else {
            val probe = probeCurrentSupport()
            if (probe is SupportProbeResult.Supported) {
                tryStartSessionForGate(policy)
            } else {
                evaluateFeatureGate(policy, isLinux, supported = false, featureMessage = (probe as SupportProbeResult.Unsupported).featureMessage)
            }
        }
    }

    private fun tryStartSessionForGate(policy: OnUnsupportedPlatform): Boolean =
        try {
            val _ = ensureStarted()
            true
        } catch (e: UnsupportedKernelFeatureException) {
            val failed = cachedListenerFailure ?: throw e
            evaluateFeatureGate(policy, isLinux = true, supported = false, featureMessage = failed)
        }

    fun checkLayer1ByteBudgetGate(policy: OnUnsupportedPlatform): Boolean =
        evaluateFeatureGate(
            policy = policy,
            isLinux = TestSupervisorLauncher.isLinuxOs(),
            supported =
                InternalSnapshotGuard.guarded {
                    io.mazewall.profiler.api.ScopedProfiler
                        .isSupported()
                },
            featureMessage = "IoBoundarySpec.maxDbBytesTransferred requires Layer 1 ScopedProfiler (Linux SO_COOKIE + TCP_INFO + /proc/self/fd)",
        )

    internal fun evaluateFeatureGate(
        policy: OnUnsupportedPlatform,
        isLinux: Boolean,
        supported: Boolean,
        featureMessage: String,
    ): Boolean {
        if (isLinux && supported) return true
        val routing = toolRoutingSuffix(isLinux)
        return when (policy) {
            OnUnsupportedPlatform.SKIP_ALWAYS -> TestSupervisorLauncher.skipOrFalse("TestProfiler requires Linux with $featureMessage.$routing")
            OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX ->
                if (!isLinux) {
                    TestSupervisorLauncher.skipOrFalse("TestProfiler requires Linux (current OS: ${System.getProperty("os.name")}).$routing")
                } else {
                    throw UnsupportedKernelFeatureException("Linux kernel/environment lacks $featureMessage required by TestProfiler.$routing")
                }
            OnUnsupportedPlatform.FAIL_ALWAYS ->
                throw if (!isLinux) {
                    UnsupportedPlatformException("TestProfiler requires Linux (current OS: ${System.getProperty("os.name")}).$routing")
                } else {
                    UnsupportedKernelFeatureException("Linux kernel/environment lacks $featureMessage required by TestProfiler.$routing")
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

    fun updateCurrentScopeMode(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean,
    ) {
        val session = ensureStarted()
        scopeCoordinator.updateCurrentScopeMode(
            ruleMask = ruleMask,
            forwardFutex = forwardFutex,
            resetFutexCounts = resetFutexCounts,
            applyMode = { mask, futex, reset -> session.setModeAndSync(mask, futex, reset) },
        )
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

    fun snapshotLiveDescriptors(ensureSession: Boolean = false): Set<DescriptorKey> {
        val session = if (ensureSession) ensureStarted() else sessionRef.get()
        return InternalSnapshotGuard.guarded {
            val table = session?.fdTable ?: FdDescriptorTable(LinuxNative.snapshot())
            table.snapshotLiveDescriptors()
        }
    }

    fun shutdown() {
        val session = sessionStarter.beginShutdown()
        session?.enterPassThroughAndStop()
        LiveStackCorrelator.stopSamplerForShutdown()
    }

    private fun ensureStarted(): RuntimeSession = sessionStarter.ensureStarted(::startRuntimeSession)

    private val NOOP_HANDLER: InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.ContinueUnstaged

            override fun onInspectionExpired(notifId: Long) = Unit
        }

    private fun startRuntimeSession(): RuntimeSession {
        prewarmLoomPoller()
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val samplerTid = LiveStackCorrelator.ensureSamplerStarted()
        val supervisor = TestSupervisorLauncher.launch(native)
        val inspector = TestInspectorBridge(native, arch)
        var tsyncInstalled = false
        val clientFd =
            try {
                val inspectorTid = inspector.startAndCaptureTid()
                val fd = installFilterAndHandshake(native, arch, supervisor.parentSock, inspectorTid, samplerTid)
                tsyncInstalled = true
                fd
            } finally {
                if (!tsyncInstalled) {
                    val _ = inspector.stopAndJoin()
                    supervisor.retire()
                }
            }
        return ResourceRetirement.runWithRollback(
            action = {
                val session = RuntimeSession(supervisor, inspector, clientFd)
                for (tid in LiveStackCorrelator.discoverJvmHousekeepingTids()) {
                    session.enqueueCommand(SupervisorCommand.RegisterBypassTid(tid, enabled = true))
                }
                inspector.beginLoop(clientFd)
                TestSupervisorLauncher.detachShutdownHook(supervisor.shutdownHook)
                session
            },
            rollback = {
                val stopped = inspector.stopAndJoin()
                if (stopped && clientFd.isLiveForIo()) clientFd.close(native.fileSystem)
                // Keep daemon alive via ParentPidfd after TSYNC install so listenerFd never closes (avoids ENOSYS).
                val _ = supervisor
            },
        )
    }

    internal fun buildLaunchRequest(
        command: List<String>,
        inheritedFd3: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): PreExecLandlockLaunchRequest = TestSupervisorLauncher.buildLaunchRequest(command, inheritedFd3)

    private fun installFilterAndHandshake(
        native: NativeEngine,
        arch: Arch,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        inspectorTid: Int,
        samplerTid: Int,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        installTwoStepFilterAndHandshake(
            native = native,
            arch = arch,
            clientFd = clientFd,
            inspectorTid = inspectorTid,
            samplerTid = samplerTid,
            onListenerUnavailable = { msg -> cachedListenerFailure = msg },
        )
}

private const val HANDSHAKE_TIMEOUT_MS = 10_000L
private const val STEP1_FAST_SPIN_MS = 50L
private const val ALIGN_8 = 8L
private const val PREWARM_SOCKET_ITERS = 50
private const val PREWARM_POST_STEP1_ITERS = 300
private const val TSYNC_CMD_WAIT = 0
private const val TSYNC_CMD_PROCEED = 1
private const val TSYNC_CMD_ABORT = 2
private const val TSYNC_OUTCOME_OK = 0L

private fun installTwoStepFilterAndHandshake(
    native: NativeEngine,
    arch: Arch,
    clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    inspectorTid: Int,
    samplerTid: Int,
    onListenerUnavailable: (String) -> Unit,
): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
    sendHello(native, clientFd, inspectorTid, samplerTid)
    val testFilter = TestProfilerBpfFilter.compile(arch)
    val dummyAllow = TestProfilerBpfFilter.compileDummyAllow(arch)
    val handshake = TsyncHandshakeState()
    val futexNr = Syscall.FUTEX.numberFor(arch).toLong()
    var committed = false

    // SUPPRESSION-RATIONALE: [lifecycle-safety] Intentionally leak the 4-byte arena if the installer thread remains alive on gateSegment/futex.
    @Suppress("MissingUseCall")
    val gateArena = NativeArena.ofShared()
    var installer: Thread? = null
    try {
        val gateSegment = gateArena.allocate(Int.SIZE_BYTES.toLong(), Int.SIZE_BYTES.toLong())
        gateSegment.writeInt(0L, 0)
        val startedInstaller =
            Thread
                .ofPlatform()
                .daemon(true)
                .inheritInheritableThreadLocals(false)
                .name("mazewall-test-tsync-installer")
                .start { runTwoStepTsyncInstaller(native, arch, handshake, gateSegment, testFilter, dummyAllow) }
        installer = startedInstaller
        try {
            val step1Result = awaitStep1(handshake)
            val listenerFd = adoptAndNormalizeListener(step1Result, handshake, onListenerUnavailable)
            transferListenerAndAwaitAck(native, clientFd, listenerFd, handshake)
            wakeHandshakeGate(native, futexNr, handshake, gateSegment, TSYNC_CMD_PROCEED)
            startedInstaller.join(HANDSHAKE_TIMEOUT_MS)
            check(!startedInstaller.isAlive) { "Timed out waiting for Step 2 TSYNC installer exit" }
            handshake.failure.get()?.let { throw IllegalStateException("Step 2 TSYNC failed", it) }
            val tsyncRes = handshake.tsyncOutcome.get()
            check(tsyncRes == TSYNC_OUTCOME_OK) { "Two-step TSYNC installer did not complete cleanly (outcome=$tsyncRes)" }
            committed = true
            return clientFd
        } finally {
            if (!committed) wakeHandshakeGate(native, futexNr, handshake, gateSegment, TSYNC_CMD_ABORT)
            startedInstaller.join(HANDSHAKE_TIMEOUT_MS)
        }
    } finally {
        try {
            if (installer?.isAlive != true) gateArena.close()
        } finally {
            if (!committed && clientFd.isLiveForIo()) clientFd.close(native.fileSystem)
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
    testFilter: BpfProgram<BpfStatus.Verified>,
    dummyAllow: BpfProgram<BpfStatus.Verified>,
) {
    try {
        check(!Thread.currentThread().isVirtual) {
            "Two-step TSYNC seccomp installation must execute on a platform thread"
        }
        NativeArena.ofConfined().use { arena ->
            val packedTest = with(arena) { native.memory.newSockFProg(testFilter.instructions) }
            val packedDummy = with(arena) { native.memory.newSockFProg(dummyAllow.instructions) }
            val seccompNr = arch.seccompSyscallNumber.toLong()
            val futexNr = Syscall.FUTEX.numberFor(arch).toLong()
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
    } catch (t: Error) {
        handshake.failure.set(t)
        throw t
    } catch (t: Exception) {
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
    val socketNr = arch[Syscall.SOCKET].toLong()
    val domainArg = NativeArg.LongArg(NativeConstants.AF_UNIX.toLong())
    val typeArg = NativeArg.LongArg((NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC).toLong())
    val protoArg = NativeArg.LongArg(0L)
    repeat(PREWARM_SOCKET_ITERS) {
        val warmSock = native.raw.syscall(socketNr, domainArg, typeArg, protoArg)
        warmSock.getFdOrThrow("prewarm socket", FileDescriptorRole.UnixSocket).close(native.fileSystem)
    }
    val futexNr = Syscall.FUTEX.numberFor(arch).toLong()
    gateSegment.writeInt(0L, 0)
    repeat(PREWARM_POST_STEP1_ITERS) {
        val _ = installRawListener(native, seccompNr, modeArg, newListenerArg, NativeArg.NullArg)
        val _ = runRawTsync(native, seccompNr, modeArg, tsyncArg, NativeArg.NullArg)
        val _ = awaitHandshakeGate(native, futexNr, handshake, gateSegment)
        handshake.listenerResult.set(null)
        handshake.tsyncOutcome.set(Long.MIN_VALUE)
    }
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
    testProgArg: NativeArg,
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
    dummyProgArg: NativeArg,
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
    onListenerUnavailable: (String) -> Unit,
): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
    if (step1Result is LinuxNative.SyscallResult.Error && isListenerUnavailableErrno(step1Result.errno)) {
        handshake.command.set(TSYNC_CMD_ABORT)
        val msg = formatListenerUnavailableMessage(step1Result.errno)
        onListenerUnavailable(msg)
        throw UnsupportedKernelFeatureException(
            "Linux kernel/environment lacks $msg required by TestProfiler.${toolRoutingSuffix(isLinux = true)}",
        )
    }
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

private fun sendHello(
    native: NativeEngine,
    clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    inspectorTid: Int,
    samplerTid: Int,
) {
    val helloBytes = TestSupervisorProtocol.encodeHello(TestSupervisorHello(inspectorTid, samplerTid))
    NativeArena.ofConfined().use { arena ->
        val helloSeg = arena.allocate(helloBytes.size.toLong())
        ManagedSegment.copy(helloBytes, 0, helloSeg, 0L, helloBytes.size)
        SocketIo.writeFully(native.memory, clientFd, helloSeg, helloBytes.size.toLong()).getOrThrow("send HELLO")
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

private class TsyncHandshakeState {
    val listenerResult: AtomicReference<LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>?> = AtomicReference(null)
    val command: AtomicInteger = AtomicInteger(TSYNC_CMD_WAIT)
    val tsyncOutcome: AtomicLong = AtomicLong(Long.MIN_VALUE)
    val failure: AtomicReference<Throwable?> = AtomicReference(null)
}

private class RuntimeSession(
    private val supervisor: LaunchedTestSupervisor,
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
        val reqId = sessionRequestIds.getAndIncrement()
        val future = inspector.submitFutexQuery(reqId, tids)
        return future.get(SESSION_COMMAND_SYNC_TIMEOUT_SEC, TimeUnit.SECONDS)
    }

    fun enterPassThroughAndStop() {
        inspector.enqueueCommand(SupervisorCommand.EnterPassThrough)
        val stopped = inspector.stopAndJoin()
        if (stopped && clientFd.isLiveForIo()) clientFd.close(LinuxNative.snapshot().fileSystem)
        // Keep daemon alive via ParentPidfd until JVM exits so TSYNC filter never sees ENOSYS.
        val _ = supervisor
    }

    private companion object {
        private const val SESSION_COMMAND_SYNC_TIMEOUT_SEC = 10L
        private val sessionRequestIds = AtomicLong(1L)
    }
}
