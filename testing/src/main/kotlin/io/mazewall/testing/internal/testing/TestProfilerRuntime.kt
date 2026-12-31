@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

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
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStatus
import io.mazewall.testing.api.OnUnsupportedPlatform
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Install-once multiplexed `seccomp_unotify` runtime driving `TestSupervisorDaemonMain --fd3`.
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
    private val sessionStarter =
        SingleFlightSessionStarter(lifecycleLock, lifecycleGate, sessionRef) { discarded ->
            val retirement = ResourceRetirement()
            retirement.attempt { discarded.enterPassThroughAndStop() }
            retirement.attempt { LiveStackCorrelator.stopSamplerForShutdown() }
            retirement.finish()
        }
    private val shutdownHookHandle =
        SessionShutdownHookHandle(
            register = TestSupervisorLauncher::registerShutdownHook,
            unregister = TestSupervisorLauncher::detachShutdownHook,
        )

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
                    io.mazewall.testing.api.ScopedProfiler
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

    fun openActiveHandler(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean = false,
        handler: InspectedNotifHandler,
    ): ActiveRuntimeScopeHandle {
        val session = ensureStarted()
        return openActiveHandlerWithSession(
            coordinator = scopeCoordinator,
            ruleMask = ruleMask,
            forwardFutex = forwardFutex,
            resetFutexCounts = resetFutexCounts,
            handler = handler,
            applyMode = { mask, futex, reset -> session.setModeAndSync(mask, futex, reset) },
            drainSync = {
                val _ = session.queryFutexCounts(emptyList())
            },
            setActiveHandler = { session.activeHandler.set(it) },
            isSessionStopped = session::isStopped,
        )
    }

    internal fun openActiveHandlerWithSession(
        coordinator: RuntimeScopeCoordinator,
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean = false,
        handler: InspectedNotifHandler,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        isSessionStopped: () -> Boolean = { false },
    ): ActiveRuntimeScopeHandle =
        coordinator.openActiveScopeHandle(
            ruleMask,
            forwardFutex,
            resetFutexCounts,
            handler,
            applyMode,
            drainSync,
            setActiveHandler,
            isSessionStopped = isSessionStopped,
        )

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

    internal fun hasLiveSession(): Boolean = sessionRef.get() != null

    internal fun daemonPidOrNull(): Int? = sessionRef.get()?.daemonPidOrNull()

    internal fun shutdownIfStarted(): Boolean =
        when (val attempt = sessionStarter.beginShutdownIfStarted()) {
            SingleFlightSessionStarter.ShutdownAttempt.NotStarted -> false
            is SingleFlightSessionStarter.ShutdownAttempt.Started -> {
                finishShutdown(attempt.session)
                true
            }
        }

    fun resetToIdle() {
        val session =
            synchronized(lifecycleLock) {
                lifecycleGate.ensureUsable()
                sessionRef.get()
            } ?: return
        resetToIdle(
            coordinator = scopeCoordinator,
            applyMode = { mask, futex, reset -> session.setModeAndSync(mask, futex, reset) },
            drainSync = {
                val _ = session.queryFutexCounts(emptyList())
            },
            setActiveHandler = { session.activeHandler.set(it) },
            clearFdTable = { session.fdTable.clear() },
        )
    }

    internal fun resetToIdle(
        coordinator: RuntimeScopeCoordinator,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        clearFdTable: () -> Unit,
        gate: RuntimeLifecycleGate = RuntimeLifecycleGate(),
    ) {
        gate.ensureUsable()
        coordinator.resetToIdle(
            applyMode = applyMode,
            drainSync = drainSync,
            setActiveHandler = setActiveHandler,
            clearFdTable = clearFdTable,
        )
    }

    fun shutdown() {
        when (val attempt = sessionStarter.beginShutdownIfStarted()) {
            SingleFlightSessionStarter.ShutdownAttempt.NotStarted -> lifecycleGate.markShutdown(hadSession = false)
            is SingleFlightSessionStarter.ShutdownAttempt.Started -> finishShutdown(attempt.session)
        }
    }

    private fun finishShutdown(session: RuntimeSession?) {
        val retirement = ResourceRetirement()
        retirement.attempt { shutdownHookHandle.markClosedAndUninstall() }
        if (session != null) {
            retirement.attempt { session.enterPassThroughAndStop() }
        }
        retirement.attempt { LiveStackCorrelator.stopSamplerForShutdown() }
        retirement.finish()
    }

    private fun ensureStarted(): RuntimeSession = sessionStarter.ensureStarted(::startRuntimeSession)

    private val NOOP_HANDLER: InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.ContinueUnstaged

            override fun onInspectionExpired(notifId: Long) = Unit
        }

    private fun startRuntimeSession(): RuntimeSession {
        lifecycleGate.ensureUsable()
        prewarmLoomPoller()
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        lifecycleGate.ensureUsable()
        var samplerStarted = false
        var tsyncInstalled = false
        try {
            val samplerTid = LiveStackCorrelator.ensureSamplerStarted()
            samplerStarted = true
            lifecycleGate.ensureUsable()
            val supervisor = TestSupervisorLauncher.launch(native)
            val inspector = TestInspectorBridge(native, arch)
            val discoveredJimage = JimageFdDiscovery.discover(native)
            val jimageFd = discoveredJimage?.fd ?: -1
            val clientFd =
                try {
                    lifecycleGate.ensureUsable()
                    val inspectorTid = inspector.startAndCaptureTid()
                    val fd = installFilterAndHandshake(native, arch, supervisor.parentSock, inspectorTid, samplerTid, jimageFd)
                    tsyncInstalled = true
                    fd
                } finally {
                    if (!tsyncInstalled) {
                        val _ = inspector.stopAndJoin()
                        supervisor.retire()
                    }
                }
            return completePostTsyncStartup(native, supervisor, inspector, clientFd, lifecycleGate, shutdownHookHandle, ::shutdown, discoveredJimage)
        } finally {
            if (!tsyncInstalled && samplerStarted) {
                LiveStackCorrelator.stopSamplerForShutdown()
            }
        }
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
        jimageFd: Int,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        installTwoStepFilterAndHandshake(native, arch, clientFd, inspectorTid, samplerTid, jimageFd) { msg ->
            cachedListenerFailure = msg
        }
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
    jimageFd: Int,
    onListenerUnavailable: (String) -> Unit,
): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
    sendHello(native, clientFd, inspectorTid, samplerTid, jimageFd)
    val testFilter = TestProfilerBpfFilter.compile(arch, jimageFd)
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
    jimageFd: Int,
) {
    val helloBytes = TestSupervisorProtocol.encodeHello(TestSupervisorHello(inspectorTid, samplerTid, jimageFd))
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
            "Failed to send listenerFd via SCM_RIGHTS to TestSupervisorDaemonMain --fd3"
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
