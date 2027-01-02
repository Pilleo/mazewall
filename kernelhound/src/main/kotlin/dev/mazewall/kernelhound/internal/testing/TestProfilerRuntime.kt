@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.internal.scoped.JfrSocketWriteRecorder
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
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
    const val RULE_BARRIER_READ: Int = 1 shl 5

    internal const val ALLOW_BPF_ONLY_DAEMON_PROP: String = "mazewall.testing.allowBpfOnlyDaemonWithoutLandlock"

    internal fun isBpfOnlyDaemonOptInEnabled(): Boolean = System.getProperty(ALLOW_BPF_ONLY_DAEMON_PROP) == "true"

    internal sealed interface SupportProbeResult {
        data class Supported(
            val confinementMode: TestSupervisorDaemonMain.DaemonConfinementMode,
        ) : SupportProbeResult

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
        allowBpfOnlyWithoutLandlock: Boolean = false,
    ): SupportProbeResult =
        when {
            !isLinux -> SupportProbeResult.Unsupported("Linux with SECCOMP_RET_USER_NOTIF and Landlock ABI v1+")
            !userNotifSupported -> SupportProbeResult.Unsupported("SECCOMP_RET_USER_NOTIF")
            !tsyncSupported -> SupportProbeResult.Unsupported("SECCOMP_FILTER_FLAG_TSYNC")
            landlockAbi < 1 && !allowBpfOnlyWithoutLandlock ->
                SupportProbeResult.Unsupported(
                    "Landlock ABI v1+ (Linux 5.13+; set -D$ALLOW_BPF_ONLY_DAEMON_PROP=true for explicit Seccomp-BPF-only daemon confinement)",
                )
            !hasAddChdirNp -> SupportProbeResult.Unsupported("glibc posix_spawn_file_actions_addchdir_np")
            landlockAbi >= 1 -> SupportProbeResult.Supported(TestSupervisorDaemonMain.DaemonConfinementMode.PRE_EXEC_LANDLOCK)
            else -> SupportProbeResult.Supported(TestSupervisorDaemonMain.DaemonConfinementMode.SECCOMP_BPF_ONLY)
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
                allowBpfOnlyWithoutLandlock = false,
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
            allowBpfOnlyWithoutLandlock = isBpfOnlyDaemonOptInEnabled(),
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

    fun isSupported(): Boolean = !lifecycleGate.isShutdown() && cachedListenerFailure == null && probeCurrentSupport() is SupportProbeResult.Supported

    fun checkPlatformGate(policy: OnUnsupportedPlatform): Boolean {
        val listenerFailure = cachedListenerFailure
        val isLinux = TestSupervisorLauncher.isLinuxOs()
        return if (listenerFailure != null) {
            evaluateFeatureGate(policy, isLinux, supported = false, featureMessage = listenerFailure)
        } else {
            when (val probe = probeCurrentSupport()) {
                is SupportProbeResult.Supported -> tryStartSessionForGate(policy)
                is SupportProbeResult.Unsupported ->
                    evaluateFeatureGate(policy, isLinux, supported = false, featureMessage = probe.featureMessage)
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
                    dev.mazewall.kernelhound.api.ScopedProfiler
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
            OnUnsupportedPlatform.SKIP_ALWAYS -> TestSupervisorLauncher.skipOrFalse("KernelHound requires Linux with $featureMessage.$routing")
            OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX ->
                if (!isLinux) {
                    TestSupervisorLauncher.skipOrFalse("KernelHound requires Linux (current OS: ${System.getProperty("os.name")}).$routing")
                } else {
                    throw UnsupportedKernelFeatureException("Linux kernel/environment lacks $featureMessage required by KernelHound.$routing")
                }
            OnUnsupportedPlatform.FAIL_ALWAYS ->
                throw if (!isLinux) {
                    UnsupportedPlatformException("KernelHound requires Linux (current OS: ${System.getProperty("os.name")}).$routing")
                } else {
                    UnsupportedKernelFeatureException("Linux kernel/environment lacks $featureMessage required by KernelHound.$routing")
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

    fun inspectLeakedDescriptors(
        leaked: Set<DescriptorKey>,
        classifierConfig: FdClassifierConfig,
    ): Map<DescriptorKey, dev.mazewall.kernelhound.api.ObservedFdMetadata> {
        if (leaked.isEmpty()) return emptyMap()
        val session = sessionRef.get()
        return InternalSnapshotGuard.guarded {
            val table = session?.fdTable ?: FdDescriptorTable(LinuxNative.snapshot())
            val out = HashMap<DescriptorKey, dev.mazewall.kernelhound.api.ObservedFdMetadata>(leaked.size)
            for (key in leaked) {
                val meta = table.inspectMetadata(key.fd, classifierConfig)
                if (meta != null && meta.device == key.dev && meta.inode == key.ino) {
                    out[key] = meta
                }
            }
            out
        }
    }

    internal fun hasLiveSession(): Boolean = sessionRef.get() != null

    internal fun daemonPidOrNull(): Int? = sessionRef.get()?.daemonPidOrNull()

    internal fun shutdownIfStarted(): Boolean =
        when (val attempt = sessionStarter.beginShutdownIfStarted(onlyIfStarted = true)) {
            SingleFlightSessionStarter.ShutdownAttempt.NotStarted -> false
            SingleFlightSessionStarter.ShutdownAttempt.AlreadyHandled -> true
            is SingleFlightSessionStarter.ShutdownAttempt.Started -> {
                finishShutdown(attempt)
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
        when (val attempt = sessionStarter.beginShutdownIfStarted(onlyIfStarted = false)) {
            SingleFlightSessionStarter.ShutdownAttempt.NotStarted -> lifecycleGate.markShutdown(hadSession = false)
            SingleFlightSessionStarter.ShutdownAttempt.AlreadyHandled -> Unit
            is SingleFlightSessionStarter.ShutdownAttempt.Started -> finishShutdown(attempt)
        }
    }

    private fun finishShutdown(attempt: SingleFlightSessionStarter.ShutdownAttempt.Started<RuntimeSession>) {
        val retirement = ResourceRetirement()
        try {
            retirement.attempt { sessionStarter.awaitInFlightStartupQuietly(attempt.inFlightStartup) }
            retirement.attempt { shutdownHookHandle.markClosedAndUninstall() }
            if (attempt.session != null) {
                retirement.attempt { attempt.session.enterPassThroughAndStop() }
            }
            retirement.attempt { LiveStackCorrelator.stopSamplerForShutdown() }
            retirement.attempt { JfrSocketWriteRecorder.retire() }
        } finally {
            sessionStarter.completeShutdown(attempt)
        }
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
        val confinementMode =
            when (val probe = probeCurrentSupport()) {
                is SupportProbeResult.Supported -> probe.confinementMode
                is SupportProbeResult.Unsupported ->
                    throw UnsupportedKernelFeatureException(
                        "Linux kernel/environment lacks ${probe.featureMessage} required by KernelHound.",
                    )
            }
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
            val supervisor = TestSupervisorLauncher.launch(native, confinementMode)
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
        TwoStepTsyncInstaller.installAndHandshake(native, arch, clientFd, inspectorTid, samplerTid, jimageFd) { msg ->
            cachedListenerFailure = msg
        }
}
