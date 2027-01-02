package dev.mazewall.seccomp

import dev.mazewall.ffi.enforcer.ScopedBpfProgram
import dev.mazewall.enforcer.state.ContainmentRegistryEffect
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.enforcer.state.InstallationMachine
import dev.mazewall.enforcer.diagnostics.requirePlatformThread

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.CompiledSandbox
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.ffi.NativeConstants
import java.util.logging.Logger
import java.util.logging.Level

// @ref: docs/architecture/enforcer-bpf.md#installation-ordering — prctl/seccomp(2) install sequence, TSYNC flag semantics, FFM memory layout

/**
 * Pure Java implementation of the seccomp engine.
 * Generates BPF filters manually and installs them using Downcalls.
 */
internal object PureJavaBpfEngine : SeccompEngine<EngineState> {
    private val logger = Logger.getLogger(PureJavaBpfEngine::class.java.name)

    init {
        preloadInstallClasses()
    }

    internal fun preloadInstallClasses() {
        val _ = Class.forName(SeccompInstallMode::class.java.name)
        val _ = SeccompInstallMode.ThreadLocal.kernelFlags()
        val _ = SeccompInstallMode.ProcessWideTsync.kernelFlags()
        val _ = SeccompInstallMode.ProcessWideTsyncWithLog.kernelFlags()
        val _ = SeccompInstallMode.ThreadLocalWithListener.kernelFlags()
        val _ =
            dev.mazewall.landlock.LandlockOrderProof
                .applied()
    }

    override val state: EngineState
        get() = when (ContainerState.resolveCurrentState().engineState) {
            is SeccompInstallationState.Uninitialized -> EngineState.UnprivilegedImpl
            is SeccompInstallationState.Verified -> EngineState.LoadedImpl
            is SeccompInstallationState.FilterBuilt,
            is SeccompInstallationState.PrivilegesLocked,
            is SeccompInstallationState.SystemCallApplied,
            is SeccompInstallationState.FallbackPrctlApplied,
            is SeccompInstallationState.Failed,
            -> EngineState.ConfiguredImpl
        }

    override val isSupported: Boolean
        get() = SeccompPlatformProbe.isSupported()

    private class LoadedEngine(
        private val delegate: PureJavaBpfEngine,
    ) : SeccompEngine<EngineState.Loaded> {
        override val state: EngineState.Loaded get() = EngineState.LoadedImpl
        override val isSupported: Boolean get() = delegate.isSupported
        override fun install(policy: CompiledSandbox<*>): SeccompEngine<EngineState.Loaded> = delegate.install(policy)
        override fun installOnProcess(policy: CompiledSandbox<*>): SeccompEngine<EngineState.Loaded> = delegate.installOnProcess(policy)
    }

    override fun install(policy: CompiledSandbox<*>): SeccompEngine<EngineState.Loaded> {
        installInternal(policy, SeccompInstallMode.ThreadLocal)
        return LoadedEngine(this)
    }

    override fun installOnProcess(policy: CompiledSandbox<*>): SeccompEngine<EngineState.Loaded> {
        val native = LinuxNative.snapshot()
        if (!SeccompPlatformProbe.isSeccompTsyncSupported(native)) {
            throw UnsupportedKernelFeatureException("Process-wide Seccomp synchronization (TSYNC) requires Linux 3.17+.")
        }
        installInternal(policy, SeccompInstallMode.ProcessWideTsync, native = native, isLinux = SeccompPlatformProbe.isLinux())
        return LoadedEngine(this)
    }

    private fun installInternal(
        policy: CompiledSandbox<*>,
        mode: SeccompInstallMode,
        native: NativeEngine = LinuxNative.snapshot(),
        isLinux: Boolean = SeccompPlatformProbe.isLinux(),
        arch: Arch = Arch.current(),
        onApplied: () -> Unit = {},
        isSubstrateVm: () -> Boolean = WxRuntimeGuard::isSubstrateVm,
    ) {
        val useTsync =
            when (mode) {
                SeccompInstallMode.ThreadLocal -> false
                SeccompInstallMode.ProcessWideTsync, SeccompInstallMode.ProcessWideTsyncWithLog -> true
                SeccompInstallMode.ThreadLocalWithListener ->
                    throw IllegalArgumentException("Listener installation must use SupervisorSeccompNotifInstaller")
            }
        dev.mazewall.enforcer.diagnostics.requirePlatformThread()
        WxRuntimeGuard.requireSupported(policy.definition.allowMmapExec, "PureJavaBpfEngine.install", isSubstrateVm)
        // Pre-charge classloading of engine states to prevent deadlocks/failures under active filters
        val preloaded = listOf<Any>(
            EngineState.UnprivilegedImpl,
            EngineState.LoadedImpl,
            EngineState.ConfiguredImpl,
            SeccompInstallMode.ThreadLocal,
            SeccompInstallMode.ProcessWideTsync,
            SeccompInstallMode.ProcessWideTsyncWithLog,
            SeccompInstallMode.ThreadLocalWithListener,
            SeccompInstallationState.Uninitialized,
            SeccompInstallationState.SystemCallApplied,
            SeccompInstallationState.FallbackPrctlApplied,
            SeccompInstallationState.Verified,
        )
        check(preloaded.isNotEmpty())
        val preloadedClasses = listOf(
            SeccompInstallMode::class.java,
            SeccompInstallationState.PrivilegesLocked::class.java,
            SeccompInstallationState.FilterBuilt::class.java,
            SeccompInstallationState.Failed::class.java,
            NativeSyscallException::class.java,
        )
        for (cls in preloadedClasses) {
            Class.forName(cls.name)
        }

        var currentPhase: InstallationMachine.Phase = InstallationMachine.Phase.Uninitialized
        ResourceRetirement.runWithFailureRollback(
            action = {
                ScopedBpfProgram.withProgram(policy.program, native) { program ->
                    val built = SeccompInstallationState.FilterBuilt(program)
                    currentPhase = advancePhase(currentPhase, InstallationMachine.Event.BuildFilter)
                    updateState(built, useTsync)
                    val locked = built.lockPrivileges(native, isLinux)
                    currentPhase = advancePhase(currentPhase, InstallationMachine.Event.LockPrivileges)
                    updateState(locked, useTsync)
                    val applied = locked.applyFilter(arch, mode, native)
                    onApplied()
                    currentPhase = advancePhase(currentPhase, InstallationMachine.Event.ApplyFilter)
                    updateState(applied, useTsync)
                    val verified = applied.verify(policy.definition, native)
                    currentPhase = advancePhase(currentPhase, InstallationMachine.Event.Verify)
                    updateState(verified, useTsync)
                }
            },
            rollback = { failure ->
                val stepName = InstallationMachine.stepNameForFailure(currentPhase)
                if (failure is Error) {
                    logger.log(
                        Level.SEVERE,
                        "FATAL: Uncaught native or JVM error during seccomp installation at step $stepName",
                        failure,
                    )
                }
                val errno = getErrno(failure)
                updateState(SeccompInstallationState.Failed(stepName, errno, failure), useTsync)
            },
        )
    }

    /** Publication occurs immediately after native success, before verification can fail. */
    internal fun installWithPublication(
        policy: CompiledSandbox<*>,
        processWide: Boolean,
        native: NativeEngine = LinuxNative.snapshot(),
        isLinux: Boolean = SeccompPlatformProbe.isLinux(),
        tsyncSupported: Boolean = if (processWide) SeccompPlatformProbe.isSeccompTsyncSupported(native) else false,
        arch: Arch = Arch.current(),
        isSubstrateVm: () -> Boolean = WxRuntimeGuard::isSubstrateVm,
        logSeccompDenials: Boolean = false,
        onApplied: () -> Unit,
    ) {
        if (processWide && !tsyncSupported) {
            throw UnsupportedKernelFeatureException("Process-wide Seccomp synchronization (TSYNC) requires Linux 3.17+.")
        }
        val mode =
            when {
                processWide && logSeccompDenials -> SeccompInstallMode.ProcessWideTsyncWithLog
                processWide -> SeccompInstallMode.ProcessWideTsync
                else -> SeccompInstallMode.ThreadLocal
            }
        installInternal(policy, mode, native, isLinux, arch, onApplied, isSubstrateVm)
    }

    private fun advancePhase(
        current: InstallationMachine.Phase,
        event: InstallationMachine.Event,
    ): InstallationMachine.Phase =
        when (val result = InstallationMachine.transition(current, event)) {
            is InstallationMachine.Transition.Allowed -> result.next
            is InstallationMachine.Transition.Rejected ->
                error(result.reason)
        }

    private fun getErrno(e: Throwable): Int = (e as? NativeSyscallException)?.errno ?: -1

    private fun updateState(next: SeccompInstallationState, useTsync: Boolean) {
        ContainmentStateRegistry.apply(
            ContainmentRegistryEffect.EngineStateUpdated(processWide = useTsync, state = next),
        )
    }

    internal sealed interface NoNewPrivsOutcome {
        data object Locked : NoNewPrivsOutcome

        data class Failed(
            val errno: Int,
            val message: String,
        ) : NoNewPrivsOutcome
    }

    /**
     * Irreversibly locks the process from gaining new privileges.
     *
     * Once set, the PR_SET_NO_NEW_PRIVS flag cannot be cleared. This affects the
     * current thread/process and all its future children spawned via fork/exec.
     * This is a prerequisite for installing seccomp filters for unprivileged users.
     *
     * If `PR_SET_NO_NEW_PRIVS` fails (for example, an outer container seccomp profile blocks
     * setting it even though `allowPrivilegeEscalation: false` / `no-new-privileges:true`
     * already locked `no_new_privs=1`), we query `PR_GET_NO_NEW_PRIVS` and proceed only when
     * the kernel confirms `no_new_privs == 1`.
     *
     * Note: This system call is executed within a retry loop to handle signal
     * interruptions (EINTR) robustly, ensuring that temporary interruptions do not
     * abort or bypass privilege locking.
     */
    internal fun tryLockNoNewPrivileges(native: NativeEngine = LinuxNative.snapshot()): NoNewPrivsOutcome {
        // Step 1: Set no_new_privs (mandatory for non-root seccomp unless already locked by container runtime)
        while (true) {
            when (val result = native.process.prctl(PrctlCommand.SetNoNewPrivs(true))) {
                is LinuxNative.SyscallResult.Success -> return NoNewPrivsOutcome.Locked
                is LinuxNative.SyscallResult.Error -> {
                    if (result.errno == NativeConstants.EINTR) {
                        continue
                    }
                    return verifyAlreadyLockedNoNewPrivs(native, result.errno)
                }
            }
        }
    }

    internal fun lockNoNewPrivileges(native: NativeEngine = LinuxNative.snapshot()) {
        when (val outcome = tryLockNoNewPrivileges(native)) {
            is NoNewPrivsOutcome.Locked -> return
            is NoNewPrivsOutcome.Failed -> throw NativeSyscallException(outcome.errno, message = outcome.message)
        }
    }

    private fun verifyAlreadyLockedNoNewPrivs(
        native: NativeEngine,
        setErrno: Int,
    ): NoNewPrivsOutcome {
        while (true) {
            when (val getResult = native.process.prctl(PrctlCommand.GetNoNewPrivs)) {
                is LinuxNative.SyscallResult.Success -> {
                    return if (getResult.value == 1L) {
                        NoNewPrivsOutcome.Locked
                    } else {
                        NoNewPrivsOutcome.Failed(
                            setErrno,
                            "prctl(PR_SET_NO_NEW_PRIVS) failed with errno=${formatErrno(setErrno)} " +
                                "(PR_GET_NO_NEW_PRIVS=${getResult.value})",
                        )
                    }
                }
                is LinuxNative.SyscallResult.Error -> {
                    if (getResult.errno == NativeConstants.EINTR) {
                        continue
                    }
                    return NoNewPrivsOutcome.Failed(
                        setErrno,
                        "prctl(PR_SET_NO_NEW_PRIVS) failed with errno=${formatErrno(setErrno)} " +
                            "(PR_GET_NO_NEW_PRIVS failed with errno=${formatErrno(getResult.errno)})",
                    )
                }
            }
        }
    }

    private fun formatErrno(errno: Int): String =
        dev.mazewall.platform.syscall.ErrnoMapping.getSymbolicName(errno)?.let { "$errno ($it)" } ?: "$errno"

    /**
     * Installs the compiled BPF filter program into the kernel.
     *
     * Note: This invokes the modern seccomp(2) syscall first and falls back to
     * prctl if seccomp(2) is unsupported. Both system calls are explicitly wrapped
     * in retry loops that check for and handle signal interruptions (EINTR). This
     * prevents premature failures due to asynchronous signals (e.g., JVM GC, JIT, or profiling).
     */
    internal fun installFilter(
        arch: Arch,
        prog: ManagedSegment,
        mode: SeccompInstallMode,
        native: NativeEngine = LinuxNative.snapshot(),
    ): SeccompInstallationState.FilterApplied {
        val useTsync = when (mode) {
            SeccompInstallMode.ThreadLocal -> false
            SeccompInstallMode.ProcessWideTsync, SeccompInstallMode.ProcessWideTsyncWithLog -> true
            SeccompInstallMode.ThreadLocalWithListener ->
                throw IllegalArgumentException("Listener installation must use SupervisorSeccompNotifInstaller")
        }
        val flags = mode.kernelFlags()
        while (true) {
            val result = native.raw.syscall(
                arch.seccompSyscallNumber.toLong(),
                dev.mazewall.platform.syscall.NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()),
                dev.mazewall.platform.syscall.NativeArg.LongArg(flags),
                dev.mazewall.platform.syscall.NativeArg.MemoryArg(prog),
            )
            if (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EINTR) {
                continue
            }
            return when (result) {
                is LinuxNative.SyscallResult.Success -> successfulSeccompInstall(result.value, useTsync)
                is LinuxNative.SyscallResult.Error -> handleSeccompInstallError(prog, useTsync, result.errno, native)
            }
        }
    }

    private fun handleSeccompInstallError(
        prog: ManagedSegment,
        useTsync: Boolean,
        errno: Int,
        native: NativeEngine,
    ): SeccompInstallationState.FilterApplied {
        if (!useTsync && errno == NativeConstants.ENOSYS) {
            return fallbackToPrctl(prog, errno, native)
        }
        val message =
            if (useTsync) {
                "Process-wide seccomp installation (TSYNC) failed: ${tsyncFailureDetail(errno, offendingTid = null)}"
            } else {
                "seccomp(2) installation failed fail-closed with errno=$errno"
            }
        throw NativeSyscallException(errno, message = message)
    }

    private fun fallbackToPrctl(
        prog: ManagedSegment,
        seccompErrno: Int,
        native: NativeEngine,
    ): SeccompInstallationState.FilterApplied {
        while (true) {
            val result = native.process.prctl(
                    PrctlCommand.SetSeccomp(
                        NativeConstants.SECCOMP_MODE_FILTER.toLong(),
                        dev.mazewall.platform.syscall.NativeArg.MemoryArg(prog)
                    )
                )
            if (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EINTR) continue
            if (result is LinuxNative.SyscallResult.Error) {
                throw NativeSyscallException(
                    seccompErrno,
                    message = "seccomp installation failed: seccomp(2) errno=$seccompErrno, prctl errno=${result.errno}",
                )
            }
            return SeccompInstallationState.FallbackPrctlApplied
        }
    }

    private fun successfulSeccompInstall(
        result: Long,
        useTsync: Boolean,
    ): SeccompInstallationState.FilterApplied {
        check(!useTsync || result <= 0L) {
            "Process-wide seccomp installation (TSYNC) failed: ${tsyncFailureDetail(errno = null, offendingTid = result)}"
        }
        return SeccompInstallationState.SystemCallApplied
    }

    /**
     * `seccomp(2)`: the caller needs `CAP_SYS_ADMIN` or `no_new_privs`.
     * TSYNC fails when a sibling is in strict mode or has a divergent filter tree,
     * or when an outer profile denies nested seccomp. Sibling `no_new_privs` is not
     * the documented prerequisite.
     */
    internal fun tsyncFailureDetail(errno: Int?, offendingTid: Long?): String {
        if (offendingTid != null && offendingTid > 0L) {
            return "kernel reported offending sibling tid=$offendingTid " +
                "(strict-mode or a divergent seccomp filter tree on that thread)"
        }
        return when (errno) {
            13 ->
                "EACCES. The calling thread needs CAP_SYS_ADMIN or no_new_privs; " +
                    "or a sibling is in SECCOMP_MODE_STRICT / has a divergent filter tree; " +
                    "or an outer OCI seccomp profile denied nested seccomp(2). " +
                    "Sibling threads do not each need no_new_privs beforehand."
            22 ->
                "EINVAL. TSYNC unsupported, flags invalid, or a filter-tree mismatch " +
                    "(pre-5.7 kernels often return EINVAL for any sibling mismatch)."
            NativeConstants.EPERM ->
                "EPERM. An outer security policy denied seccomp(2) or the caller lacks privilege."
            else ->
                "errno=${errno ?: "unknown"}. Not sibling no_new_privs by default; decode against seccomp(2)."
        }
    }

    /**
     * Verifies that the seccomp filter was successfully installed and is active.
     *
     * Note: This invokes the PR_GET_SECCOMP prctl wrapped in a retry loop to robustly
     * handle signal interruptions (EINTR).
     */
    internal fun verifyInstallation(definition: PolicyDefinition<*>, native: NativeEngine = LinuxNative.snapshot()) {
        val currentState = ContainerState.resolveCurrentState()
        val canVerify = currentState.isSyscallAllowed(Syscall.PRCTL) &&
            definition.isSyscallAllowed(Syscall.PRCTL)

        if (!canVerify) {
            return // Cannot verify because prctl itself is restricted (now or previously)
        }

        // Verify filter is actually installed
        var verifyResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>
        do {
            verifyResult = native.process.prctl(PrctlCommand.GetSeccomp)
        } while (verifyResult is LinuxNative.SyscallResult.Error && verifyResult.errno == NativeConstants.EINTR)
        val mode = verifyResult.getOrThrow("prctl(PR_GET_SECCOMP)")
        check(mode == 2L) { "Seccomp filter verification failed: expected mode 2, got $mode" }
    }
}
