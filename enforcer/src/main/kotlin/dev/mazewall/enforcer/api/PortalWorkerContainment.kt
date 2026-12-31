package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.diagnostics.requirePlatformThread
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentRegistryEffect
import dev.mazewall.enforcer.state.ContainmentRegistryEffectInterpreter
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.landlock.Landlock
import dev.mazewall.landlock.LandlockIpcScope
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.seccomp.PortalWorkerSeccompComposer
import dev.mazewall.seccomp.PureJavaBpfEngine
import dev.mazewall.seccomp.SeccompPlatformProbe
import java.nio.file.Path

/** Verified worker containment receipt combining kernel-attested pre-exec Landlock and post-boot `TSYNC` Seccomp. */
@MazewallInternal
public class PreExecWorkerContainmentReceipt internal constructor(
    public val installationReceipt: InstallationReceipt,
    public val landlockAbi: Int,
    public val signalScopedByLandlock: Boolean,
)

/**
 * Verifies inherited pre-exec Landlock enforcement via kernel probes (never trusting CLI flags)
 * and installs the hardened worker `SECCOMP_FILTER_FLAG_TSYNC` baseline on Linux 5.13+ (ABI v1+).
 */
@MazewallInternal
public object PortalWorkerContainment {
    private const val MIN_LANDLOCK_ABI = 1
    private const val ABI_IPC_SCOPING = 6
    private const val ROOT_DIR = "/"
    private const val PROC_STATUS = "/proc/self/status"
    private const val PROC_COMM = "/proc/self/comm"

    public fun installOnPreExecLandlockedDedicatedProcess(probeCanary: Path? = null): PreExecWorkerContainmentReceipt =
        installOnPreExecLandlockedDedicatedProcess(probeCanary, allowScratchFsWrites = false)

    public fun installOnPreExecLandlockedDedicatedProcess(
        probeCanary: Path?,
        allowScratchFsWrites: Boolean,
    ): PreExecWorkerContainmentReceipt =
        installOnPreExecLandlockedDedicatedProcess(
            probeCanary = probeCanary,
            allowScratchFsWrites = allowScratchFsWrites,
            allowMmapExec = true,
        )

    public fun installOnPreExecLandlockedDedicatedProcess(
        probeCanary: Path?,
        allowScratchFsWrites: Boolean,
        allowMmapExec: Boolean,
    ): PreExecWorkerContainmentReceipt =
        installOnPreExecLandlockedDedicatedProcess(
            probeCanary = probeCanary,
            allowScratchFsWrites = allowScratchFsWrites,
            allowMmapExec = allowMmapExec,
            logSeccompDenials = false,
        )

    public fun installOnPreExecLandlockedDedicatedProcess(
        probeCanary: Path?,
        allowScratchFsWrites: Boolean,
        allowMmapExec: Boolean,
        logSeccompDenials: Boolean,
    ): PreExecWorkerContainmentReceipt {
        requirePlatformThread()
        dev.mazewall.seccomp.WxRuntimeGuard
            .requireSupported(allowMmapExec, "PortalWorkerContainment.installOnPreExecLandlockedDedicatedProcess")
        check(Platform.isLinux) { "Mazewall requires Linux for kernel-level containment." }
        check(Platform.configuredFallback() == Platform.FallbackBehavior.FAIL) {
            "Dedicated process containment forbids fallback"
        }
        val currentState = ContainerState.resolveCurrentState()
        currentState.installationFailure?.let { throw it }
        check(currentState.filterDepth == 0) {
            "Pre-exec worker containment requires a fresh uncontained Seccomp state"
        }
        val abi = Landlock.getAbiVersion()
        check(abi >= MIN_LANDLOCK_ABI) {
            "Pre-exec worker containment requires Landlock ABI v1+ (observed v$abi)"
        }
        val native = LinuxNative.snapshot()
        return installVerified(
            native = native,
            abi = abi,
            selfPid = ProcessHandle.current().pid().toInt(),
            probeCanary = probeCanary,
            allowScratchFsWrites = allowScratchFsWrites,
            allowMmapExec = allowMmapExec,
            logSeccompDenials = logSeccompDenials,
        )
    }

    internal fun installVerified(
        native: NativeEngine,
        abi: Int,
        selfPid: Int,
        probeCanary: Path? = null,
        arch: Arch = Arch.current(),
        allowScratchFsWrites: Boolean = false,
        allowMmapExec: Boolean = true,
        isSubstrateVm: () -> Boolean = dev.mazewall.seccomp.WxRuntimeGuard::isSubstrateVm,
        logSeccompDenials: Boolean = false,
    ): PreExecWorkerContainmentReceipt {
        dev.mazewall.seccomp.WxRuntimeGuard
            .requireSupported(allowMmapExec, "PortalWorkerContainment.installVerified", isSubstrateVm)
        verifyPreExecLandlockActive(native, probeCanary)
        lockNonDumpable(native)
        val program =
            PortalWorkerSeccompComposer.compile(
                arch,
                selfPid,
                allowScratchFsWrites = allowScratchFsWrites,
                allowMmapExec = allowMmapExec,
            )
        val definition =
            workerPolicyDefinition(
                allowScratchFsWrites = allowScratchFsWrites,
                allowMmapExec = allowMmapExec,
            )
        val compiled = CompiledSandbox(definition, program)
        val scope = if (abi >= ABI_IPC_SCOPING) LandlockIpcScope.SIGNALS else LandlockIpcScope.NONE
        val receipt =
            ContainmentStateRegistry.withProcessWriteLock {
                InstallationReceipt.preloadForSeccompInstall()
                val tsyncSupported = SeccompPlatformProbe.isSeccompTsyncSupported(native)
                check(tsyncSupported) { "Process-wide Seccomp synchronization (TSYNC) requires Linux 3.17+." }
                val publish =
                    ContainmentRegistryEffectInterpreter.prepare(
                        ContainmentRegistryEffect.SeccompInstalled(
                            processWide = true,
                            policy = definition,
                        ),
                    )
                PureJavaBpfEngine.installWithPublication(
                    compiled,
                    processWide = true,
                    native = native,
                    isLinux = true,
                    tsyncSupported = true,
                    arch = arch,
                    logSeccompDenials = logSeccompDenials,
                ) {
                    publish()
                }
                InstallationReceipt.installed(
                    processWide = true,
                    requestedPolicy = definition,
                    fallback = Platform.FallbackBehavior.FAIL,
                    landlockApplied = true,
                    progress = InstallationProgress(processWide = true, seccompApplied = true, landlockApplied = true),
                    landlockScope = scope,
                )
            }
        return PreExecWorkerContainmentReceipt(
            installationReceipt = receipt,
            landlockAbi = abi,
            signalScopedByLandlock = abi >= ABI_IPC_SCOPING,
        )
    }

    /**
     * Installs post-exec Landlock ABI 8+ (`LANDLOCK_RESTRICT_SELF_TSYNC` with [LandlockIpcScope.SIGNALS])
     * strictly before compiling/installing [PortalWorkerSeccompComposer] via `SECCOMP_FILTER_FLAG_TSYNC`.
     */
    public fun installOnPostExecSignalIsolatedDedicatedProcess(): InstallationReceipt = installOnPostExecSignalIsolatedDedicatedProcess(logSeccompDenials = false)

    public fun installOnPostExecSignalIsolatedDedicatedProcess(logSeccompDenials: Boolean): InstallationReceipt {
        requirePlatformThread()
        check(Platform.isLinux) { "Mazewall requires Linux for kernel-level containment." }
        check(Platform.configuredFallback() == Platform.FallbackBehavior.FAIL) {
            "Dedicated process containment forbids fallback"
        }
        val currentState = ContainerState.resolveCurrentState()
        currentState.installationFailure?.let { throw it }
        check(currentState.filterDepth == 0) {
            "Post-exec worker containment requires a fresh uncontained Seccomp state"
        }
        val capabilities = Platform.featureSnapshot
        check(capabilities.matrix.landlockTsyncSupported) {
            "Dedicated process filesystem containment requires Landlock TSYNC (ABI 8+)"
        }
        return installPostExecVerified(
            native = LinuxNative.snapshot(),
            capabilities = capabilities,
            selfPid = ProcessHandle.current().pid().toInt(),
            arch = Arch.current(),
            logSeccompDenials = logSeccompDenials,
        )
    }

    internal fun installPostExecVerified(
        native: NativeEngine,
        capabilities: KernelFeatureSnapshot,
        selfPid: Int,
        arch: Arch = Arch.current(),
        allowScratchFsWrites: Boolean = false,
        allowMmapExec: Boolean = true,
        isSubstrateVm: () -> Boolean = dev.mazewall.seccomp.WxRuntimeGuard::isSubstrateVm,
        logSeccompDenials: Boolean = false,
    ): InstallationReceipt {
        dev.mazewall.seccomp.WxRuntimeGuard
            .requireSupported(allowMmapExec, "PortalWorkerContainment.installPostExecVerified", isSubstrateVm)
        check(capabilities.matrix.landlockTsyncSupported) {
            "Dedicated process filesystem containment requires Landlock TSYNC (ABI 8+)"
        }
        lockNonDumpable(native)
        val landlockPolicy =
            WorkerPolicyBuilder
                .denyList()
                .allowJvmClasspath()
                .build()
                .definition
        val seccompDefinition =
            workerPolicyDefinition(
                allowScratchFsWrites = allowScratchFsWrites,
                allowMmapExec = allowMmapExec,
            )
        val program =
            PortalWorkerSeccompComposer.compile(
                arch = arch,
                selfPid = selfPid,
                allowScratchFsWrites = allowScratchFsWrites,
                allowMmapExec = allowMmapExec,
            )
        val compiled = CompiledSandbox(seccompDefinition, program)
        return ContainmentStateRegistry.withProcessWriteLock {
            check(ContainmentStateRegistry.processState.landlockPolicy == null) {
                "Dedicated process signal scoping requires a fresh Landlock installation"
            }
            InstallationReceipt.preloadForSeccompInstall()
            PureJavaBpfEngine.preloadInstallClasses()
            val tsyncSupported = SeccompPlatformProbe.isSeccompTsyncSupported(native)
            check(tsyncSupported) { "Process-wide Seccomp synchronization (TSYNC) requires Linux 3.17+." }
            val publishLandlock =
                ContainmentRegistryEffectInterpreter.prepare(
                    ContainmentRegistryEffect.LandlockApplied(
                        processWide = true,
                        policy = landlockPolicy,
                    ),
                )
            Landlock
                .tryApplyRuleset(
                    policy = landlockPolicy,
                    processWide = true,
                    fallback = Platform.FallbackBehavior.FAIL,
                    native = native,
                    capabilities = capabilities,
                    ipcScope = LandlockIpcScope.SIGNALS,
                    onRestrictionApplied = publishLandlock,
                ).orThrow()
            val publishSeccomp =
                ContainmentRegistryEffectInterpreter.prepare(
                    ContainmentRegistryEffect.SeccompInstalled(
                        processWide = true,
                        policy = seccompDefinition,
                    ),
                )
            installPostExecSeccompAfterLandlock(
                compiled = compiled,
                native = native,
                arch = arch,
                logSeccompDenials = logSeccompDenials,
                publishSeccomp = publishSeccomp,
            )
            InstallationReceipt
                .installed(
                    processWide = true,
                    requestedPolicy = seccompDefinition,
                    fallback = Platform.FallbackBehavior.FAIL,
                    landlockApplied = true,
                    progress = InstallationProgress(processWide = true, seccompApplied = true, landlockApplied = true),
                    landlockScope = LandlockIpcScope.SIGNALS,
                ).requireProcessWideSignalIsolation()
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record irreversible Landlock-applied progress on any failure during subsequent Seccomp TSYNC install.
    @Suppress("TooGenericExceptionCaught")
    private fun installPostExecSeccompAfterLandlock(
        compiled: CompiledSandbox<*>,
        native: NativeEngine,
        arch: Arch,
        logSeccompDenials: Boolean = false,
        publishSeccomp: () -> Unit,
    ) {
        try {
            PureJavaBpfEngine.installWithPublication(
                policy = compiled,
                processWide = true,
                native = native,
                isLinux = true,
                tsyncSupported = true,
                arch = arch,
                logSeccompDenials = logSeccompDenials,
            ) {
                publishSeccomp()
            }
        } catch (failure: Throwable) {
            val partial =
                PartialInstallationException(
                    InstallationProgress(processWide = true, seccompApplied = false, landlockApplied = true),
                    failure,
                )
            ContainmentRegistryEffectInterpreter.apply(
                ContainmentRegistryEffect.InstallationFailed(processWide = true, failure = partial),
            )
            throw partial
        }
    }

    /**
     * Installs process-wide `SECCOMP_FILTER_FLAG_TSYNC` containment using [PortalWorkerSeccompComposer]
     * without Landlock filesystem rules (used strictly for `LinuxContainerSeccompOnly` container profiles).
     */
    public fun installSeccompOnlyOnDedicatedProcess(logSeccompDenials: Boolean = false): InstallationReceipt {
        requirePlatformThread()
        check(Platform.isLinux) { "Mazewall requires Linux for kernel-level containment." }
        check(Platform.configuredFallback() == Platform.FallbackBehavior.FAIL) {
            "Dedicated process containment forbids fallback"
        }
        val currentState = ContainerState.resolveCurrentState()
        currentState.installationFailure?.let { throw it }
        check(currentState.filterDepth == 0) {
            "Seccomp-only worker containment requires a fresh uncontained Seccomp state"
        }
        return installSeccompOnlyVerified(
            native = LinuxNative.snapshot(),
            selfPid = ProcessHandle.current().pid().toInt(),
            arch = Arch.current(),
            logSeccompDenials = logSeccompDenials,
        )
    }

    internal fun installSeccompOnlyVerified(
        native: NativeEngine,
        selfPid: Int,
        arch: Arch = Arch.current(),
        allowMmapExec: Boolean = true,
        isSubstrateVm: () -> Boolean = dev.mazewall.seccomp.WxRuntimeGuard::isSubstrateVm,
        logSeccompDenials: Boolean = false,
    ): InstallationReceipt {
        dev.mazewall.seccomp.WxRuntimeGuard
            .requireSupported(allowMmapExec, "PortalWorkerContainment.installSeccompOnlyVerified", isSubstrateVm)
        lockNonDumpable(native)
        val seccompDefinition =
            workerPolicyDefinition(
                allowScratchFsWrites = false,
                allowMmapExec = allowMmapExec,
            )
        val program =
            PortalWorkerSeccompComposer.compile(
                arch = arch,
                selfPid = selfPid,
                allowScratchFsWrites = false,
                allowMmapExec = allowMmapExec,
            )
        val compiled = CompiledSandbox(seccompDefinition, program)
        return ContainmentStateRegistry.withProcessWriteLock {
            InstallationReceipt.preloadForSeccompInstall()
            PureJavaBpfEngine.preloadInstallClasses()
            val tsyncSupported = SeccompPlatformProbe.isSeccompTsyncSupported(native)
            check(tsyncSupported) { "Process-wide Seccomp synchronization (TSYNC) requires Linux 3.17+." }
            val publishSeccomp =
                ContainmentRegistryEffectInterpreter.prepare(
                    ContainmentRegistryEffect.SeccompInstalled(
                        processWide = true,
                        policy = seccompDefinition,
                    ),
                )
            PureJavaBpfEngine.installWithPublication(
                policy = compiled,
                processWide = true,
                native = native,
                isLinux = true,
                tsyncSupported = true,
                arch = arch,
                logSeccompDenials = logSeccompDenials,
            ) {
                publishSeccomp()
            }
            InstallationReceipt.installed(
                processWide = true,
                requestedPolicy = seccompDefinition,
                fallback = Platform.FallbackBehavior.FAIL,
                landlockApplied = false,
                progress = InstallationProgress(processWide = true, seccompApplied = true, landlockApplied = false),
                landlockScope = LandlockIpcScope.NONE,
            )
        }
    }

    /** Locks `PR_SET_DUMPABLE = 0` and verifies readback before Seccomp installation. */
    public fun lockNonDumpable(native: NativeEngine = LinuxNative.snapshot()) {
        native.process.prctl(PrctlCommand.SetDumpable(false)).getOrThrow("prctl(PR_SET_DUMPABLE, 0)")
        val dumpable = native.process.prctl(PrctlCommand.GetDumpable).getOrThrow("prctl(PR_GET_DUMPABLE)")
        check(dumpable == 0L) { "Portal worker PR_GET_DUMPABLE remained $dumpable after PR_SET_DUMPABLE(0)" }
    }

    /** Proves inherited `no_new_privs` plus `READ_DIR`, `READ_FILE`, `WRITE_FILE`, and optional canary enforcement. */
    internal fun verifyPreExecLandlockActive(
        native: NativeEngine,
        probeCanary: Path? = null,
    ) {
        val nnp = native.process.prctl(PrctlCommand.GetNoNewPrivs)
        check(nnp is LinuxNative.SyscallResult.Success && nnp.value == 1L) {
            "Pre-exec Landlock attestation failed: PR_GET_NO_NEW_PRIVS is not 1 ($nnp)"
        }
        assertOpenDeniedWithEacces(
            native,
            ROOT_DIR,
            NativeConstants.O_RDONLY or NativeConstants.O_DIRECTORY or NativeConstants.O_CLOEXEC,
            "root directory read_dir probe",
        )
        assertOpenDeniedWithEacces(
            native,
            PROC_STATUS,
            NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC,
            "proc self status read_file probe",
        )
        assertOpenDeniedWithEacces(
            native,
            PROC_COMM,
            NativeConstants.O_WRONLY or NativeConstants.O_CLOEXEC,
            "proc self comm write_file probe",
        )
        if (probeCanary != null) {
            val canaryPath = probeCanary.toString()
            assertOpenDeniedWithEacces(
                native,
                canaryPath,
                NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC,
                "broker canary read probe",
            )
            assertOpenDeniedWithEacces(
                native,
                canaryPath,
                NativeConstants.O_WRONLY or NativeConstants.O_CLOEXEC,
                "broker canary write probe",
            )
        }
    }

    private fun assertOpenDeniedWithEacces(
        native: NativeEngine,
        path: String,
        flags: Int,
        label: String,
    ) {
        val result =
            NativeArena.ofConfined().use { arena ->
                native.fileSystem.open(arena.allocateFrom(path), OpenFlags(flags), 0)
            }
        when (result) {
            is LinuxNative.SyscallResult.Success -> {
                result.getFdOrThrow(label, FileDescriptorRole.Generic).close(native.fileSystem)
                error("Pre-exec Landlock attestation failed: $label unexpectedly succeeded on $path")
            }
            is LinuxNative.SyscallResult.Error -> {
                check(result.errno == NativeConstants.EACCES) {
                    "Pre-exec Landlock attestation failed: $label expected EACCES on $path but got errno=${result.errno}"
                }
            }
        }
    }

    public fun expectedWorkerPolicy(): PolicyDefinition<PolicyScope.ProcessWideSafe> = workerPolicyDefinition(allowScratchFsWrites = false)

    public fun expectedWorkerPolicy(allowScratchFsWrites: Boolean): PolicyDefinition<PolicyScope.ProcessWideSafe> = workerPolicyDefinition(allowScratchFsWrites, allowMmapExec = true)

    public fun expectedWorkerPolicy(
        allowScratchFsWrites: Boolean,
        allowMmapExec: Boolean,
    ): PolicyDefinition<PolicyScope.ProcessWideSafe> = workerPolicyDefinition(allowScratchFsWrites, allowMmapExec)

    private fun workerPolicyDefinition(
        allowScratchFsWrites: Boolean = false,
        allowMmapExec: Boolean = true,
    ): PolicyDefinition<PolicyScope.ProcessWideSafe> =
        PolicyDefinition<PolicyScope.ProcessWideSafe>(
            defaultAction = SeccompAction.ACT_ALLOW,
            syscallActions =
                PortalWorkerSeccompComposer.unconditionalEpermSyscalls(allowScratchFsWrites).associateWith {
                    SeccompAction.ACT_ERRNO(NativeConstants.EPERM)
                },
            allowMmapExec = allowMmapExec,
        ).frozenCopy()
}
