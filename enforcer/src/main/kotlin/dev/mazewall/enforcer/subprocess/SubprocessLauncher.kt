@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.ProcessCgroupLimits
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.SandboxedProcess
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.landlock.Landlock
import dev.mazewall.landlock.LandlockApplyResult
import dev.mazewall.landlock.LandlockRestrictOutcome
import dev.mazewall.landlock.SubprocessLandlockComposer
import dev.mazewall.landlock.SubprocessLandlockRuleset
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.UserNotifValidation
import dev.mazewall.platform.seccomp.daemon.ReceiveOutcome
import dev.mazewall.platform.seccomp.daemon.UserNotifReceive
import dev.mazewall.platform.subprocess.ChildCloseStrategy
import dev.mazewall.platform.subprocess.ElfInterpreterParser
import dev.mazewall.platform.subprocess.ElfLinkage
import dev.mazewall.platform.subprocess.ExtraChildCloseSink
import dev.mazewall.platform.subprocess.MIN_SAFE_CHILD_FD
import dev.mazewall.platform.subprocess.PollerRegistration
import dev.mazewall.platform.subprocess.PosixSpawnCore
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessFileActionsPlan
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.platform.subprocess.SubprocessSpawnHelper
import dev.mazewall.platform.subprocess.SubprocessSpawnRequest
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.ErrnoMapping
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStatus
import dev.mazewall.seccomp.ForkMediationOptions
import dev.mazewall.seccomp.ProtectedProcessTarget
import dev.mazewall.seccomp.PureJavaBpfEngine
import dev.mazewall.seccomp.SeccompComposerPrimitives
import dev.mazewall.seccomp.SeccompInstallationState
import dev.mazewall.seccomp.SubprocessSeccompComposer
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicLong
import java.util.logging.Logger

@OptIn(MazewallExperimental::class)
internal data class PreExecLandlockOutcome(
    val process: SandboxedProcess,
    val landlockAbi: Int,
    val signalScopedByLandlock: Boolean,
)

internal data class StartedSealedHelper(
    val reaper: SubprocessReaper,
    val controlSocket: OwnedUnixSocketFd,
    val stderrDrain: BoundedHelperStderrDrain,
)

internal data class HelperSpawnedChild(
    val childPid: Int,
    val reaper: SubprocessReaper,
    val parentStdinFd: OwnedPipeFd?,
    val parentStdoutFd: OwnedPipeFd?,
    val parentStderrFd: OwnedPipeFd?,
    val parentProxyFd: OwnedUnixSocketFd?,
)

internal data class SealedHelperLaunchRequest(
    val javaExecutable: Path,
    val javaHome: Path,
    val helperClasspath: List<Path>,
    val catalogSpecs: List<ProcessSandboxSpec>,
    val linkages: Map<Path, ElfLinkage>,
)

internal sealed interface SpawnSecurityMode {
    data class UnfilteredHost(
        val ownerLabel: String,
    ) : SpawnSecurityMode

    data object SealedHelperChild : SpawnSecurityMode
}

internal data class SpawnExecutionInputs(
    val engine: NativeEngine,
    val poller: SubprocessEpollPoller,
    val arch: Arch,
    val resolvedExecutable: Path,
    val argv: List<String>,
    val envp: List<String>,
    val fileActionsPlan: SubprocessFileActionsPlan,
    val landlock: SubprocessLandlockRuleset,
    val bpfProgram: BpfProgram<BpfStatus.Verified>?,
    val stdio: PreparedStdio,
    val securityMode: SpawnSecurityMode = SpawnSecurityMode.UnfilteredHost("MazewallProcess"),
    val logNewExec: Boolean = false,
    val denyChildProcessFork: Boolean = false,
    val gateInitialExec: Boolean = false,
    val degradedPolicy: ProcessDegradedPolicy = ProcessDegradedPolicy.STRICT,
    val fallbackBpfProgram: BpfProgram<BpfStatus.Verified>? = null,
    val cgroupLimits: ProcessCgroupLimits? = null,
)

/**
 * Ephemeral-platform-thread orchestrator for [dev.mazewall.enforcer.api.MazewallProcess].
 *
 * Pre-computes ELF linkage, Landlock rulesets, Seccomp-BPF filters, and stdio pipes on the
 * unrestricted caller thread, then executes `PR_SET_NO_NEW_PRIVS` -> Landlock -> Seccomp ->
 * `posix_spawn` on a short-lived platform thread under `ContainmentStateRegistry.withProcessReadLock`.
 */
@OptIn(MazewallExperimental::class)
internal object SubprocessLauncher {
    private const val ABI_IPC_SCOPING = 6
    private const val ERRNO_EBUSY = 16
    private val PROC_SELF_FD = Path.of("/proc/self/fd")

    internal val logger: Logger = Logger.getLogger(SubprocessLauncher::class.java.name)
    private val spawnCounter = AtomicLong(0L)

    init {
        preloadPostLandlockClasses()
    }

    private fun preloadPostLandlockClasses() {
        val names =
            listOf(
                PureJavaBpfEngine::class.java.name,
                SeccompInstallationState.SystemCallApplied::class.java.name,
                SeccompInstallationState.FallbackPrctlApplied::class.java.name,
                Landlock::class.java.name,
                LandlockApplyResult.Applied::class.java.name,
                LandlockApplyResult.Bypassed::class.java.name,
                LandlockApplyResult.Rejected::class.java.name,
                "dev.mazewall.landlock.LandlockApplyResultKt",
                LandlockRestrictOutcome.Ok::class.java.name,
                LandlockRestrictOutcome.Err::class.java.name,
                SubprocessLandlockRuleset.Skipped::class.java.name,
                SubprocessLandlockRuleset.Prepared::class.java.name,
                SubprocessSeccompComposer::class.java.name,
                SeccompComposerPrimitives::class.java.name,
                SealedSpawnerHelperState::class.java.name,
                ProtectedProcessTarget::class.java.name,
                SpawnSecurityMode.SealedHelperChild::class.java.name,
                SpawnSecurityMode.UnfilteredHost::class.java.name,
                SubprocessSpawnHelper::class.java.name,
                SubprocessSpawnRequest::class.java.name,
                ErrnoMapping::class.java.name,
                NativeSyscallException::class.java.name,
                PrctlCommand.SetSeccomp::class.java.name,
                ChildCloseStrategy.CloseRangeUnshare::class.java.name,
                ChildCloseStrategy.CloseFrom::class.java.name,
                EphemeralSpawnHandoff::class.java.name,
                dev.mazewall.platform.fd.RollbackScope::class.java.name,
                dev.mazewall.platform.fd.CleanupFailures::class.java.name,
                LinuxNative.SyscallResult.Success::class.java.name,
                LinuxNative.SyscallResult.Error::class.java.name,
                OneShotForkMediator::class.java.name,
                OneShotForkMediator.Companion::class.java.name,
                UserNotifValidation::class.java.name,
                UserNotifReceive::class.java.name,
                ReceiveOutcome.Received::class.java.name,
                ReceiveOutcome.NotReady::class.java.name,
                ReceiveOutcome.RetryAfterPoll::class.java.name,
                ReceiveOutcome.Closed::class.java.name,
                ReceiveOutcome.Failed::class.java.name,
                UserNotifReply::class.java.name,
                UserNotifReplyResult.Sent::class.java.name,
                UserNotifReplyResult.NotificationGone::class.java.name,
                UserNotifReplyResult.Failed::class.java.name,
                PollerRegistration.Pipe::class.java.name,
                FileDescriptorRole.SeccompNotif::class.java.name,
                ExtraChildCloseSink::class.java.name,
                Layouts::class.java.name,
                NativeConstants::class.java.name,
            )
        for (name in names) {
            Class.forName(name)
        }
    }

    @Throws(IOException::class)
    fun start(
        spec: ProcessSandboxSpec,
        engine: NativeEngine = LinuxNative.snapshot(),
        pollerProvider: () -> SubprocessEpollPoller = { SubprocessEpollPoller.shared() },
        isLinux: Boolean = Platform.isLinux,
        landlockAbiProvider: () -> Int = { Platform.featureSnapshot.matrix.landlockAbiVersion },
        arch: Arch = Arch.current(),
        hostPid: Int = ProcessHandle.current().pid().toInt(),
        procFdDir: Path = PROC_SELF_FD,
    ): SandboxedProcess {
        if (!isLinux) {
            throw UnsupportedPlatformException("MazewallProcess requires Linux for kernel-level containment.")
        }
        ContainmentChildLaunch.requireUnfiltered("MazewallProcess")

        val useCloseRangeUnshare = verifySpawnCapabilities(engine, spec.degradedPolicy)
        val resolvedWorkingDir = resolveWorkingDirectory(spec.workingDir)
        val linkages = parseExecutableLinkages(spec)
        val resolvedExecutable = linkages.keys.first()
        val landlockAbi = landlockAbiProvider()

        val landlock = SubprocessLandlockComposer.prepare(spec, linkages, landlockAbi, engine)
        var stdio: PreparedStdio? = null
        return ResourceRetirement.runWithRollback(
            action = {
                val parentPgid =
                    engine.process
                        .getpgid(0)
                        .getOrThrow("getpgid(0)")
                        .toInt()
                val gateInitialExec = spec.denyChildProcessFork && spec.extraExecutables.isEmpty()
                val bpfProgram =
                    SubprocessSeccompComposer.compile(
                        arch = arch,
                        parentTgid = hostPid,
                        parentPgid = parentPgid,
                        networkPolicy = spec.networkPolicy,
                        degradedPolicy = spec.degradedPolicy,
                        denyChildProcessFork = spec.denyChildProcessFork,
                        forkMediation = ForkMediationOptions(enabled = spec.denyChildProcessFork, gateInitialExec = gateInitialExec),
                    )
                val fallbackBpfProgram =
                    if (spec.denyChildProcessFork && spec.degradedPolicy == ProcessDegradedPolicy.BEST_EFFORT_LINUX) {
                        SubprocessSeccompComposer.compile(
                            arch = arch,
                            parentTgid = hostPid,
                            parentPgid = parentPgid,
                            networkPolicy = spec.networkPolicy,
                            degradedPolicy = spec.degradedPolicy,
                            denyChildProcessFork = true,
                        )
                    } else {
                        null
                    }
                val minUnreservedFd = minUnreservedFdFor(spec.networkPolicy)
                val preparedStdio = prepareStdio(spec, engine, minUnreservedFd)
                stdio = preparedStdio
                val closeStrategy = buildCloseStrategy(engine, useCloseRangeUnshare, preparedStdio, procFdDir, minUnreservedFd)
                val inputs =
                    SpawnExecutionInputs(
                        engine = engine,
                        poller = pollerProvider(),
                        arch = arch,
                        resolvedExecutable = resolvedExecutable,
                        argv = listOf(resolvedExecutable.toString()) + spec.command.drop(1),
                        envp = spec.environment.entries.map { (key, value) -> "$key=$value" },
                        fileActionsPlan = SubprocessFileActionsPlan(resolvedWorkingDir.toString(), preparedStdio.bindings, closeStrategy, minUnreservedFd),
                        landlock = landlock,
                        bpfProgram = bpfProgram,
                        stdio = preparedStdio,
                        denyChildProcessFork = spec.denyChildProcessFork,
                        gateInitialExec = gateInitialExec,
                        degradedPolicy = spec.degradedPolicy,
                        fallbackBpfProgram = fallbackBpfProgram,
                        cgroupLimits = spec.cgroupLimits,
                    )
                stdio = null
                launchAndAwait(inputs)
            },
            rollback = {
                stdio?.let { closeDescriptorsQuietly(engine, it.allOwnedFds()) }
                landlock.retire()
            },
        )
    }

    /** Launches a JVM or worker process under pre-exec Landlock only (`flags = 0`), leaving Seccomp for child startup. */
    @Throws(IOException::class)
    fun startLandlockOnly(
        spec: ProcessSandboxSpec,
        engine: NativeEngine = LinuxNative.snapshot(),
        pollerProvider: () -> SubprocessEpollPoller = { SubprocessEpollPoller.shared() },
        isLinux: Boolean = Platform.isLinux,
        landlockAbiProvider: () -> Int = { Platform.featureSnapshot.matrix.landlockAbiVersion },
        arch: Arch = Arch.current(),
        logNewExec: Boolean = false,
        inheritedFd3: OwnedUnixSocketFd? = null,
        pinnedPaths: Map<Path, dev.mazewall.enforcer.api.PathPin> = emptyMap(),
        readExecutePaths: Set<Path> = emptySet(),
    ): PreExecLandlockOutcome {
        var unownedFd3: OwnedUnixSocketFd? = inheritedFd3
        var preparedLandlock: SubprocessLandlockRuleset? = null
        return ResourceRetirement.runWithRollback(
            action = {
                val (landlockAbi, resolvedWorkingDir, linkages) = prepareLandlockOnlyPrerequisites(spec, engine, isLinux, landlockAbiProvider, inheritedFd3)
                val landlock = SubprocessLandlockComposer.prepare(spec, linkages, landlockAbi, engine, pinnedPaths, readExecutePaths).also { preparedLandlock = it }
                val (stdio, consumedFd3) = prepareLandlockOnlyStdio(spec, engine, inheritedFd3)
                if (consumedFd3) unownedFd3 = null
                preparedLandlock = null
                val process =
                    ResourceRetirement.runWithRollback(
                        action = {
                            val minUnreservedFd = landlockOnlyMinUnreservedFd(spec, inheritedFd3)
                            val closeStrategy = PosixSpawnCore.selectCloseStrategy(engine, minUnreservedFd)
                            val inputs =
                                SpawnExecutionInputs(
                                    engine = engine,
                                    poller = pollerProvider(),
                                    arch = arch,
                                    resolvedExecutable = linkages.keys.first(),
                                    argv = listOf(linkages.keys.first().toString()) + spec.command.drop(1),
                                    envp = spec.environment.entries.map { (key, value) -> "$key=$value" },
                                    fileActionsPlan = SubprocessFileActionsPlan(resolvedWorkingDir.toString(), stdio.bindings, closeStrategy, minUnreservedFd),
                                    landlock = landlock,
                                    bpfProgram = null,
                                    stdio = stdio,
                                    securityMode = SpawnSecurityMode.UnfilteredHost("Portal worker"),
                                    logNewExec = logNewExec,
                                )
                            launchAndAwait(inputs)
                        },
                        rollback = {
                            closeDescriptorsQuietly(engine, stdio.allOwnedFds())
                            landlock.retire()
                        },
                    )
                PreExecLandlockOutcome(
                    process = process,
                    landlockAbi = landlockAbi,
                    signalScopedByLandlock = landlockAbi >= ABI_IPC_SCOPING,
                )
            },
            rollback = {
                preparedLandlock?.let { it.retire() }
                unownedFd3?.let { closeDescriptorsQuietly(engine, listOf(it)) }
            },
        )
    }

    private fun prepareLandlockOnlyPrerequisites(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        isLinux: Boolean,
        landlockAbiProvider: () -> Int,
        inheritedFd3: OwnedUnixSocketFd?,
    ): Triple<Int, Path, LinkedHashMap<Path, ElfLinkage>> = SubprocessLauncherSupport.prepareLandlockOnlyPrerequisites(spec, engine, isLinux, landlockAbiProvider, inheritedFd3)

    private fun prepareLandlockOnlyStdio(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        inheritedFd3: OwnedUnixSocketFd?,
    ): Pair<PreparedStdio, Boolean> = SubprocessLauncherSupport.prepareLandlockOnlyStdio(spec, engine, inheritedFd3)

    private fun landlockOnlyMinUnreservedFd(
        spec: ProcessSandboxSpec,
        inheritedFd3: OwnedUnixSocketFd?,
    ): Int = SubprocessLauncherSupport.landlockOnlyMinUnreservedFd(spec, inheritedFd3)

    internal fun verifySpawnCapabilities(
        engine: NativeEngine,
        degradedPolicy: ProcessDegradedPolicy,
    ): Boolean {
        val _ = degradedPolicy
        val caps = engine.subprocess.spawnCapabilities()
        if (!caps.hasAddChdirNp) {
            throw UnsupportedKernelFeatureException(
                "posix_spawn_file_actions_addchdir_np is required for MazewallProcess (glibc >= 2.29 or musl >= 1.2.4)",
            )
        }
        return !caps.hasAddCloseFromNp
    }

    internal fun resolveWorkingDirectory(workingDir: Path): Path {
        val resolved = workingDir.toRealPath()
        require(Files.isDirectory(resolved)) { "workingDir is not a directory: $resolved" }
        return resolved
    }

    internal fun parseExecutableLinkages(spec: ProcessSandboxSpec): LinkedHashMap<Path, ElfLinkage> {
        val linkages = LinkedHashMap<Path, ElfLinkage>()
        val mainExecutable = Path.of(spec.command.first()).toRealPath()
        linkages[mainExecutable] = ElfInterpreterParser.parse(mainExecutable)
        for (extra in spec.extraExecutables) {
            val resolvedExtra = extra.toRealPath()
            if (!linkages.containsKey(resolvedExtra)) {
                linkages[resolvedExtra] = ElfInterpreterParser.parse(resolvedExtra)
            }
        }
        return linkages
    }

    internal fun buildCloseStrategy(
        engine: NativeEngine,
        useCloseRangeUnshare: Boolean,
        stdio: PreparedStdio,
        procFdDir: Path,
        minUnreservedFd: Int = MIN_SAFE_CHILD_FD,
    ): ChildCloseStrategy {
        val _ = engine
        val _ = stdio
        val _ = procFdDir
        return if (!useCloseRangeUnshare) {
            ChildCloseStrategy.CloseFrom(minUnreservedFd)
        } else {
            ChildCloseStrategy.CloseRangeUnshare(minUnreservedFd)
        }
    }

    internal fun prepareStdio(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        minSafeFd: Int = MIN_SAFE_CHILD_FD,
    ): PreparedStdio = SubprocessStdioPreparation.prepareStdio(spec, engine, minSafeFd)

    private fun launchAndAwait(inputs: SpawnExecutionInputs): SandboxedProcess {
        val cgroupScope =
            inputs.cgroupLimits?.let { limits ->
                SubprocessCgroupScope.create(limits, spawnCounter.get() + 1L)
            }
        val childPid =
            if (cgroupScope == null) {
                launchRawSpawn(inputs)
            } else {
                ResourceRetirement.runWithRollback(
                    action = { launchRawSpawn(inputs) },
                    rollback = { cgroupScope.killAndRelease() },
                )
            }
        if (cgroupScope != null) {
            ResourceRetirement.runWithRollback(
                action = { cgroupScope.attach(childPid) },
                rollback = {
                    runAllCleanups(
                        listOf(
                            { val _ = inputs.engine.process.kill(childPid, NativeConstants.SIGKILL) },
                            { ProcessHandle.of(childPid.toLong()).ifPresent { it.destroyForcibly() } },
                            { closeDescriptorsQuietly(inputs.engine, inputs.stdio.parentOwnedFds()) },
                            { cgroupScope.killAndRelease() },
                        ),
                    )
                },
            )
        }
        return wrapSpawnedProcess(inputs.engine, inputs.poller, inputs.stdio, childPid, cgroupScope)
    }

    internal fun launchRawSpawn(inputs: SpawnExecutionInputs): Int {
        val spawnId = spawnCounter.incrementAndGet()
        val result =
            EphemeralSpawnHandoff.runAndAwait(
                threadName = "mazewall-spawn-$spawnId",
                poller = inputs.poller,
                interruptMessage = "Interrupted waiting for sandboxed process spawn",
                executionFailurePrefix = "Subprocess launcher failed",
                execute = { executeEphemeralSpawnStages(inputs) },
                onExecutionFailureCleanup = {
                    closeChildAndRulesetQuietly(inputs)
                    closeDescriptorsQuietly(inputs.engine, inputs.stdio.parentOwnedFds())
                },
                cleanupAbandoned = { outcome -> cleanupAbandonedSpawn(inputs, outcome) },
            )
        closeChildAndRulesetQuietly(inputs)
        return when (val outcome = result.outcome) {
            is SpawnOutcome.Failed -> {
                closeDescriptorsQuietly(inputs.engine, inputs.stdio.parentOwnedFds())
                rethrowSpawnFailure(outcome.failure)
            }
            is SpawnOutcome.Completed -> outcome.value
        }
    }

    private fun executeEphemeralSpawnStages(inputs: SpawnExecutionInputs): Int =
        ContainmentStateRegistry.withProcessReadLock {
            when (val mode = inputs.securityMode) {
                is SpawnSecurityMode.UnfilteredHost -> ContainmentChildLaunch.requireUnfiltered(mode.ownerLabel)
                SpawnSecurityMode.SealedHelperChild ->
                    check(SealedSpawnerHelperState.isHelperSealed()) {
                        "Sealed helper ceiling must be installed before spawning catalog children"
                    }
            }
            val request =
                SubprocessSpawnRequest(
                    engine = inputs.engine,
                    executablePath = inputs.resolvedExecutable.toString(),
                    argvStrings = inputs.argv,
                    envpStrings = inputs.envp,
                    fileActionsPlan = inputs.fileActionsPlan,
                )
            val program = inputs.bpfProgram
            if (program == null) {
                return@withProcessReadLock SubprocessSpawnHelper.spawn(request) {
                    enforcePreparedLandlock(inputs.landlock, inputs.logNewExec)
                }
            }
            if (inputs.denyChildProcessFork) {
                return@withProcessReadLock spawnWithOneShotForkMediator(inputs, request, program)
            }
            var pid = -1
            SubprocessSeccompComposer.withPreparedProgram(program, inputs.engine) { sockFprog ->
                pid =
                    SubprocessSpawnHelper.spawn(request) {
                        enforcePreparedLandlock(inputs.landlock, inputs.logNewExec)
                        SubprocessSeccompComposer.installPrepared(inputs.arch, sockFprog, inputs.engine)
                    }
            }
            pid
        }

    private fun spawnWithOneShotForkMediator(
        inputs: SpawnExecutionInputs,
        request: SubprocessSpawnRequest,
        program: BpfProgram<BpfStatus.Verified>,
    ): Int {
        val spawnerTid = inputs.engine.process.gettid()
        var pid = -1
        val fallbackProgram = inputs.fallbackBpfProgram
        SubprocessSeccompComposer.withPreparedProgram(program, inputs.engine) { sockFprog ->
            if (fallbackProgram != null) {
                SubprocessSeccompComposer.withPreparedProgram(fallbackProgram, inputs.engine) { fallbackSockFprog ->
                    pid = runSpawnWithForkMediator(inputs, request, spawnerTid, sockFprog, fallbackSockFprog)
                }
            } else {
                pid = runSpawnWithForkMediator(inputs, request, spawnerTid, sockFprog, fallbackSockFprog = null)
            }
        }
        return pid
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Mediator returned by installForkListenerOrFallback is closed in the finally block immediately after posix_spawn returns.
    @Suppress("MissingUseCall")
    private fun runSpawnWithForkMediator(
        inputs: SpawnExecutionInputs,
        request: SubprocessSpawnRequest,
        spawnerTid: dev.mazewall.platform.lifecycle.Tid,
        sockFprog: dev.mazewall.ffi.memory.ManagedSegment,
        fallbackSockFprog: dev.mazewall.ffi.memory.ManagedSegment?,
    ): Int {
        var mediator: OneShotForkMediator? = null
        try {
            return SubprocessSpawnHelper.spawnWithCloseSink(request) { extraClose ->
                enforcePreparedLandlock(inputs.landlock, inputs.logNewExec)
                PureJavaBpfEngine.lockNoNewPrivileges(inputs.engine)
                mediator = installForkListenerOrFallback(inputs, spawnerTid, sockFprog, fallbackSockFprog, extraClose)
            }
        } finally {
            mediator?.close()
        }
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned mediator is closed in runSpawnWithForkMediator's finally block immediately after posix_spawn returns.
    @Suppress("MissingUseCall")
    private fun installForkListenerOrFallback(
        inputs: SpawnExecutionInputs,
        spawnerTid: dev.mazewall.platform.lifecycle.Tid,
        sockFprog: dev.mazewall.ffi.memory.ManagedSegment,
        fallbackSockFprog: dev.mazewall.ffi.memory.ManagedSegment?,
        extraClose: ExtraChildCloseSink,
    ): OneShotForkMediator? {
        val notifFd =
            try {
                UserNotifValidation.installUserNotifFilter(inputs.engine, inputs.arch, sockFprog)
            } catch (failure: NativeSyscallException) {
                if (failure.errno != ERRNO_EBUSY) throw failure
                if (inputs.degradedPolicy == ProcessDegradedPolicy.BEST_EFFORT_LINUX && fallbackSockFprog != null) {
                    logger.warning(
                        "seccomp(NEW_LISTENER) returned EBUSY (outer USER_NOTIF listener active); " +
                            "degrading denyChildProcessFork to static cBPF under BEST_EFFORT_LINUX",
                    )
                    SubprocessSeccompComposer.installPrepared(inputs.arch, fallbackSockFprog, inputs.engine)
                    return null
                }
                throw UnsupportedKernelFeatureException(
                    "seccomp(NEW_LISTENER) returned EBUSY (an outer USER_NOTIF listener is already active); " +
                        "refusing to downgrade denyChildProcessFork under STRICT policy",
                ).apply { initCause(failure) }
            }
        extraClose.addExtraClose(notifFd.value)
        return OneShotForkMediator.register(
            engine = inputs.engine,
            poller = inputs.poller,
            notifFd = notifFd,
            spawnerTid = spawnerTid,
            arch = inputs.arch,
            gateInitialExec = inputs.gateInitialExec,
        )
    }

    private fun enforcePreparedLandlock(
        landlock: SubprocessLandlockRuleset,
        logNewExec: Boolean = false,
    ) {
        if (landlock is SubprocessLandlockRuleset.Prepared) {
            val result = landlock.enforce(logNewExec)
            if (result !is LandlockApplyResult.Applied) {
                result.orThrow()
            }
        }
    }

    private fun cleanupAbandonedSpawn(
        inputs: SpawnExecutionInputs,
        outcome: SpawnOutcome<Int>?,
    ) {
        val cleanupActions =
            mutableListOf<() -> Unit>(
                { inputs.landlock.retire() },
                { closeDescriptorsQuietly(inputs.engine, inputs.stdio.allOwnedFds()) },
            )
        if (outcome is SpawnOutcome.Completed) {
            cleanupActions.add {
                val reaper = SubprocessReaper.attach(inputs.engine, inputs.poller, outcome.value)
                reaper.destroyForcibly()
            }
        }
        runAllCleanups(cleanupActions)
    }

    internal fun wrapSpawnedProcess(
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        stdio: PreparedStdio,
        childPid: Int,
        cgroupScope: SubprocessCgroupScope? = null,
    ): SandboxedProcess = SubprocessLauncherSupport.wrapSpawnedProcess(engine, poller, stdio, childPid, cgroupScope)

    private fun closeChildAndRulesetQuietly(inputs: SpawnExecutionInputs) {
        val actions =
            mutableListOf<() -> Unit>({ inputs.landlock.retire() }) +
                inputs.stdio.childOwnedFds.map { fd ->
                    {
                        if (fd.isLiveForIo()) {
                            fd.close(inputs.engine.fileSystem)
                        }
                    }
                }
        runAllCleanups(actions)
    }

    internal fun closeDescriptorsQuietly(
        engine: NativeEngine,
        fds: List<OwnedAnyFd>,
    ) = SubprocessLauncherSupport.closeDescriptorsQuietly(engine, fds)

    internal fun runAllCleanups(actions: List<() -> Unit>) = SubprocessLauncherSupport.runAllCleanups(actions)

    internal fun rethrowSpawnFailure(failure: Throwable): Nothing = SubprocessLauncherSupport.rethrowSpawnFailure(failure)
}
