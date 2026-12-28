@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcessCgroupLimits
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.api.SandboxedProcess
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.landlock.Landlock
import io.mazewall.landlock.LandlockApplyResult
import io.mazewall.landlock.LandlockRestrictOutcome
import io.mazewall.landlock.SubprocessLandlockComposer
import io.mazewall.landlock.SubprocessLandlockRuleset
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeSyscallException
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.seccomp.UserNotifReply
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.UserNotifValidation
import io.mazewall.platform.seccomp.daemon.ReceiveOutcome
import io.mazewall.platform.seccomp.daemon.UserNotifReceive
import io.mazewall.platform.subprocess.ChildCloseStrategy
import io.mazewall.platform.subprocess.Dup2Binding
import io.mazewall.platform.subprocess.ElfInterpreterParser
import io.mazewall.platform.subprocess.ElfLinkage
import io.mazewall.platform.subprocess.ExtraChildCloseSink
import io.mazewall.platform.subprocess.MIN_SAFE_CHILD_FD
import io.mazewall.platform.subprocess.PollerRegistration
import io.mazewall.platform.subprocess.PosixSpawnCore
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.subprocess.SubprocessFileActionsPlan
import io.mazewall.platform.subprocess.SubprocessPipeInputStream
import io.mazewall.platform.subprocess.SubprocessPipeOutputStream
import io.mazewall.platform.subprocess.SubprocessReaper
import io.mazewall.platform.subprocess.SubprocessSocketChannel
import io.mazewall.platform.subprocess.SubprocessSpawnHelper
import io.mazewall.platform.subprocess.SubprocessSpawnRequest
import io.mazewall.platform.subprocess.isFdMissingCloseOnExec
import io.mazewall.platform.subprocess.normalizeChildStdioFd
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.ErrnoMapping
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStatus
import io.mazewall.seccomp.ForkMediationOptions
import io.mazewall.seccomp.ProtectedProcessTarget
import io.mazewall.seccomp.PureJavaBpfEngine
import io.mazewall.seccomp.SeccompComposerPrimitives
import io.mazewall.seccomp.SeccompInstallationState
import io.mazewall.seccomp.SubprocessSeccompComposer
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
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
 * Ephemeral-platform-thread orchestrator for [io.mazewall.enforcer.api.MazewallProcess].
 *
 * Pre-computes ELF linkage, Landlock rulesets, Seccomp-BPF filters, and stdio pipes on the
 * unrestricted caller thread, then executes `PR_SET_NO_NEW_PRIVS` -> Landlock -> Seccomp ->
 * `posix_spawn` on a short-lived platform thread under `ContainmentStateRegistry.withProcessReadLock`.
 */
@OptIn(MazewallExperimental::class)
internal object SubprocessLauncher {
    private const val MIN_LANDLOCK_ABI = 1
    private const val ABI_IPC_SCOPING = 6
    private const val ERRNO_EBUSY = 16
    private const val INHERITED_CHILD_FD3 = 3
    private const val INHERITED_FD3_MIN_UNRESERVED = 4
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
                "io.mazewall.landlock.LandlockApplyResultKt",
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
                io.mazewall.platform.fd.RollbackScope::class.java.name,
                io.mazewall.platform.fd.CleanupFailures::class.java.name,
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
        pinnedPaths: Map<Path, io.mazewall.enforcer.api.PathPin> = emptyMap(),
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
    ): Triple<Int, Path, LinkedHashMap<Path, ElfLinkage>> {
        if (!isLinux) {
            throw UnsupportedPlatformException("Portal worker pre-exec Landlock requires Linux.")
        }
        if (inheritedFd3 != null) {
            require(inheritedFd3.isLiveForIo()) { "inheritedFd3 must be an open owned UnixSocket descriptor" }
            require(spec.networkPolicy !is io.mazewall.enforcer.api.ProcessNetworkPolicy.PreConnectedProxy) {
                "inheritedFd3 cannot be combined with PreConnectedProxy"
            }
        }
        val landlockAbi = verifyLandlockOnlyPrerequisites(engine, landlockAbiProvider)
        ContainmentChildLaunch.requireUnfiltered("Portal worker")
        return Triple(landlockAbi, resolveWorkingDirectory(spec.workingDir), parseExecutableLinkages(spec))
    }

    private fun landlockOnlyMinUnreservedFd(
        spec: ProcessSandboxSpec,
        inheritedFd3: OwnedUnixSocketFd?,
    ): Int {
        val base = minUnreservedFdFor(spec.networkPolicy)
        return if (inheritedFd3 != null) maxOf(base, INHERITED_FD3_MIN_UNRESERVED) else base
    }

    private fun prepareLandlockOnlyStdio(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        inheritedFd3: OwnedUnixSocketFd?,
    ): Pair<PreparedStdio, Boolean> {
        val minUnreservedFd = landlockOnlyMinUnreservedFd(spec, inheritedFd3)
        val baseStdio = prepareStdio(spec, engine, minUnreservedFd)
        if (inheritedFd3 == null) return baseStdio to false
        val normalizedFd3 =
            ResourceRetirement.runWithRollback(
                action = { normalizeChildStdioFd(engine, inheritedFd3, FileDescriptorRole.UnixSocket, minUnreservedFd) },
                rollback = { closeDescriptorsQuietly(engine, baseStdio.allOwnedFds()) },
            )
        val merged =
            baseStdio.copy(
                bindings = baseStdio.bindings + Dup2Binding(normalizedFd3.value, INHERITED_CHILD_FD3),
                childOwnedFds = baseStdio.childOwnedFds + normalizedFd3,
            )
        return merged to true
    }

    private fun verifyLandlockOnlyPrerequisites(
        engine: NativeEngine,
        landlockAbiProvider: () -> Int,
    ): Int {
        val caps = engine.subprocess.spawnCapabilities()
        if (!caps.hasAddChdirNp) {
            throw UnsupportedKernelFeatureException(
                "posix_spawn_file_actions_addchdir_np is required for Portal worker pre-exec Landlock",
            )
        }
        val landlockAbi = landlockAbiProvider()
        if (landlockAbi < MIN_LANDLOCK_ABI) {
            throw UnsupportedKernelFeatureException(
                "Landlock LSM ABI v1+ is required for Portal worker pre-exec Landlock (current ABI v$landlockAbi)",
            )
        }
        return landlockAbi
    }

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
        spawnerTid: io.mazewall.platform.lifecycle.Tid,
        sockFprog: io.mazewall.ffi.memory.ManagedSegment,
        fallbackSockFprog: io.mazewall.ffi.memory.ManagedSegment?,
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
        spawnerTid: io.mazewall.platform.lifecycle.Tid,
        sockFprog: io.mazewall.ffi.memory.ManagedSegment,
        fallbackSockFprog: io.mazewall.ffi.memory.ManagedSegment?,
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
    ): SandboxedProcess {
        val reaper =
            ResourceRetirement.runWithFailureRollback(
                action = { SubprocessReaper.attach(engine, poller, childPid) },
                rollback = {
                    attempt {
                        val _ = engine.process.kill(childPid, io.mazewall.ffi.NativeConstants.SIGKILL)
                    }
                    attempt {
                        ProcessHandle.of(childPid.toLong()).ifPresent { it.destroyForcibly() }
                    }
                    attempt { closeDescriptorsQuietly(engine, stdio.parentOwnedFds()) }
                },
            )
        var stdinStream: OutputStream? = null
        var stdoutStream: InputStream? = null
        var stderrStream: InputStream? = null
        var proxyChannel: RealSubprocessChannel? = null
        return ResourceRetirement.runWithFailureRollback(
            action = {
                val createdStdin: OutputStream =
                    stdio.parentStdinFd?.let { SubprocessPipeOutputStream(engine, poller, it) }
                        ?: OutputStream.nullOutputStream()
                stdinStream = createdStdin
                val createdStdout: InputStream =
                    stdio.parentStdoutFd?.let { SubprocessPipeInputStream(engine, poller, it) }
                        ?: InputStream.nullInputStream()
                stdoutStream = createdStdout
                val createdStderr: InputStream =
                    stdio.parentStderrFd?.let { SubprocessPipeInputStream(engine, poller, it) }
                        ?: InputStream.nullInputStream()
                stderrStream = createdStderr
                val createdProxy =
                    stdio.parentProxyFd?.let { RealSubprocessChannel(SubprocessSocketChannel(engine, poller, it)) }
                proxyChannel = createdProxy
                RealSandboxedProcess(reaper, createdStdin, createdStdout, createdStderr, createdProxy, cgroupScope)
            },
            rollback = {
                attempt { reaper.destroyForcibly() }
                stdinStream?.let { stream -> attempt { stream.close() } }
                stdoutStream?.let { stream -> attempt { stream.close() } }
                stderrStream?.let { stream -> attempt { stream.close() } }
                proxyChannel?.let { channel -> attempt { channel.close() } }
                stdio.parentOwnedFds().forEach { fd ->
                    if (fd.isLiveForIo()) attempt { fd.close(engine.fileSystem) }
                }
            },
        )
    }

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
    ) {
        runAllCleanups(
            fds.map { fd ->
                {
                    if (fd.isLiveForIo()) {
                        fd.close(engine.fileSystem)
                    }
                }
            },
        )
    }

    internal fun runAllCleanups(actions: List<() -> Unit>) {
        val retirement = ResourceRetirement()
        actions.forEach(retirement::attempt)
        retirement.finish()
    }

    internal fun rethrowSpawnFailure(failure: Throwable): Nothing =
        when (failure) {
            is IOException -> throw failure
            is RuntimeException -> throw failure
            is Error -> throw failure
            else -> throw IOException("Failed to spawn sandboxed process: ${failure.message ?: failure.javaClass.simpleName}", failure)
        }
}
