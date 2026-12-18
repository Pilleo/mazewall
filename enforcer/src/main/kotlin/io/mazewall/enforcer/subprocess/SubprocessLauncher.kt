@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.api.SandboxedProcess
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.landlock.Landlock
import io.mazewall.landlock.LandlockApplyResult
import io.mazewall.landlock.LandlockRestrictOutcome
import io.mazewall.landlock.SubprocessLandlockComposer
import io.mazewall.landlock.SubprocessLandlockRuleset
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.subprocess.ChildCloseStrategy
import io.mazewall.platform.subprocess.ElfInterpreterParser
import io.mazewall.platform.subprocess.ElfLinkage
import io.mazewall.platform.subprocess.MIN_SAFE_CHILD_FD
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.subprocess.SubprocessFileActionsPlan
import io.mazewall.platform.subprocess.SubprocessPipeInputStream
import io.mazewall.platform.subprocess.SubprocessPipeOutputStream
import io.mazewall.platform.subprocess.SubprocessReaper
import io.mazewall.platform.subprocess.SubprocessSocketChannel
import io.mazewall.platform.subprocess.SubprocessSpawnHelper
import io.mazewall.platform.subprocess.SubprocessSpawnRequest
import io.mazewall.platform.subprocess.isFdMissingCloseOnExec
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.ErrnoMapping
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStatus
import io.mazewall.seccomp.ProtectedProcessTarget
import io.mazewall.seccomp.PureJavaBpfEngine
import io.mazewall.seccomp.SeccompInstallationState
import io.mazewall.seccomp.SubprocessSeccompComposer
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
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

private sealed interface SpawnThreadOutcome {
    data class Spawned(
        val pid: Int,
    ) : SpawnThreadOutcome

    data class Failed(
        val failure: Throwable,
    ) : SpawnThreadOutcome
}

private sealed interface HandoffState {
    data object Pending : HandoffState

    data object CallerAbandoned : HandoffState

    data class Completed(
        val outcome: SpawnThreadOutcome,
    ) : HandoffState

    data object Consumed : HandoffState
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
    private val PROC_SELF_FD = Path.of("/proc/self/fd")

    internal val logger: Logger = Logger.getLogger(SubprocessLauncher::class.java.name)
    private val spawnCounter = AtomicLong(0L)
    internal val sharedPoller: SubprocessEpollPoller by lazy { SubprocessEpollPoller(LinuxNative.snapshot()) }

    init {
        preloadPostLandlockClasses()
    }

    private fun preloadPostLandlockClasses() {
        check(
            listOf<Any>(
                PureJavaBpfEngine,
                SeccompInstallationState.SystemCallApplied,
                SeccompInstallationState.FallbackPrctlApplied,
                Landlock,
                LandlockApplyResult.Applied,
                LandlockApplyResult.Bypassed::class.java,
                LandlockApplyResult.Rejected::class.java,
                LandlockRestrictOutcome.Ok::class.java,
                LandlockRestrictOutcome.Err::class.java,
                SubprocessLandlockRuleset.Skipped,
                SubprocessLandlockRuleset.Prepared::class.java,
                SubprocessSeccompComposer,
                SealedSpawnerHelperState,
                ProtectedProcessTarget::class.java,
                SpawnSecurityMode.SealedHelperChild,
                SpawnSecurityMode.UnfilteredHost::class.java,
                SubprocessSpawnHelper,
                SubprocessSpawnRequest::class.java,
                ErrnoMapping,
                HandoffState.Pending,
                HandoffState.CallerAbandoned,
                HandoffState.Completed::class.java,
                HandoffState.Consumed,
                SpawnThreadOutcome.Spawned::class.java,
                SpawnThreadOutcome.Failed::class.java,
                LinuxNative.SyscallResult.Success::class.java,
                LinuxNative.SyscallResult.Error::class.java,
            ).isNotEmpty(),
        )
    }

    @Throws(IOException::class)
    fun start(
        spec: ProcessSandboxSpec,
        engine: NativeEngine = LinuxNative.snapshot(),
        pollerProvider: () -> SubprocessEpollPoller = { sharedPoller },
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

        val useExplicitCloseFallback = verifySpawnCapabilities(engine, spec.degradedPolicy)
        val resolvedWorkingDir = resolveWorkingDirectory(spec.workingDir)
        val linkages = parseExecutableLinkages(spec)
        val resolvedExecutable = linkages.keys.first()
        val landlockAbi = landlockAbiProvider()

        val landlock = SubprocessLandlockComposer.prepare(spec, linkages, landlockAbi, engine)
        return ResourceRetirement.runWithRollback(
            action = {
                val parentPgid =
                    engine.process
                        .getpgid(0)
                        .getOrThrow("getpgid(0)")
                        .toInt()
                val bpfProgram =
                    SubprocessSeccompComposer.compile(
                        arch = arch,
                        parentTgid = hostPid,
                        parentPgid = parentPgid,
                        networkPolicy = spec.networkPolicy,
                        degradedPolicy = spec.degradedPolicy,
                    )
                val minUnreservedFd = minUnreservedFdFor(spec.networkPolicy)
                val stdio = prepareStdio(spec, engine, minUnreservedFd)
                val closeStrategy = buildCloseStrategy(engine, useExplicitCloseFallback, stdio, procFdDir, minUnreservedFd)
                val inputs =
                    SpawnExecutionInputs(
                        engine = engine,
                        poller = pollerProvider(),
                        arch = arch,
                        resolvedExecutable = resolvedExecutable,
                        argv = listOf(resolvedExecutable.toString()) + spec.command.drop(1),
                        envp = spec.environment.entries.map { (key, value) -> "$key=$value" },
                        fileActionsPlan = SubprocessFileActionsPlan(resolvedWorkingDir.toString(), stdio.bindings, closeStrategy, minUnreservedFd),
                        landlock = landlock,
                        bpfProgram = bpfProgram,
                        stdio = stdio,
                    )
                launchAndAwait(inputs)
            },
            rollback = { landlock.close() },
        )
    }

    /** Launches a JVM or worker process under pre-exec Landlock only (`flags = 0`), leaving Seccomp for child startup. */
    @Throws(IOException::class)
    fun startLandlockOnly(
        spec: ProcessSandboxSpec,
        engine: NativeEngine = LinuxNative.snapshot(),
        pollerProvider: () -> SubprocessEpollPoller = { sharedPoller },
        isLinux: Boolean = Platform.isLinux,
        landlockAbiProvider: () -> Int = { Platform.featureSnapshot.matrix.landlockAbiVersion },
        arch: Arch = Arch.current(),
        logNewExec: Boolean = false,
    ): PreExecLandlockOutcome {
        if (!isLinux) {
            throw UnsupportedPlatformException("Portal worker pre-exec Landlock requires Linux.")
        }
        val landlockAbi = verifyLandlockOnlyPrerequisites(engine, landlockAbiProvider)
        ContainmentChildLaunch.requireUnfiltered("Portal worker")
        val caps = engine.subprocess.spawnCapabilities()
        val resolvedWorkingDir = resolveWorkingDirectory(spec.workingDir)
        val linkages = parseExecutableLinkages(spec)
        val resolvedExecutable = linkages.keys.first()
        val landlock = SubprocessLandlockComposer.prepare(spec, linkages, landlockAbi, engine)
        val process =
            ResourceRetirement.runWithRollback(
                action = {
                    val minUnreservedFd = minUnreservedFdFor(spec.networkPolicy)
                    val stdio = prepareStdio(spec, engine, minUnreservedFd)
                    val closeStrategy =
                        if (caps.hasAddCloseFromNp) {
                            ChildCloseStrategy.CloseFrom(minUnreservedFd)
                        } else {
                            ChildCloseStrategy.CloseRangeUnshare(minUnreservedFd)
                        }
                    val inputs =
                        SpawnExecutionInputs(
                            engine = engine,
                            poller = pollerProvider(),
                            arch = arch,
                            resolvedExecutable = resolvedExecutable,
                            argv = listOf(resolvedExecutable.toString()) + spec.command.drop(1),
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
                rollback = { landlock.close() },
            )
        return PreExecLandlockOutcome(
            process = process,
            landlockAbi = landlockAbi,
            signalScopedByLandlock = landlockAbi >= ABI_IPC_SCOPING,
        )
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
        val caps = engine.subprocess.spawnCapabilities()
        if (!caps.hasAddChdirNp) {
            throw UnsupportedKernelFeatureException(
                "posix_spawn_file_actions_addchdir_np is required for MazewallProcess (glibc >= 2.29 or musl >= 1.2.4)",
            )
        }
        if (caps.hasAddCloseFromNp) return false
        return when (degradedPolicy) {
            ProcessDegradedPolicy.STRICT ->
                throw UnsupportedKernelFeatureException(
                    "posix_spawn_file_actions_addclosefrom_np is required under ProcessDegradedPolicy.STRICT (glibc >= 2.34)",
                )
            ProcessDegradedPolicy.BEST_EFFORT_LINUX -> {
                logger.warning(
                    "posix_spawn_file_actions_addclosefrom_np unavailable; falling back to /proc/self/fd explicit closes under BEST_EFFORT_LINUX",
                )
                true
            }
        }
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
        useExplicitFallback: Boolean,
        stdio: PreparedStdio,
        procFdDir: Path,
        minUnreservedFd: Int = MIN_SAFE_CHILD_FD,
    ): ChildCloseStrategy {
        if (!useExplicitFallback) {
            return ChildCloseStrategy.CloseFrom(minUnreservedFd)
        }
        val childSourceFds = stdio.bindings.map { it.sourceFd }.toSet()
        return ChildCloseStrategy.ExplicitCloses(scanOpenNonCloexecFds(engine, childSourceFds, procFdDir, minUnreservedFd))
    }

    internal fun scanOpenNonCloexecFds(
        engine: NativeEngine,
        excludedChildFds: Set<Int>,
        procFdDir: Path = PROC_SELF_FD,
        minUnreservedFd: Int = MIN_SAFE_CHILD_FD,
    ): List<Int> {
        if (!Files.isDirectory(procFdDir)) return emptyList()
        val candidateFds =
            Files.list(procFdDir).use { stream ->
                val result = mutableListOf<Int>()
                val iterator = stream.iterator()
                while (iterator.hasNext()) {
                    val fdNum =
                        iterator
                            .next()
                            .fileName
                            .toString()
                            .toIntOrNull()
                    if (fdNum != null && fdNum >= minUnreservedFd && fdNum !in excludedChildFds) {
                        result.add(fdNum)
                    }
                }
                result
            }
        return candidateFds
            .filter { fdNum -> isFdMissingCloseOnExec(engine, fdNum) }
            .sorted()
    }

    internal fun prepareStdio(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        minSafeFd: Int = MIN_SAFE_CHILD_FD,
    ): PreparedStdio = SubprocessStdioPreparation.prepareStdio(spec, engine, minSafeFd)

    private fun launchAndAwait(inputs: SpawnExecutionInputs): SandboxedProcess = wrapSpawnedProcess(inputs.engine, inputs.poller, inputs.stdio, launchRawSpawn(inputs))

    internal fun launchRawSpawn(inputs: SpawnExecutionInputs): Int {
        val future = CompletableFuture<SpawnThreadOutcome>()
        val handoff = AtomicReference<HandoffState>(HandoffState.Pending)
        val spawnId = spawnCounter.incrementAndGet()

        Thread
            .ofPlatform()
            .name("mazewall-spawn-$spawnId")
            .daemon(true)
            .uncaughtExceptionHandler { _, error ->
                inputs.poller.enqueueUnrestrictedTask { future.completeExceptionally(error) }
            }.start {
                var outcome: SpawnThreadOutcome? = null
                try {
                    outcome = SpawnThreadOutcome.Spawned(executeEphemeralSpawnStages(inputs))
                } catch (failure: IOException) {
                    outcome = SpawnThreadOutcome.Failed(failure)
                } catch (failure: ContainmentChildLaunch.Refused) {
                    outcome = SpawnThreadOutcome.Failed(failure)
                } catch (failure: UnsupportedKernelFeatureException) {
                    outcome = SpawnThreadOutcome.Failed(failure)
                } catch (failure: IllegalStateException) {
                    outcome = SpawnThreadOutcome.Failed(failure)
                } catch (failure: IllegalArgumentException) {
                    outcome = SpawnThreadOutcome.Failed(failure)
                } catch (failure: UnsupportedOperationException) {
                    outcome = SpawnThreadOutcome.Failed(failure)
                } finally {
                    completeHandoff(inputs, future, handoff, outcome)
                }
            }

        val outcome: SpawnThreadOutcome =
            try {
                future.get()
            } catch (interrupted: InterruptedException) {
                handleCallerInterruption(inputs, handoff, interrupted)
            } catch (execution: ExecutionException) {
                closeChildAndRulesetQuietly(inputs)
                closeDescriptorsQuietly(inputs.engine, inputs.stdio.parentOwnedFds())
                throw IOException("Subprocess launcher failed: ${execution.message ?: execution.javaClass.simpleName}", execution)
            }

        closeChildAndRulesetQuietly(inputs)
        return when (outcome) {
            is SpawnThreadOutcome.Failed -> {
                closeDescriptorsQuietly(inputs.engine, inputs.stdio.parentOwnedFds())
                rethrowSpawnFailure(outcome.failure)
            }
            is SpawnThreadOutcome.Spawned -> outcome.pid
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

    private fun completeHandoff(
        inputs: SpawnExecutionInputs,
        future: CompletableFuture<SpawnThreadOutcome>,
        handoff: AtomicReference<HandoffState>,
        outcome: SpawnThreadOutcome?,
    ) {
        if (outcome != null) {
            deliverOutcome(inputs, future, handoff, outcome)
            return
        }
        if (handoff.compareAndSet(HandoffState.CallerAbandoned, HandoffState.Consumed)) {
            inputs.poller.enqueueUnrestrictedTask {
                cleanupAbandonedSpawn(inputs, outcome = null)
            }
        }
    }

    private fun deliverOutcome(
        inputs: SpawnExecutionInputs,
        future: CompletableFuture<SpawnThreadOutcome>,
        handoff: AtomicReference<HandoffState>,
        outcome: SpawnThreadOutcome,
    ) {
        var settled = false
        while (!settled) {
            when (handoff.get()) {
                HandoffState.Pending ->
                    if (handoff.compareAndSet(HandoffState.Pending, HandoffState.Completed(outcome))) {
                        inputs.poller.enqueueUnrestrictedTask { future.complete(outcome) }
                        settled = true
                    }
                HandoffState.CallerAbandoned ->
                    if (handoff.compareAndSet(HandoffState.CallerAbandoned, HandoffState.Consumed)) {
                        inputs.poller.enqueueUnrestrictedTask {
                            try {
                                cleanupAbandonedSpawn(inputs, outcome)
                            } finally {
                                future.complete(outcome)
                            }
                        }
                        settled = true
                    }
                is HandoffState.Completed, HandoffState.Consumed -> settled = true
            }
        }
    }

    private fun handleCallerInterruption(
        inputs: SpawnExecutionInputs,
        handoff: AtomicReference<HandoffState>,
        interrupted: InterruptedException,
    ): Nothing {
        Thread.currentThread().interrupt()
        var settled = false
        while (!settled) {
            when (val current: HandoffState = handoff.get()) {
                HandoffState.Pending ->
                    settled = handoff.compareAndSet(HandoffState.Pending, HandoffState.CallerAbandoned)
                is HandoffState.Completed ->
                    if (handoff.compareAndSet(current, HandoffState.Consumed)) {
                        cleanupAbandonedSpawn(inputs, current.outcome)
                        settled = true
                    }
                HandoffState.CallerAbandoned, HandoffState.Consumed -> settled = true
            }
        }
        val ioInterrupted = InterruptedIOException("Interrupted waiting for sandboxed process spawn")
        ioInterrupted.initCause(interrupted)
        throw ioInterrupted
    }

    private fun cleanupAbandonedSpawn(
        inputs: SpawnExecutionInputs,
        outcome: SpawnThreadOutcome?,
    ) {
        val cleanupActions =
            mutableListOf<() -> Unit>(
                { inputs.landlock.close() },
                { closeDescriptorsQuietly(inputs.engine, inputs.stdio.allOwnedFds()) },
            )
        if (outcome is SpawnThreadOutcome.Spawned) {
            cleanupActions.add {
                val reaper = SubprocessReaper.attach(inputs.engine, inputs.poller, outcome.pid)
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
    ): SandboxedProcess {
        val reaper =
            ResourceRetirement.runWithRollback(
                action = { SubprocessReaper.attach(engine, poller, childPid) },
                rollback = { closeDescriptorsQuietly(engine, stdio.parentOwnedFds()) },
            )
        val stdinStream: OutputStream =
            stdio.parentStdinFd?.let { SubprocessPipeOutputStream(engine, poller, it) }
                ?: OutputStream.nullOutputStream()
        val stdoutStream: InputStream =
            stdio.parentStdoutFd?.let { SubprocessPipeInputStream(engine, poller, it) }
                ?: InputStream.nullInputStream()
        val stderrStream: InputStream =
            stdio.parentStderrFd?.let { SubprocessPipeInputStream(engine, poller, it) }
                ?: InputStream.nullInputStream()
        val proxyChannel =
            stdio.parentProxyFd?.let { RealSubprocessChannel(SubprocessSocketChannel(engine, poller, it)) }
        return RealSandboxedProcess(reaper, stdinStream, stdoutStream, stderrStream, proxyChannel)
    }

    private fun closeChildAndRulesetQuietly(inputs: SpawnExecutionInputs) {
        val actions =
            mutableListOf<() -> Unit>({ inputs.landlock.close() }) +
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
