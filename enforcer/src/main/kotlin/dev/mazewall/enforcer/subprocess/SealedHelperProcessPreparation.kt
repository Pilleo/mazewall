@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.landlock.SealedHelperLandlockConfig
import dev.mazewall.landlock.SubprocessLandlockComposer
import dev.mazewall.landlock.SubprocessLandlockRuleset
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.engine.getFdPairOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.subprocess.ChildCloseStrategy
import dev.mazewall.platform.subprocess.Dup2Binding
import dev.mazewall.platform.subprocess.STDERR_FD
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessFileActionsPlan
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.platform.subprocess.configureNonBlockingPipeFd
import dev.mazewall.platform.subprocess.normalizeChildStdioFd
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.seccomp.ForkMediationOptions
import dev.mazewall.seccomp.ProtectedProcessTarget
import dev.mazewall.seccomp.SubprocessSeccompComposer
import java.io.File
import java.io.IOException
import java.nio.file.Path
import java.util.Optional

/**
 * Prepares and launches both the hardened `-Xint` `SealedProcessSpawner` helper JVM and
 * catalog children spawned from inside it via [SubprocessLauncher.launchRawSpawn].
 */
internal object SealedHelperProcessPreparation {
    const val MIN_LANDLOCK_ABI: Int = 1
    const val HELPER_MIN_UNRESERVED_FD: Int = 4
    private const val STDIN_FD = 0
    private const val STDOUT_FD = 1
    private const val HELPER_SOCKET_FD = 3
    private const val SEALED_SPAWNER_MAIN_CLASS = "dev.mazewall.enforcer.subprocess.SealedSpawnerMain"
    private val DEV_NULL_PATH = Path.of("/dev/null")
    private val PROC_SELF_FD = Path.of("/proc/self/fd")

    @Throws(IOException::class)
    fun startSealedHelper(
        request: SealedHelperLaunchRequest,
        engine: NativeEngine = LinuxNative.snapshot(),
        poller: SubprocessEpollPoller = SubprocessEpollPoller.shared(),
        isLinux: Boolean = Platform.isLinux,
        landlockAbi: Int = Platform.featureSnapshot.matrix.landlockAbiVersion,
        arch: Arch = Arch.current(),
    ): StartedSealedHelper {
        if (!isLinux) {
            throw UnsupportedPlatformException("SealedProcessSpawner requires Linux for kernel-level containment.")
        }
        verifyPrerequisites(engine, landlockAbi)
        dev.mazewall.enforcer.api.ContainmentChildLaunch
            .requireUnfiltered("SealedProcessSpawner")
        val landlock =
            SubprocessLandlockComposer.prepareSealedHelperCeiling(
                config =
                    SealedHelperLandlockConfig(
                        javaHome = request.javaHome,
                        helperClasspath = request.helperClasspath,
                        catalogSpecs = request.catalogSpecs,
                        executableLinkages = request.linkages,
                    ),
                abi = landlockAbi,
                native = engine,
            )
        return ResourceRetirement.runWithRollback(
            action = { spawnAndWrapSealedHelper(request, engine, poller, arch, landlock) },
            rollback = { landlock.retire() },
        )
    }

    @Throws(IOException::class)
    fun startFromSealedHelper(
        spec: ProcessSandboxSpec,
        hostTarget: ProtectedProcessTarget,
        helperTarget: ProtectedProcessTarget,
        denyChildProcessFork: Boolean,
        engine: NativeEngine = LinuxNative.snapshot(),
        poller: SubprocessEpollPoller = SubprocessEpollPoller.shared(),
        landlockAbi: Int = Platform.featureSnapshot.matrix.landlockAbiVersion,
        arch: Arch = Arch.current(),
    ): HelperSpawnedChild {
        check(SealedSpawnerHelperState.isHelperSealed()) {
            "Cannot invoke sealed helper spawn before Layer 1 containment is active"
        }
        val useExplicitCloseFallback = SubprocessLauncher.verifySpawnCapabilities(engine, spec.degradedPolicy)
        val resolvedWorkingDir = SubprocessLauncher.resolveWorkingDirectory(spec.workingDir)
        val linkages = SubprocessLauncher.parseExecutableLinkages(spec)
        val resolvedExecutable = linkages.keys.first()
        val landlock = SubprocessLandlockComposer.prepare(spec, linkages, landlockAbi, engine)
        return ResourceRetirement.runWithRollback(
            action = {
                val gateInitialExec = denyChildProcessFork && spec.extraExecutables.isEmpty()
                val bpfProgram =
                    SubprocessSeccompComposer.compile(
                        arch = arch,
                        parentTgid = helperTarget.tgid,
                        parentPgid = helperTarget.pgid,
                        networkPolicy = spec.networkPolicy,
                        degradedPolicy = spec.degradedPolicy,
                        additionalProtectedTargets = listOf(hostTarget),
                        denyChildProcessFork = denyChildProcessFork,
                        forkMediation = ForkMediationOptions(enabled = denyChildProcessFork, gateInitialExec = gateInitialExec),
                    )
                val fallbackBpfProgram =
                    if (denyChildProcessFork && spec.degradedPolicy == dev.mazewall.enforcer.api.ProcessDegradedPolicy.BEST_EFFORT_LINUX) {
                        SubprocessSeccompComposer.compile(
                            arch = arch,
                            parentTgid = helperTarget.tgid,
                            parentPgid = helperTarget.pgid,
                            networkPolicy = spec.networkPolicy,
                            degradedPolicy = spec.degradedPolicy,
                            additionalProtectedTargets = listOf(hostTarget),
                            denyChildProcessFork = true,
                        )
                    } else {
                        null
                    }
                val minUnreservedFd = minUnreservedFdFor(spec.networkPolicy)
                val stdio = SubprocessLauncher.prepareStdio(spec, engine, minUnreservedFd)
                val closeStrategy =
                    SubprocessLauncher.buildCloseStrategy(engine, useExplicitCloseFallback, stdio, PROC_SELF_FD, minUnreservedFd)
                val inputs =
                    SpawnExecutionInputs(
                        engine = engine,
                        poller = poller,
                        arch = arch,
                        resolvedExecutable = resolvedExecutable,
                        argv = listOf(resolvedExecutable.toString()) + spec.command.drop(1),
                        envp = spec.environment.entries.map { (key, value) -> "$key=$value" },
                        fileActionsPlan = SubprocessFileActionsPlan(resolvedWorkingDir.toString(), stdio.bindings, closeStrategy, minUnreservedFd),
                        landlock = landlock,
                        bpfProgram = bpfProgram,
                        stdio = stdio,
                        securityMode = SpawnSecurityMode.SealedHelperChild,
                        denyChildProcessFork = denyChildProcessFork,
                        gateInitialExec = gateInitialExec,
                        degradedPolicy = spec.degradedPolicy,
                        fallbackBpfProgram = fallbackBpfProgram,
                    )
                val childPid = SubprocessLauncher.launchRawSpawn(inputs)
                val reaper =
                    ResourceRetirement.runWithFailureRollback(
                        action = { SubprocessReaper.attach(engine, poller, childPid, useKillForDirectSignal = true) { Optional.empty() } },
                        rollback = {
                            attempt { val _ = engine.process.kill(childPid, NativeConstants.SIGKILL) }
                            attempt { ProcessHandle.of(childPid.toLong()).ifPresent { it.destroyForcibly() } }
                            attempt { SubprocessLauncher.closeDescriptorsQuietly(engine, stdio.parentOwnedFds()) }
                        },
                    )
                HelperSpawnedChild(
                    childPid = childPid,
                    reaper = reaper,
                    parentStdinFd = stdio.parentStdinFd,
                    parentStdoutFd = stdio.parentStdoutFd,
                    parentStderrFd = stdio.parentStderrFd,
                    parentProxyFd = stdio.parentProxyFd,
                )
            },
            rollback = { landlock.retire() },
        )
    }

    private fun spawnAndWrapSealedHelper(
        request: SealedHelperLaunchRequest,
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        arch: Arch,
        landlock: SubprocessLandlockRuleset.Prepared,
    ): StartedSealedHelper {
        val stdio = prepareStdio(engine)
        val closeStrategy = buildCloseStrategy(engine)
        val helperArgv = buildJvmCommand(request.javaExecutable, request.helperClasspath)
        val inputs =
            SpawnExecutionInputs(
                engine = engine,
                poller = poller,
                arch = arch,
                resolvedExecutable = request.javaExecutable,
                argv = helperArgv,
                envp = listOf("PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"),
                fileActionsPlan = SubprocessFileActionsPlan("/", stdio.bindings, closeStrategy, HELPER_MIN_UNRESERVED_FD),
                landlock = landlock,
                bpfProgram = null,
                stdio = stdio,
                securityMode = SpawnSecurityMode.UnfilteredHost("SealedProcessSpawner"),
            )
        val helperPid = SubprocessLauncher.launchRawSpawn(inputs)
        val hostSocket = requireNotNull(stdio.parentProxyFd) { "Missing host SEQPACKET socket" }
        val stderrReadFd = requireNotNull(stdio.parentStderrFd) { "Missing helper stderr pipe" }
        val reaper =
            ResourceRetirement.runWithFailureRollback(
                action = { SubprocessReaper.attach(engine, poller, helperPid) },
                rollback = {
                    attempt { val _ = engine.process.kill(helperPid, NativeConstants.SIGKILL) }
                    attempt { ProcessHandle.of(helperPid.toLong()).ifPresent { it.destroyForcibly() } }
                    attempt { SubprocessLauncher.closeDescriptorsQuietly(engine, listOf(hostSocket, stderrReadFd)) }
                },
            )
        val stderrDrain =
            ResourceRetirement.runWithRollback(
                action = { BoundedHelperStderrDrain(engine, poller, stderrReadFd) },
                rollback = {
                    SubprocessLauncher.closeDescriptorsQuietly(engine, listOf(hostSocket, stderrReadFd))
                    reaper.destroyForcibly()
                },
            )
        return StartedSealedHelper(reaper = reaper, controlSocket = hostSocket, stderrDrain = stderrDrain)
    }

    fun verifyPrerequisites(
        engine: NativeEngine,
        landlockAbi: Int,
    ) {
        val caps = engine.subprocess.spawnCapabilities()
        if (!caps.hasAddChdirNp) {
            throw UnsupportedKernelFeatureException(
                "posix_spawn_file_actions_addchdir_np is required for SealedProcessSpawner",
            )
        }
        if (landlockAbi < MIN_LANDLOCK_ABI) {
            throw UnsupportedKernelFeatureException(
                "Landlock LSM ABI v$MIN_LANDLOCK_ABI+ is required for SealedProcessSpawner (current ABI v$landlockAbi)",
            )
        }
    }

    fun buildCloseStrategy(engine: NativeEngine): ChildCloseStrategy =
        if (engine.subprocess.spawnCapabilities().hasAddCloseFromNp) {
            ChildCloseStrategy.CloseFrom(HELPER_MIN_UNRESERVED_FD)
        } else {
            ChildCloseStrategy.CloseRangeUnshare(HELPER_MIN_UNRESERVED_FD)
        }

    fun buildJvmCommand(
        javaExecutable: Path,
        helperClasspath: List<Path>,
    ): List<String> =
        listOf(
            javaExecutable.toString(),
            "-Xint",
            "-XX:+UseSerialGC",
            "-Xms8m",
            "-Xmx32m",
            "-XX:ActiveProcessorCount=1",
            "-XX:+ExitOnOutOfMemoryError",
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-XX:-UsePerfData",
            "-XX:-UseContainerSupport",
            "--enable-native-access=ALL-UNNAMED",
            "-cp",
            helperClasspath.joinToString(File.pathSeparator),
            SEALED_SPAWNER_MAIN_CLASS,
        )

    fun prepareStdio(engine: NativeEngine): PreparedStdio {
        val (hostSock, helperSock) = SeqpacketSocket.createPair(engine)
        val childOwned = mutableListOf<OwnedAnyFd>()
        val bindings = mutableListOf<Dup2Binding>()
        var stderrReadFd: OwnedPipeFd? = null
        return ResourceRetirement.runWithRollback(
            action = {
                bindDevNull(engine, STDIN_FD, NativeConstants.O_RDONLY, childOwned, bindings)
                bindDevNull(engine, STDOUT_FD, NativeConstants.O_WRONLY, childOwned, bindings)
                stderrReadFd = bindStderrPipe(engine, childOwned, bindings)
                val normalizedHelperSock = normalizeChildStdioFd(engine, helperSock, FileDescriptorRole.UnixSocket, HELPER_MIN_UNRESERVED_FD)
                childOwned.add(normalizedHelperSock)
                bindings.add(Dup2Binding(normalizedHelperSock.value, HELPER_SOCKET_FD))
                PreparedStdio(
                    bindings = bindings,
                    childOwnedFds = childOwned,
                    parentStdinFd = null,
                    parentStdoutFd = null,
                    parentStderrFd = stderrReadFd,
                    parentProxyFd = hostSock,
                )
            },
            rollback = {
                val cleanupFds = listOfNotNull(hostSock, stderrReadFd) + childOwned
                SubprocessLauncher.closeDescriptorsQuietly(engine, cleanupFds)
                if (helperSock.isLiveForIo() && helperSock !in childOwned) {
                    SubprocessLauncher.closeDescriptorsQuietly(engine, listOf(helperSock))
                }
            },
        )
    }

    private fun bindDevNull(
        engine: NativeEngine,
        targetFd: Int,
        modeFlag: Int,
        childOwned: MutableList<OwnedAnyFd>,
        bindings: MutableList<Dup2Binding>,
    ) {
        val nullFd =
            NativeArena.ofConfined().use { arena ->
                engine.fileSystem
                    .open(arena.allocateFrom(DEV_NULL_PATH.toString()), OpenFlags(modeFlag or NativeConstants.O_CLOEXEC), 0)
                    .getFdOrThrow("open(/dev/null)", FileDescriptorRole.Generic)
            }
        val normalized = normalizeChildStdioFd(engine, nullFd, FileDescriptorRole.Generic, HELPER_MIN_UNRESERVED_FD)
        childOwned.add(normalized)
        bindings.add(Dup2Binding(normalized.value, targetFd))
    }

    private fun bindStderrPipe(
        engine: NativeEngine,
        childOwned: MutableList<OwnedAnyFd>,
        bindings: MutableList<Dup2Binding>,
    ): OwnedPipeFd {
        val (readEnd, writeEnd) =
            NativeArena.ofConfined().use { arena ->
                val pipeFds = arena.allocate(2L * Int.SIZE_BYTES, Int.SIZE_BYTES.toLong())
                engine.subprocess
                    .pipe2(pipeFds, NativeConstants.O_CLOEXEC)
                    .getFdPairOrThrow("pipe2(helper stderr)", FileDescriptorRole.Pipe)
            }
        return ResourceRetirement.runWithRollback(
            action = {
                configureNonBlockingPipeFd(engine, readEnd)
                val normalizedWrite = normalizeChildStdioFd(engine, writeEnd, FileDescriptorRole.Pipe, HELPER_MIN_UNRESERVED_FD)
                childOwned.add(normalizedWrite)
                bindings.add(Dup2Binding(normalizedWrite.value, STDERR_FD))
                readEnd
            },
            rollback = { SubprocessLauncher.closeDescriptorsQuietly(engine, listOf(readEnd, writeEnd)) },
        )
    }
}
