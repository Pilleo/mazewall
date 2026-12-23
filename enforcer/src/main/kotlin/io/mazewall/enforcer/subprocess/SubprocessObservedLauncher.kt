@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.api.SandboxedProcess
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeSyscallException
import io.mazewall.platform.fd.FdEpoch
import io.mazewall.platform.fd.FdLifecycle
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeDescriptorReceipt
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.UserNotifValidation
import io.mazewall.platform.subprocess.ChildCloseStrategy
import io.mazewall.platform.subprocess.ExtraChildCloseSink
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.subprocess.SubprocessFileActionsPlan
import io.mazewall.platform.subprocess.SubprocessReaper
import io.mazewall.platform.subprocess.SubprocessSpawnHelper
import io.mazewall.platform.subprocess.SubprocessSpawnRequest
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.ErrnoMapping
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStatus
import io.mazewall.seccomp.PureJavaBpfEngine
import io.mazewall.seccomp.SubprocessSeccompComposer
import java.io.IOException
import java.io.InterruptedIOException
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal typealias OwnedNotifFd = FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>

internal sealed interface ListenerHandoffState {
    data object Waiting : ListenerHandoffState

    data class Delivered(
        val notifFd: OwnedNotifFd,
        val spawnerTid: Tid,
    ) : ListenerHandoffState

    data object Claimed : ListenerHandoffState

    data object Aborted : ListenerHandoffState
}

/**
 * Single-owner transfer slot for a freshly installed seccomp `USER_NOTIF` listener FD.
 *
 * Enforces an exhaustive state machine so every delivered listener FD is closed either once
 * by the collector thread (after `claimForCollector`) or once by the spawn thread on abort.
 */
@io.mazewall.platform.lifecycle.MazewallInternal
public class ListenerFdSlot
    @io.mazewall.platform.lifecycle.MazewallInternal
    public constructor() {
    private val state = AtomicReference<ListenerHandoffState>(ListenerHandoffState.Waiting)
    private val deliveredOrAborted = CountDownLatch(1)
    private val collectorReady = CountDownLatch(1)

    internal fun deliver(
        notifFd: OwnedNotifFd,
        spawnerTid: Tid,
    ) {
        check(state.compareAndSet(ListenerHandoffState.Waiting, ListenerHandoffState.Delivered(notifFd, spawnerTid))) {
            "Listener FD slot already delivered or aborted: ${state.get()}"
        }
        deliveredOrAborted.countDown()
    }

    public fun awaitAndClaim(): Pair<OwnedNotifFd, Tid>? {
        deliveredOrAborted.await()
        while (true) {
            when (val current: ListenerHandoffState = state.get()) {
                is ListenerHandoffState.Delivered ->
                    if (state.compareAndSet(current, ListenerHandoffState.Claimed)) {
                        return current.notifFd to current.spawnerTid
                    }
                ListenerHandoffState.Aborted -> return null
                ListenerHandoffState.Claimed ->
                    error("Seccomp listener FD was already claimed")
                ListenerHandoffState.Waiting ->
                    error("Seccomp listener FD has not been delivered yet")
            }
        }
    }

    public fun signalCollectorReady() {
        collectorReady.countDown()
    }

    internal fun awaitCollectorReady() {
        collectorReady.await()
    }

    internal fun isClaimed(): Boolean = state.get() === ListenerHandoffState.Claimed

    @io.mazewall.platform.lifecycle.MazewallInternal
    public fun abortAndCloseIfUnclaimed(engine: NativeEngine) {
        try {
            retireUnclaimedLoop(engine)
        } finally {
            deliveredOrAborted.countDown()
        }
    }

    private fun retireUnclaimedLoop(engine: NativeEngine) {
        var done = false
        while (!done) {
            when (val current: ListenerHandoffState = state.get()) {
                ListenerHandoffState.Waiting ->
                    done = state.compareAndSet(ListenerHandoffState.Waiting, ListenerHandoffState.Aborted)
                is ListenerHandoffState.Delivered ->
                    if (state.compareAndSet(current, ListenerHandoffState.Aborted)) {
                        closeNotifIfLive(engine, current.notifFd)
                        done = true
                    }
                ListenerHandoffState.Claimed, ListenerHandoffState.Aborted -> done = true
            }
        }
    }

    private fun closeNotifIfLive(
        engine: NativeEngine,
        notifFd: OwnedNotifFd,
    ) {
        if (notifFd.isLiveForIo()) {
            notifFd.close(engine.fileSystem)
        }
    }
}

@io.mazewall.platform.lifecycle.MazewallInternal
public data class ObservedSubprocessLaunch(
    val process: SandboxedProcess,
    val spawnerTid: Tid,
    val spawnerThread: Thread,
)

private data class StartedObservedSpawn(
    val pid: Int,
    val spawnerTid: Tid,
)

private data class ObservedSpawnInputs(
    val engine: NativeEngine,
    val poller: SubprocessEpollPoller,
    val arch: Arch,
    val resolvedExecutable: Path,
    val argv: List<String>,
    val envp: List<String>,
    val fileActionsPlan: SubprocessFileActionsPlan,
    val bpfProgram: BpfProgram<BpfStatus.Verified>,
    val stdio: PreparedStdio,
    val listenerSlot: ListenerFdSlot,
)

/**
 * Ephemeral-platform-thread observed subprocess launcher for `:profiler`'s `SUBPROCESS_USER_NOTIF`.
 *
 * Installs only `PR_SET_NO_NEW_PRIVS` + the `SECCOMP_FILTER_FLAG_NEW_LISTENER` BPF filter (never Landlock)
 * on a dedicated platform thread immediately prior to `posix_spawn`.
 */
@OptIn(MazewallExperimental::class)
@io.mazewall.platform.lifecycle.MazewallInternal
public object SubprocessObservedLauncher {
    private val spawnCounter = AtomicLong(0L)

    init {
        preloadPostSeccompClasses()
    }

    private fun preloadPostSeccompClasses() {
        val names =
            listOf(
                PureJavaBpfEngine::class.java.name,
                UserNotifValidation::class.java.name,
                NativeDescriptorReceipt::class.java.name,
                NativeDescriptorReceipt.Companion::class.java.name,
                ResourceRetirement::class.java.name,
                ResourceRetirement.Companion::class.java.name,
                io.mazewall.platform.fd.RollbackScope::class.java.name,
                io.mazewall.platform.fd.CleanupFailures::class.java.name,
                FileDescriptor::class.java.name,
                "io.mazewall.platform.fd.FileDescriptorKt",
                FdOwnership.Owned::class.java.name,
                FdState.Open::class.java.name,
                FdEpoch::class.java.name,
                FdLifecycle::class.java.name,
                FileDescriptorRole.SeccompNotif::class.java.name,
                ExtraChildCloseSink::class.java.name,
                ChildCloseStrategy.CloseRangeUnshare::class.java.name,
                ChildCloseStrategy.ExplicitCloses::class.java.name,
                ErrnoMapping::class.java.name,
                NativeSyscallException::class.java.name,
                ListenerFdSlot::class.java.name,
                Pair::class.java.name,
                IOException::class.java.name,
                InterruptedIOException::class.java.name,
                CountDownLatch::class.java.name,
                AtomicReference::class.java.name,
                ListenerHandoffState.Waiting::class.java.name,
                ListenerHandoffState.Delivered::class.java.name,
                ListenerHandoffState.Claimed::class.java.name,
                ListenerHandoffState.Aborted::class.java.name,
                EphemeralSpawnHandoff::class.java.name,
                StartedObservedSpawn::class.java.name,
                LinuxNative.SyscallResult.Success::class.java.name,
                LinuxNative.SyscallResult.Error::class.java.name,
            )
        for (name in names) {
            Class.forName(name)
        }
    }

    @Throws(IOException::class)
    public fun startWithUserNotif(
        spec: ProcessSandboxSpec,
        filterProgram: BpfProgram<BpfStatus.Verified>,
        listenerSlot: ListenerFdSlot,
        engine: NativeEngine = LinuxNative.snapshot(),
        pollerProvider: () -> SubprocessEpollPoller = { SubprocessEpollPoller.shared() },
        isLinux: Boolean = Platform.isLinux,
        arch: Arch = Arch.current(),
        procFdDir: Path = Path.of("/proc/self/fd"),
    ): ObservedSubprocessLaunch {
        var launched = false
        try {
            if (!isLinux) {
                throw UnsupportedPlatformException("MazewallProfiler.profileProcess requires Linux.")
            }
            require(spec.networkPolicy !is ProcessNetworkPolicy.PreConnectedProxy.SocketPair) {
                "MazewallProfiler.profileProcess does not support ProcessNetworkPolicy.PreConnectedProxy.SocketPair " +
                    "(no host caller is active to service the socketpair during profiling); use PreConnectedProxy.UnixSocket instead."
            }
            ContainmentChildLaunch.requireUnfiltered("MazewallProfiler.profileProcess")

            val useExplicitCloseFallback = SubprocessLauncher.verifySpawnCapabilities(engine, spec.degradedPolicy)
            val resolvedWorkingDir = SubprocessLauncher.resolveWorkingDirectory(spec.workingDir)
            val resolvedExecutable = Path.of(spec.command.first()).toRealPath()
            val minUnreservedFd = minUnreservedFdFor(spec.networkPolicy)
            val stdio = SubprocessLauncher.prepareStdio(spec, engine, minUnreservedFd)
            val closeStrategy = SubprocessLauncher.buildCloseStrategy(engine, useExplicitCloseFallback, stdio, procFdDir, minUnreservedFd)
            val inputs =
                ObservedSpawnInputs(
                    engine = engine,
                    poller = pollerProvider(),
                    arch = arch,
                    resolvedExecutable = resolvedExecutable,
                    argv = listOf(resolvedExecutable.toString()) + spec.command.drop(1),
                    envp = spec.environment.entries.map { (key, value) -> "$key=$value" },
                    fileActionsPlan = SubprocessFileActionsPlan(resolvedWorkingDir.toString(), stdio.bindings, closeStrategy, minUnreservedFd),
                    bpfProgram = filterProgram,
                    stdio = stdio,
                    listenerSlot = listenerSlot,
                )
            val result = launchAndAwait(inputs)
            launched = true
            return result
        } finally {
            if (!launched) {
                listenerSlot.abortAndCloseIfUnclaimed(engine)
            }
        }
    }

    private fun launchAndAwait(inputs: ObservedSpawnInputs): ObservedSubprocessLaunch {
        val spawnId = spawnCounter.incrementAndGet()
        val result =
            EphemeralSpawnHandoff.runAndAwait(
                threadName = "mazewall-profile-spawn-$spawnId",
                poller = inputs.poller,
                interruptMessage = "Interrupted waiting for observed subprocess spawn",
                executionFailurePrefix = "Observed subprocess launcher failed",
                execute = { isAbandoned -> executeSpawn(inputs, isAbandoned) },
                onExecutionFailureCleanup = { SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.allOwnedFds()) },
                cleanupAbandoned = { outcome -> cleanupAbandonedSpawn(inputs, outcome) },
            )
        SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.childOwnedFds)
        return when (val outcome = result.outcome) {
            is SpawnOutcome.Failed -> {
                SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.parentOwnedFds())
                SubprocessLauncher.rethrowSpawnFailure(outcome.failure)
            }
            is SpawnOutcome.Completed -> {
                val started = outcome.value
                val process = SubprocessLauncher.wrapSpawnedProcess(inputs.engine, inputs.poller, inputs.stdio, started.pid)
                ObservedSubprocessLaunch(process = process, spawnerTid = started.spawnerTid, spawnerThread = result.spawnerThread)
            }
        }
    }

    private fun executeSpawn(
        inputs: ObservedSpawnInputs,
        isAbandoned: () -> Boolean,
    ): StartedObservedSpawn =
        try {
            ContainmentStateRegistry.withProcessReadLock {
                ContainmentChildLaunch.requireUnfiltered("MazewallProfiler.profileProcess")
                val spawnerTid = inputs.engine.process.gettid()
                val request =
                    SubprocessSpawnRequest(
                        engine = inputs.engine,
                        executablePath = inputs.resolvedExecutable.toString(),
                        argvStrings = inputs.argv,
                        envpStrings = inputs.envp,
                        fileActionsPlan = inputs.fileActionsPlan,
                    )
                var pid = -1
                SubprocessSeccompComposer.withPreparedProgram(inputs.bpfProgram, inputs.engine) { sockFprog ->
                    pid =
                        SubprocessSpawnHelper.spawnWithCloseSink(request) { extraClose ->
                            if (isAbandoned()) {
                                throw InterruptedIOException("Caller abandoned observed subprocess launch")
                            }
                            PureJavaBpfEngine.lockNoNewPrivileges(inputs.engine)
                            val notifFd = UserNotifValidation.installUserNotifFilter(inputs.engine, inputs.arch, sockFprog)
                            extraClose.addExtraClose(notifFd.value)
                            inputs.listenerSlot.deliver(notifFd, spawnerTid)
                            inputs.listenerSlot.awaitCollectorReady()
                            if (!inputs.listenerSlot.isClaimed()) {
                                throw IOException("USER_NOTIF collector aborted before claiming listener FD")
                            }
                        }
                }
                StartedObservedSpawn(pid = pid, spawnerTid = spawnerTid)
            }
        } finally {
            inputs.listenerSlot.abortAndCloseIfUnclaimed(inputs.engine)
        }

    private fun cleanupAbandonedSpawn(
        inputs: ObservedSpawnInputs,
        outcome: SpawnOutcome<StartedObservedSpawn>?,
    ) {
        val actions = mutableListOf<() -> Unit>({ SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.allOwnedFds()) })
        if (outcome is SpawnOutcome.Completed) {
            actions.add {
                val reaper = SubprocessReaper.attach(inputs.engine, inputs.poller, outcome.value.pid)
                reaper.destroyForcibly()
            }
        }
        SubprocessLauncher.runAllCleanups(actions)
    }
}
