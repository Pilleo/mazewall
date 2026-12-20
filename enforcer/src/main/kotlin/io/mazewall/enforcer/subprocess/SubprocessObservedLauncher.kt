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
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.subprocess.SubprocessFileActionsPlan
import io.mazewall.platform.subprocess.SubprocessReaper
import io.mazewall.platform.subprocess.SubprocessSpawnHelper
import io.mazewall.platform.subprocess.SubprocessSpawnRequest
import io.mazewall.platform.syscall.Arch
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStatus
import io.mazewall.seccomp.PureJavaBpfEngine
import io.mazewall.seccomp.SubprocessSeccompComposer
import java.io.IOException
import java.io.InterruptedIOException
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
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
 * by the collector thread (after [claimForCollector]) or once by the spawn thread on abort.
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

private sealed interface ObservedSpawnOutcome {
    data class Started(
        val pid: Int,
        val spawnerTid: Tid,
    ) : ObservedSpawnOutcome

    data class Failed(
        val failure: Throwable,
    ) : ObservedSpawnOutcome
}

private sealed interface ObservedHandoffState {
    data object Pending : ObservedHandoffState

    data object CallerAbandoned : ObservedHandoffState

    data class Completed(
        val outcome: ObservedSpawnOutcome,
    ) : ObservedHandoffState

    data object Consumed : ObservedHandoffState
}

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
        check(
            listOf<Any>(
                PureJavaBpfEngine,
                UserNotifValidation,
                NativeDescriptorReceipt::class.java,
                FdEpoch,
                FdLifecycle::class.java,
                FileDescriptorRole.SeccompNotif,
                ListenerFdSlot::class.java,
                Pair::class.java,
                IOException::class.java,
                InterruptedIOException::class.java,
                CountDownLatch::class.java,
                AtomicReference::class.java,
                ListenerHandoffState.Waiting,
                ListenerHandoffState.Delivered::class.java,
                ListenerHandoffState.Claimed,
                ListenerHandoffState.Aborted,
                ObservedSpawnOutcome.Started::class.java,
                ObservedSpawnOutcome.Failed::class.java,
                ObservedHandoffState.Pending,
                ObservedHandoffState.CallerAbandoned,
                ObservedHandoffState.Completed::class.java,
                ObservedHandoffState.Consumed,
                LinuxNative.SyscallResult.Success::class.java,
                LinuxNative.SyscallResult.Error::class.java,
            ).isNotEmpty(),
        )
    }

    @Throws(IOException::class)
    public fun startWithUserNotif(
        spec: ProcessSandboxSpec,
        filterProgram: BpfProgram<BpfStatus.Verified>,
        listenerSlot: ListenerFdSlot,
        engine: NativeEngine = LinuxNative.snapshot(),
        pollerProvider: () -> SubprocessEpollPoller = { SubprocessLauncher.sharedPoller },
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
        val future = CompletableFuture<ObservedSpawnOutcome>()
        val handoff = AtomicReference<ObservedHandoffState>(ObservedHandoffState.Pending)
        val spawnId = spawnCounter.incrementAndGet()

        val spawnerThread =
            Thread
                .ofPlatform()
                .name("mazewall-profile-spawn-$spawnId")
                .daemon(true)
                .uncaughtExceptionHandler { _, error ->
                    inputs.poller.enqueueUnrestrictedTask { future.completeExceptionally(error) }
                }.start {
                    var outcome: ObservedSpawnOutcome? = null
                    try {
                        outcome = executeSpawn(inputs, handoff)
                    } catch (failure: IOException) {
                        outcome = ObservedSpawnOutcome.Failed(failure)
                    } catch (failure: ContainmentChildLaunch.Refused) {
                        outcome = ObservedSpawnOutcome.Failed(failure)
                    } catch (failure: UnsupportedKernelFeatureException) {
                        outcome = ObservedSpawnOutcome.Failed(failure)
                    } catch (failure: IllegalStateException) {
                        outcome = ObservedSpawnOutcome.Failed(failure)
                    } catch (failure: IllegalArgumentException) {
                        outcome = ObservedSpawnOutcome.Failed(failure)
                    } catch (failure: UnsupportedOperationException) {
                        outcome = ObservedSpawnOutcome.Failed(failure)
                    } finally {
                        completeHandoff(inputs, future, handoff, outcome)
                    }
                }

        val outcome = awaitOutcome(inputs, future, handoff)
        SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.childOwnedFds)
        return when (outcome) {
            is ObservedSpawnOutcome.Failed -> {
                SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.parentOwnedFds())
                SubprocessLauncher.rethrowSpawnFailure(outcome.failure)
            }
            is ObservedSpawnOutcome.Started -> {
                val process = SubprocessLauncher.wrapSpawnedProcess(inputs.engine, inputs.poller, inputs.stdio, outcome.pid)
                ObservedSubprocessLaunch(process = process, spawnerTid = outcome.spawnerTid, spawnerThread = spawnerThread)
            }
        }
    }

    private fun executeSpawn(
        inputs: ObservedSpawnInputs,
        handoff: AtomicReference<ObservedHandoffState>,
    ): ObservedSpawnOutcome =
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
                            if (handoff.get() === ObservedHandoffState.CallerAbandoned) {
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
                ObservedSpawnOutcome.Started(pid = pid, spawnerTid = spawnerTid)
            }
        } finally {
            inputs.listenerSlot.abortAndCloseIfUnclaimed(inputs.engine)
        }

    private fun awaitOutcome(
        inputs: ObservedSpawnInputs,
        future: CompletableFuture<ObservedSpawnOutcome>,
        handoff: AtomicReference<ObservedHandoffState>,
    ): ObservedSpawnOutcome =
        try {
            future.get()
        } catch (interrupted: InterruptedException) {
            handleCallerInterruption(inputs, handoff, interrupted)
        } catch (execution: ExecutionException) {
            SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.allOwnedFds())
            throw IOException("Observed subprocess launcher failed: ${execution.message ?: execution.javaClass.simpleName}", execution)
        }

    private fun completeHandoff(
        inputs: ObservedSpawnInputs,
        future: CompletableFuture<ObservedSpawnOutcome>,
        handoff: AtomicReference<ObservedHandoffState>,
        outcome: ObservedSpawnOutcome?,
    ) {
        if (outcome != null) {
            deliverOutcome(inputs, future, handoff, outcome)
            return
        }
        if (handoff.compareAndSet(ObservedHandoffState.CallerAbandoned, ObservedHandoffState.Consumed)) {
            inputs.poller.enqueueUnrestrictedTask { cleanupAbandonedSpawn(inputs, outcome = null) }
        }
    }

    private fun deliverOutcome(
        inputs: ObservedSpawnInputs,
        future: CompletableFuture<ObservedSpawnOutcome>,
        handoff: AtomicReference<ObservedHandoffState>,
        outcome: ObservedSpawnOutcome,
    ) {
        var settled = false
        while (!settled) {
            when (handoff.get()) {
                ObservedHandoffState.Pending ->
                    if (handoff.compareAndSet(ObservedHandoffState.Pending, ObservedHandoffState.Completed(outcome))) {
                        inputs.poller.enqueueUnrestrictedTask { future.complete(outcome) }
                        settled = true
                    }
                ObservedHandoffState.CallerAbandoned ->
                    if (handoff.compareAndSet(ObservedHandoffState.CallerAbandoned, ObservedHandoffState.Consumed)) {
                        inputs.poller.enqueueUnrestrictedTask {
                            try {
                                cleanupAbandonedSpawn(inputs, outcome)
                            } finally {
                                future.complete(outcome)
                            }
                        }
                        settled = true
                    }
                is ObservedHandoffState.Completed, ObservedHandoffState.Consumed -> settled = true
            }
        }
    }

    private fun handleCallerInterruption(
        inputs: ObservedSpawnInputs,
        handoff: AtomicReference<ObservedHandoffState>,
        interrupted: InterruptedException,
    ): Nothing {
        Thread.currentThread().interrupt()
        var settled = false
        while (!settled) {
            when (val current: ObservedHandoffState = handoff.get()) {
                ObservedHandoffState.Pending ->
                    settled = handoff.compareAndSet(ObservedHandoffState.Pending, ObservedHandoffState.CallerAbandoned)
                is ObservedHandoffState.Completed ->
                    if (handoff.compareAndSet(current, ObservedHandoffState.Consumed)) {
                        cleanupAbandonedSpawn(inputs, current.outcome)
                        settled = true
                    }
                ObservedHandoffState.CallerAbandoned, ObservedHandoffState.Consumed -> settled = true
            }
        }
        val ioInterrupted = InterruptedIOException("Interrupted waiting for observed subprocess spawn")
        ioInterrupted.initCause(interrupted)
        throw ioInterrupted
    }

    private fun cleanupAbandonedSpawn(
        inputs: ObservedSpawnInputs,
        outcome: ObservedSpawnOutcome?,
    ) {
        val actions = mutableListOf<() -> Unit>({ SubprocessLauncher.closeDescriptorsQuietly(inputs.engine, inputs.stdio.allOwnedFds()) })
        if (outcome is ObservedSpawnOutcome.Started) {
            actions.add {
                val reaper = SubprocessReaper.attach(inputs.engine, inputs.poller, outcome.pid)
                reaper.destroyForcibly()
            }
        }
        SubprocessLauncher.runAllCleanups(actions)
    }
}
