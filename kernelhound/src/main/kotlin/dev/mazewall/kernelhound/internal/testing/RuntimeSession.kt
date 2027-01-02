@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Serializes JVM shutdown-hook installation and permanent teardown under a strict leaf lock.
 * Once [markClosedAndUninstall] runs, subsequent [install] calls return `false` without registering.
 */
internal class SessionShutdownHookHandle(
    private val register: (Thread) -> Unit,
    private val unregister: (Thread) -> Unit,
) {
    private val lock = Any()
    private var activeHook: Thread? = null
    private var closed: Boolean = false

    fun install(hook: Thread): Boolean =
        synchronized(lock) {
            if (closed) return@synchronized false
            val previous = activeHook
            if (previous != null && previous !== hook) {
                unregister(previous)
                activeHook = null
            }
            register(hook)
            activeHook = hook
            true
        }

    fun markClosedAndUninstall() {
        synchronized(lock) {
            closed = true
            val hook = activeHook ?: return
            activeHook = null
            unregister(hook)
        }
    }

    fun uninstall(expected: Thread) {
        synchronized(lock) {
            if (activeHook === expected) {
                activeHook = null
                unregister(expected)
            }
        }
    }

    fun isInstalled(): Boolean = synchronized(lock) { activeHook != null }
}

internal class RuntimeSession(
    private val supervisor: LaunchedTestSupervisor,
    private val inspector: TestInspectorBridge,
    private val clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val shutdownHook: Thread,
    private val shutdownHookHandle: SessionShutdownHookHandle,
) {
    private val stopped = AtomicBoolean(false)

    val activeHandler: AtomicReference<InspectedNotifHandler?> get() = inspector.activeHandler
    val fdTable: FdDescriptorTable get() = inspector.fdTable

    fun isStopped(): Boolean = stopped.get() || inspector.isStopped()

    internal fun daemonPidOrNull(): Int? = supervisor.daemonPidOrNull()

    fun enqueueCommand(cmd: SupervisorCommand) {
        inspector.enqueueCommand(cmd)
    }

    fun setModeAndSync(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean,
    ) {
        inspector.enqueueCommand(SupervisorCommand.SetMode(ruleMask, forwardFutex, resetFutexCounts))
        val _ = queryFutexCounts(emptyList())
    }

    fun queryFutexCounts(tids: List<Int>): Map<Int, Long> {
        val reqId = sessionRequestIds.getAndIncrement()
        val future = inspector.submitFutexQuery(reqId, tids)
        return future.get(SESSION_COMMAND_SYNC_TIMEOUT_SEC, TimeUnit.SECONDS)
    }

    fun enterPassThroughAndStop() {
        if (!stopped.compareAndSet(false, true)) return
        var inspectorStopped = false
        val retirement = ResourceRetirement()
        retirement.attempt { shutdownHookHandle.uninstall(shutdownHook) }
        retirement.attempt { inspector.enqueueCommand(SupervisorCommand.EnterPassThrough) }
        retirement.attempt { inspectorStopped = inspector.stopAndJoin() }
        retirement.attempt {
            if (inspectorStopped && clientFd.isLiveForIo()) clientFd.close(LinuxNative.snapshot().fileSystem)
        }
        // Wait for daemon stdout/stderr EOF (closed on EnterPassThrough / disconnect) so mazewall-test-daemon-out exits.
        retirement.attempt { supervisor.awaitStdoutStopped() }
        retirement.attempt { supervisor.detachAfterPassThrough() }
        retirement.finish()
    }

    private companion object {
        private const val SESSION_COMMAND_SYNC_TIMEOUT_SEC = 10L
        private val sessionRequestIds = AtomicLong(1L)
    }
}

internal fun completePostTsyncStartup(
    native: dev.mazewall.platform.engine.NativeEngine,
    supervisor: LaunchedTestSupervisor,
    inspector: TestInspectorBridge,
    clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    lifecycleGate: RuntimeLifecycleGate,
    shutdownHookHandle: SessionShutdownHookHandle,
    onShutdown: () -> Unit,
    discoveredJimage: DiscoveredJimageFd? = null,
): RuntimeSession {
    val runtimeHook = Thread(onShutdown).apply { name = "mazewall-test-prof-runtime-shutdown" }
    val hookInstalled = shutdownHookHandle.install(runtimeHook)
    TestSupervisorLauncher.detachShutdownHook(supervisor.shutdownHook)
    if (!hookInstalled) {
        lifecycleGate.markShutdown(hadSession = true)
        retirePostTsyncResources(native, supervisor, inspector, clientFd)
        error("KernelHound.shutdown() was called while the supervisor session was starting.")
    }
    return ResourceRetirement.runWithRollback(
        action = {
            val session = RuntimeSession(supervisor, inspector, clientFd, runtimeHook, shutdownHookHandle)
            for (tid in LiveStackCorrelator.discoverJvmHousekeepingTids()) {
                session.enqueueCommand(SupervisorCommand.RegisterBypassTid(tid, enabled = true))
            }
            if (discoveredJimage != null && !JimageFdDiscovery.verifyUnchanged(native, discoveredJimage)) {
                session.enqueueCommand(SupervisorCommand.RevokeJimageFd)
            }
            inspector.beginLoop(clientFd)
            session
        },
        rollback = {
            lifecycleGate.markShutdown(hadSession = true)
            shutdownHookHandle.markClosedAndUninstall()
            retirePostTsyncResources(native, supervisor, inspector, clientFd)
        },
    )
}

internal fun retirePostTsyncResources(
    native: dev.mazewall.platform.engine.NativeEngine,
    supervisor: LaunchedTestSupervisor,
    inspector: TestInspectorBridge,
    clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
) {
    var stopped = false
    val retirement = ResourceRetirement()
    retirement.attempt { stopped = inspector.stopAndJoin() }
    retirement.attempt {
        if (stopped && clientFd.isLiveForIo()) clientFd.close(native.fileSystem)
    }
    retirement.attempt { supervisor.awaitStdoutStopped() }
    retirement.attempt { supervisor.detachAfterPassThrough() }
    retirement.attempt { LiveStackCorrelator.stopSamplerForShutdown() }
    retirement.finish()
    // Keep daemon alive via ParentPidfd after TSYNC install so listenerFd never closes (avoids ENOSYS).
}
