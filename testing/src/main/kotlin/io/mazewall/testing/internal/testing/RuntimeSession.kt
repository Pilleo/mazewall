@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal class SessionShutdownHookHandle(
    private val register: (Thread) -> Unit,
    private val unregister: (Thread) -> Unit,
) {
    private val hookRef = AtomicReference<Thread?>(null)

    fun install(hook: Thread) {
        val previous = hookRef.getAndSet(hook)
        if (previous != null && previous !== hook) {
            unregister(previous)
        }
        register(hook)
    }

    fun uninstall() {
        val hook = hookRef.getAndSet(null) ?: return
        unregister(hook)
    }

    fun uninstall(expected: Thread) {
        if (hookRef.compareAndSet(expected, null)) {
            unregister(expected)
        }
    }

    fun isInstalled(): Boolean = hookRef.get() != null
}

internal class RuntimeSession(
    private val supervisor: LaunchedTestSupervisor,
    private val inspector: TestInspectorBridge,
    private val clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val shutdownHook: Thread,
    private val shutdownHookHandle: SessionShutdownHookHandle,
) {
    val activeHandler: AtomicReference<InspectedNotifHandler?> get() = inspector.activeHandler
    val fdTable: FdDescriptorTable get() = inspector.fdTable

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
        shutdownHookHandle.uninstall(shutdownHook)
        inspector.enqueueCommand(SupervisorCommand.EnterPassThrough)
        val stopped = inspector.stopAndJoin()
        if (stopped && clientFd.isLiveForIo()) clientFd.close(LinuxNative.snapshot().fileSystem)
        // Keep daemon alive via ParentPidfd until JVM exits so TSYNC filter never sees ENOSYS.
        val _ = supervisor
    }

    private companion object {
        private const val SESSION_COMMAND_SYNC_TIMEOUT_SEC = 10L
        private val sessionRequestIds = AtomicLong(1L)
    }
}
