@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.testing.api.IoBoundaryHandle
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.MazewallAssertionError
import io.mazewall.testing.api.ScopeHandle
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal class IoBoundarySessionHooks(
    val openScope: (ruleMask: Int, forwardFutex: Boolean, handler: InspectedNotifHandler) -> ScopeToken,
    val closeScope: (token: ScopeToken, primaryFailure: Throwable?) -> Unit,
    val snapshotFds: () -> Set<DescriptorKey>,
    val openLayer1Handle: (IoBoundarySpec) -> ScopeHandle?,
    val scanPreExistingIoUring: () -> List<io.mazewall.testing.api.KernelViolation>,
    val verifyTopOfStack: (ScopeToken) -> Unit,
)

internal object IoBoundarySession {
    fun skippedHandle(): IoBoundaryHandle = SkippedIoBoundaryHandle

    fun begin(
        spec: IoBoundarySpec,
        hooks: IoBoundarySessionHooks = defaultHooks(),
    ): IoBoundaryHandle {
        val scopeRegistration = ActiveTaskRegistry.openScope()
        val scopeId = scopeRegistration.scopeId
        val evaluator =
            IoBoundaryEvaluator(spec) { ownerId ->
                ActiveTaskRegistry.isLogicalThreadActiveInScope(scopeId, ownerId)
            }
        val classifierConfig = FdClassifierConfig(spec.dbPorts, spec.dbUnixPrefixes)
        val timing = ScopeTiming()
        val handler =
            IoBoundaryEvaluator.createHandler(
                scopeId = scopeId,
                classifierConfig = classifierConfig,
                evaluator = evaluator,
                spec = spec,
                startNanos = timing.startNanos,
                afterClose = timing.afterClose,
                closeNanos = timing.closeNanos,
            )
        return ResourceRetirement.transaction {
            bindCleanup { ActiveTaskRegistry.removeScope(scopeId) }
            bindCleanup { scopeRegistration.close() }
            if (!spec.allowIoUring) {
                evaluator.recordPreExistingIoUringViolations(hooks.scanPreExistingIoUring())
            }
            val layer1Handle = hooks.openLayer1Handle(spec)
            if (layer1Handle != null) {
                bindCleanup { InternalSnapshotGuard.guarded { layer1Handle.abort() } }
            }
            val beforeFds = if (spec.forbidFdLeaks) hooks.snapshotFds() else emptySet()
            val token = hooks.openScope(TestProfilerRuntime.RULE_IO_BOUNDARY, false, handler)
            timing.startNanos.set(System.nanoTime())
            ActiveIoBoundaryHandle(
                spec = spec,
                hooks = hooks,
                scopeRegistration = scopeRegistration,
                evaluator = evaluator,
                layer1Handle = layer1Handle,
                beforeFds = beforeFds,
                token = token,
                timing = timing,
            )
        }
    }

    internal fun awaitOrphanWindow(millis: Long) {
        try {
            TimeUnit.MILLISECONDS.sleep(millis.coerceAtLeast(1L))
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun defaultHooks(): IoBoundarySessionHooks =
        IoBoundarySessionHooks(
            openScope = { ruleMask, forwardFutex, handler ->
                TestProfilerRuntime.openActiveHandler(
                    ruleMask = ruleMask,
                    forwardFutex = forwardFutex,
                    resetFutexCounts = false,
                    handler = handler,
                )
            },
            closeScope = { token, primaryFailure ->
                TestProfilerRuntime.closeActiveHandler(token, primaryFailure)
            },
            snapshotFds = { TestProfilerRuntime.snapshotLiveDescriptors(ensureSession = true) },
            openLayer1Handle = { spec -> IoBoundaryEvaluator.openLayer1HandleIfNeeded(spec) },
            scanPreExistingIoUring = { ZeroCopySyscallInspector.scanPreExistingIoUringViolations() },
            verifyTopOfStack = { token -> TestProfilerRuntime.verifyActiveScopeTop(token) },
        )
}

private object SkippedIoBoundaryHandle : IoBoundaryHandle {
    override val scopeId: Long = 0L
    override val isSkipped: Boolean = true

    override fun end() = Unit

    override fun abort() = Unit
}

private class ScopeTiming(
    val startNanos: AtomicLong = AtomicLong(0L),
    val closeNanos: AtomicLong = AtomicLong(0L),
    val afterClose: AtomicBoolean = AtomicBoolean(false),
)

private enum class HandleState(
    val label: String,
) {
    OPEN("open"),
    ENDED("ended"),
    ABORTED("aborted"),
}

private class ActiveIoBoundaryHandle(
    private val spec: IoBoundarySpec,
    private val hooks: IoBoundarySessionHooks,
    private val scopeRegistration: ScopeRegistration,
    private val evaluator: IoBoundaryEvaluator,
    private val layer1Handle: ScopeHandle?,
    private val beforeFds: Set<DescriptorKey>,
    private val token: ScopeToken,
    private val timing: ScopeTiming,
) : IoBoundaryHandle {
    private val state = AtomicReference(HandleState.OPEN)

    override val scopeId: Long = scopeRegistration.scopeId
    override val isSkipped: Boolean = false

    override fun end() {
        val currentState = state.get()
        check(currentState == HandleState.OPEN) {
            "IoBoundaryHandle for scope '${spec.scopeName}' has already been ${currentState.label}."
        }
        hooks.verifyTopOfStack(token)
        check(state.compareAndSet(HandleState.OPEN, HandleState.ENDED)) {
            "IoBoundaryHandle for scope '${spec.scopeName}' is no longer open (${state.get().label})."
        }
        finishEnd()
    }

    override fun abort() {
        if (state.get() != HandleState.OPEN) return
        hooks.verifyTopOfStack(token)
        if (!state.compareAndSet(HandleState.OPEN, HandleState.ABORTED)) return
        timing.closeNanos.set(System.nanoTime())
        timing.afterClose.set(true)
        val retirement = ResourceRetirement()
        retirement.attempt { hooks.closeScope(token, null) }
        if (layer1Handle != null) {
            retirement.attempt { InternalSnapshotGuard.guarded { layer1Handle.abort() } }
        }
        retirement.attempt { scopeRegistration.close() }
        retirement.attempt { ActiveTaskRegistry.removeScope(scopeId) }
        retirement.finish()
    }

    private fun finishEnd() {
        timing.closeNanos.set(System.nanoTime())
        timing.afterClose.set(true)
        var afterFds: Set<DescriptorKey> = emptySet()
        var tcpAccounting = TcpScopeAccounting(0L)
        var closeAttempted = false
        ResourceRetirement.runWithCleanup(
            action = {
                if (spec.forbidOrphanedAsyncIo && !spec.orphanWindow.isZero) {
                    IoBoundarySession.awaitOrphanWindow(spec.orphanWindow.toMillis())
                }
                try {
                    hooks.closeScope(token, null)
                } finally {
                    closeAttempted = true
                }
                if (spec.forbidFdLeaks) {
                    afterFds = hooks.snapshotFds()
                }
                tcpAccounting = IoBoundaryLayer1Bridge.finishTcpScope(layer1Handle, spec.dbPorts)
            },
            cleanup = {
                if (!closeAttempted) {
                    attempt { hooks.closeScope(token, null) }
                }
                if (layer1Handle != null) {
                    attempt { InternalSnapshotGuard.guarded { layer1Handle.abort() } }
                }
                attempt { scopeRegistration.close() }
                attempt { ActiveTaskRegistry.removeScope(scopeId) }
            },
        )
        evaluator.finalizeScope(
            tcpBytesDelta = tcpAccounting.bytesDelta,
            beforeDescriptors = beforeFds,
            afterDescriptors = afterFds,
            unmeasurableByteReasons = tcpAccounting.unmeasurableReasons,
        )
        val recorded = evaluator.violations()
        if (recorded.isNotEmpty()) {
            throw MazewallAssertionError(spec.scopeName, recorded)
        }
    }
}
