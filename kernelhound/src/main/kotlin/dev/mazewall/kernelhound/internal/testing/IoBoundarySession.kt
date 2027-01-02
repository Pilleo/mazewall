@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.IoBoundaryHandle
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ScopeHandle
import dev.mazewall.platform.fd.ResourceRetirement
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal class ScopeSnapshotState(
    val beforeFds: Set<DescriptorKey>,
    val beforeThreadIds: Set<Long>,
    val beforeNativeTasks: Map<NativeTaskKey, NativeTaskEntry>? = null,
) {
    fun finalizeAgainst(
        spec: IoBoundarySpec,
        classifierConfig: FdClassifierConfig,
        afterFds: Set<DescriptorKey>,
        inspectLeakedDescriptors: (Set<DescriptorKey>, FdClassifierConfig) -> Map<DescriptorKey, dev.mazewall.kernelhound.api.ObservedFdMetadata>,
        findLeakedThreads: (Set<Long>, Boolean, Regex?) -> List<LeakedThreadInfo>,
        afterNativeTasks: Map<NativeTaskKey, NativeTaskEntry>? = null,
    ): FinalizedScopeSnapshots {
        val leakedFds = if (spec.forbidFdLeaks) afterFds - beforeFds else emptySet()
        val leakedMeta =
            if (leakedFds.isNotEmpty()) {
                inspectLeakedDescriptors(leakedFds, classifierConfig)
            } else {
                emptyMap()
            }
        val leakedThreads =
            if (spec.forbidThreadLeaks) {
                findLeakedThreads(
                    beforeThreadIds,
                    spec.forbidNonDaemonThreadLeaksOnly,
                    spec.ignoredLeakedThreadNamePattern?.toRegex(),
                )
            } else {
                emptyList()
            }
        val leakedNativeTasks =
            NativeTaskSnapshot.findLeakedTasksOrEmpty(
                enabled = spec.forbidNativeThreadLeaks,
                before = beforeNativeTasks,
                after = afterNativeTasks,
            )
        return FinalizedScopeSnapshots(
            beforeFds = beforeFds,
            afterFds = afterFds,
            leakedFdMetadata = leakedMeta,
            leakedThreads = leakedThreads,
            leakedNativeTasks = leakedNativeTasks,
        )
    }

    internal companion object {
        fun captureBefore(
            forbidFdLeaks: Boolean,
            forbidThreadLeaks: Boolean,
            snapshotFds: () -> Set<DescriptorKey>,
            snapshotThreadIds: () -> Set<Long>,
            forbidNativeThreadLeaks: Boolean = false,
            snapshotNativeTasks: () -> Map<NativeTaskKey, NativeTaskEntry>? = { null },
        ): ScopeSnapshotState =
            ScopeSnapshotState(
                beforeFds = if (forbidFdLeaks) snapshotFds() else emptySet(),
                beforeThreadIds = if (forbidThreadLeaks) snapshotThreadIds() else emptySet(),
                beforeNativeTasks = if (forbidNativeThreadLeaks) snapshotNativeTasks() else null,
            )
    }
}

internal class FinalizedScopeSnapshots(
    val beforeFds: Set<DescriptorKey>,
    val afterFds: Set<DescriptorKey>,
    val leakedFdMetadata: Map<DescriptorKey, dev.mazewall.kernelhound.api.ObservedFdMetadata>,
    val leakedThreads: List<LeakedThreadInfo>,
    val leakedNativeTasks: List<NativeTaskEntry> = emptyList(),
)

internal class IoBoundarySessionHooks(
    val openScope: (ruleMask: Int, forwardFutex: Boolean, handler: InspectedNotifHandler) -> ActiveRuntimeScopeHandle,
    val snapshotFds: () -> Set<DescriptorKey>,
    val openLayer1Handle: (IoBoundarySpec) -> ScopeHandle?,
    val scanPreExistingIoUring: () -> List<dev.mazewall.kernelhound.api.KernelViolation>,
    val snapshotThreadIds: () -> Set<Long> = { emptySet() },
    val findLeakedThreads: (beforeIds: Set<Long>, nonDaemonOnly: Boolean, excludeRegex: Regex?) -> List<LeakedThreadInfo> = { _, _, _ -> emptyList() },
    val inspectLeakedDescriptors: (Set<DescriptorKey>, FdClassifierConfig) -> Map<DescriptorKey, dev.mazewall.kernelhound.api.ObservedFdMetadata> = { _, _ -> emptyMap() },
    val snapshotNativeTasks: (IoBoundarySpec) -> Map<NativeTaskKey, NativeTaskEntry>? = { null },
    val resilienceRecorder: ResilienceSuiteRecorder? = ResilienceSuiteRecorder.activeOrNull,
)

internal object IoBoundarySession {
    fun skippedHandle(): IoBoundaryHandle = SkippedIoBoundaryHandle

    fun begin(
        spec: IoBoundarySpec,
        hooks: IoBoundarySessionHooks = defaultHooks(),
    ): IoBoundaryHandle =
        ResourceRetirement.transaction {
            // SUPPRESSION-RATIONALE: [ownership-transfer] Ownership transfers to ActiveIoBoundaryHandle, or to the rollback cleanups bound immediately below if begin() fails.
            @Suppress("MissingUseCall")
            val scopeRegistration = ActiveTaskRegistry.openScope()
            val scopeId = scopeRegistration.scopeId
            bindCleanup { ActiveTaskRegistry.removeScope(scopeId) }
            bindCleanup { scopeRegistration.close() }
            var committed = false
            val evaluator =
                IoBoundaryEvaluator(
                    spec = spec,
                    isOwnerTaskActive = { ownerId ->
                        ActiveTaskRegistry.isLogicalThreadActiveInScope(scopeId, ownerId)
                    },
                    descendantInspector = IoBoundaryCompanionInspection.createDescendantInspectorIfNeeded(spec),
                    scopeId = scopeId,
                    resilienceRecorder = hooks.resilienceRecorder,
                )
            evaluator.resilienceRecorder?.recordScopeOpen(
                scopeId = scopeId,
                scopeName = spec.scopeName,
                forbidFdLeaks = spec.forbidFdLeaks,
                forbidThreadLeaks = spec.forbidThreadLeaks,
                forbidNativeThreadLeaks = spec.forbidNativeThreadLeaks,
            )
            bindCleanup {
                if (!committed) {
                    evaluator.resilienceRecorder?.recordScopeClose(scopeId, spec.scopeName)
                }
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
            if (!spec.allowIoUring) {
                evaluator.recordPreExistingIoUringViolations(hooks.scanPreExistingIoUring())
            }
            val layer1Handle = hooks.openLayer1Handle(spec)
            if (layer1Handle != null) {
                bindCleanup { InternalSnapshotGuard.guarded { layer1Handle.abort() } }
            }
            val snapshotState =
                ScopeSnapshotState.captureBefore(
                    forbidFdLeaks = spec.forbidFdLeaks,
                    forbidThreadLeaks = spec.forbidThreadLeaks,
                    snapshotFds = hooks.snapshotFds,
                    snapshotThreadIds = hooks.snapshotThreadIds,
                    forbidNativeThreadLeaks = spec.forbidNativeThreadLeaks,
                    snapshotNativeTasks = { hooks.snapshotNativeTasks(spec) },
                )
            val activeScope = hooks.openScope(TestProfilerRuntime.RULE_IO_BOUNDARY, false, handler)
            bindCleanup {
                if (!committed) {
                    activeScope.close(null, skipIpcIfStopped = true)
                }
            }
            timing.startNanos.set(System.nanoTime())
            // SUPPRESSION-RATIONALE: [ownership-transfer] Returned to caller, who owns retiring it via end() or abort().
            @Suppress("MissingUseCall")
            val handle =
                ActiveIoBoundaryHandle(
                    spec = spec,
                    classifierConfig = classifierConfig,
                    hooks = hooks,
                    scopeRegistration = scopeRegistration,
                    evaluator = evaluator,
                    layer1Handle = layer1Handle,
                    snapshotState = snapshotState,
                    activeScope = activeScope,
                    timing = timing,
                )
            committed = true
            handle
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
            snapshotFds = { TestProfilerRuntime.snapshotLiveDescriptors(ensureSession = true) },
            openLayer1Handle = { spec -> IoBoundaryEvaluator.openLayer1HandleIfNeeded(spec) },
            scanPreExistingIoUring = { ZeroCopySyscallInspector.scanPreExistingIoUringViolations() },
            snapshotThreadIds = { ThreadLeakSnapshot.captureThreadIds() },
            findLeakedThreads = { beforeIds, nonDaemonOnly, excludeRegex ->
                ThreadLeakSnapshot.findLeakedThreads(beforeIds, nonDaemonOnly, excludeRegex)
            },
            inspectLeakedDescriptors = { leaked, config ->
                TestProfilerRuntime.inspectLeakedDescriptors(leaked, config)
            },
            snapshotNativeTasks = { spec ->
                if (spec.forbidNativeThreadLeaks) {
                    NativeTaskSnapshot.capture(spec.onUnsupportedPlatform)
                } else {
                    null
                }
            },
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
    private val classifierConfig: FdClassifierConfig,
    private val hooks: IoBoundarySessionHooks,
    private val scopeRegistration: ScopeRegistration,
    private val evaluator: IoBoundaryEvaluator,
    private val layer1Handle: ScopeHandle?,
    private val snapshotState: ScopeSnapshotState,
    private val activeScope: ActiveRuntimeScopeHandle,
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
        activeScope.verifyTopOfStack()
        check(state.compareAndSet(HandleState.OPEN, HandleState.ENDED)) {
            "IoBoundaryHandle for scope '${spec.scopeName}' is no longer open (${state.get().label})."
        }
        finishEnd()
    }

    override fun abort() {
        if (state.get() != HandleState.OPEN) return
        activeScope.verifyTopOfStack()
        if (!state.compareAndSet(HandleState.OPEN, HandleState.ABORTED)) return
        timing.closeNanos.set(System.nanoTime())
        timing.afterClose.set(true)
        val retirement = ResourceRetirement()
        retirement.attempt { activeScope.close(null, skipIpcIfStopped = true) }
        if (layer1Handle != null) {
            retirement.attempt { InternalSnapshotGuard.guarded { layer1Handle.abort() } }
        }
        retirement.attempt { evaluator.resilienceRecorder?.recordScopeClose(scopeId, spec.scopeName) }
        retirement.attempt { scopeRegistration.close() }
        retirement.attempt { ActiveTaskRegistry.removeScope(scopeId) }
        retirement.finish()
    }

    private fun finishEnd() {
        timing.closeNanos.set(System.nanoTime())
        timing.afterClose.set(true)
        var closeAttempted = false
        ResourceRetirement.runWithCleanup(
            action = {
                if (spec.forbidOrphanedAsyncIo && !spec.orphanWindow.isZero) {
                    IoBoundarySession.awaitOrphanWindow(spec.orphanWindow.toMillis())
                }
                try {
                    activeScope.close(null)
                } finally {
                    closeAttempted = true
                }
                finalizeAndAssert()
            },
            cleanup = {
                if (!closeAttempted) {
                    attempt { activeScope.close(null) }
                }
                if (layer1Handle != null) {
                    attempt { InternalSnapshotGuard.guarded { layer1Handle.abort() } }
                }
                attempt { evaluator.resilienceRecorder?.recordScopeClose(scopeId, spec.scopeName) }
                attempt { scopeRegistration.close() }
                attempt { ActiveTaskRegistry.removeScope(scopeId) }
            },
        )
    }

    private fun finalizeAndAssert() {
        val afterFds = if (spec.forbidFdLeaks) hooks.snapshotFds() else emptySet()
        val afterNativeTasks =
            if (spec.forbidNativeThreadLeaks && snapshotState.beforeNativeTasks != null) {
                hooks.snapshotNativeTasks(spec)
            } else {
                null
            }
        val finalized =
            snapshotState.finalizeAgainst(
                spec = spec,
                classifierConfig = classifierConfig,
                afterFds = afterFds,
                inspectLeakedDescriptors = hooks.inspectLeakedDescriptors,
                findLeakedThreads = hooks.findLeakedThreads,
                afterNativeTasks = afterNativeTasks,
            )
        val tcpAccounting = IoBoundaryLayer1Bridge.finishTcpScope(layer1Handle, spec.dbPorts)
        evaluator.finalizeScope(
            tcpBytesDelta = tcpAccounting.bytesDelta,
            beforeDescriptors = finalized.beforeFds,
            afterDescriptors = finalized.afterFds,
            unmeasurableByteReasons = tcpAccounting.unmeasurableReasons,
            leakedFdMetadata = finalized.leakedFdMetadata,
            leakedThreads = finalized.leakedThreads,
            leakedNativeTasks = finalized.leakedNativeTasks,
        )
        val recorded = evaluator.violations()
        if (recorded.isNotEmpty()) {
            throw MazewallAssertionError(spec.scopeName, recorded)
        }
    }
}
