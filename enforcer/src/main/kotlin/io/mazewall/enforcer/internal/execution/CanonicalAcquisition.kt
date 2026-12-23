package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import io.mazewall.enforcer.api.execution.RuntimeAcquisitionPendingException
import io.mazewall.enforcer.api.execution.RuntimeAcquisitionUnknownException
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapAssociation
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import io.mazewall.platform.fd.FailureBoundary
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

internal sealed interface CanonicalActivity {
    data object Idle : CanonicalActivity

    data object SetupInFlight : CanonicalActivity

    data object RetirementInFlight : CanonicalActivity
}

internal class CanonicalAcquisition(
    internal val checkedRequest: CheckedBootstrapRequest? = null,
) {
    internal data class CanonicalLifecycle(
        val state: CanonicalAcquisitionState = CanonicalAcquisitionState.New,
        val activity: CanonicalActivity = CanonicalActivity.Idle,
        val physicalComplete: Boolean = false,
        val closeBudget: Duration? = null,
    ) {
        val setupInFlight: Boolean get() = activity === CanonicalActivity.SetupInFlight
        val retirementInFlight: Boolean get() = activity === CanonicalActivity.RetirementInFlight
    }

    internal var originalAssociation: CheckedBootstrapAssociation? = null
    internal var helper: CanonicalHelperLifecycle = CanonicalHelperLifecycle.None
        private set

    internal val helperManager: SupervisorDaemonManager?
        get() = helper.managerOrNull

    internal val helperStarted: Boolean
        get() = helper.isRunning

    internal val startedHelperContext: SupervisorContext?
        get() = helper.contextOrNull

    private fun startHelper(manager: SupervisorDaemonManager): SupervisorContext {
        synchronized(gate) {
            val current = lifecycle.state
            check(
                current is CanonicalAcquisitionState.Starting &&
                    current.startActor === Thread.currentThread() &&
                    helper === CanonicalHelperLifecycle.None,
            )
            helper = CanonicalHelperLifecycle.Starting(manager)
        }
        return FailureBoundary.runCatchingAll(
            action = {
                manager.prepareConfinedReadBootstrap().also { context ->
                    synchronized(gate) {
                        check(helper is CanonicalHelperLifecycle.Starting)
                        helper = CanonicalHelperLifecycle.Running(manager, context)
                    }
                }
            },
            onFailure = { failure ->
                recordCanonicalCleanupFailure(this, failure)
                if (failure is InterruptedException) Thread.currentThread().interrupt()
                throw failure
            },
        )
    }

    internal val gate = Any()
    internal val canonicalPermit = RuntimeOperationsPermit()
    internal val taskReturned = CountDownLatch(1)

    @Volatile internal var original: ManagedRuntime? = null
    internal var lifecycle: CanonicalLifecycle = CanonicalLifecycle()
    internal var dispatch: CanonicalDispatchState = CanonicalDispatchState()
    internal val failures: CanonicalFailureLedger = CanonicalFailureLedger()
    internal var helperProcessLauncherForTest: ProcessLauncher = RealProcessLauncher

    internal fun startHelperForBootstrap(manager: SupervisorDaemonManager): SupervisorContext = startHelper(manager)

    internal fun publishRetirementOutcome(
        report: DrainReport,
        terminated: Boolean,
    ) = publishRetirement(report, terminated)

    internal fun retireStartedHelperNow() = retireStartedHelper()

    internal fun overrideStartedHelperContextForTest(context: SupervisorContext) {
        synchronized(gate) {
            val current = checkNotNull(helper as? CanonicalHelperLifecycle.Running) {
                "Expected running helper before overriding context"
            }
            helper = CanonicalHelperLifecycle.Running(current.manager, context)
        }
    }

    internal fun markReturnedAndFinishedForTest() {
        synchronized(gate) {
            dispatch = dispatch.markEntered().markFinished().markReturned()
        }
    }

    fun permitsBootstrap(candidatePermit: RuntimeOperationsPermit): Boolean =
        synchronized(gate) {
            val current = lifecycle.state
            candidatePermit === canonicalPermit &&
                current is CanonicalAcquisitionState.Starting &&
                current.startActor === Thread.currentThread() &&
                original == null
        }

    fun captureEnvironment(candidatePermit: RuntimeOperationsPermit): InstallationEnvironment = captureCanonicalEnvironment(this, candidatePermit, ::startHelper)

    fun requireHelperContext(
        association: CheckedBootstrapAssociation,
        context: SupervisorContext,
    ) {
        val currentHelper = helper
        val currentState = lifecycle.state
        check(Thread.holdsLock(gate) && currentState is CanonicalAcquisitionState.Starting && currentState.startActor === Thread.currentThread() && original == null)
        check(originalAssociation === association && currentHelper is CanonicalHelperLifecycle.Running && currentHelper.context === context)
    }

    fun checkedAssociation(candidatePermit: RuntimeOperationsPermit): CheckedBootstrapAssociation? =
        if (checkedRequest == null) {
            null
        } else {
            synchronized(gate) {
                check(permitsBootstrap(candidatePermit))
                originalAssociation
            }
        }

    fun matchesRuntime(candidate: ManagedRuntime): Boolean = original === candidate

    fun entered(candidate: ManagedRuntime): Boolean {
        check(candidate === original && candidate.canonicalOps.isCanonicalManager(canonicalPermit, this))
        return enterCanonicalDispatch(this) { candidate.canonicalOps.reserveCanonicalDispatch(canonicalPermit, this) }
    }

    fun finished(
        candidate: ManagedRuntime,
        failure: Throwable?,
    ) {
        check(candidate === original && candidate.canonicalOps.isCanonicalManager(canonicalPermit, this))
        finishCanonicalDispatch(this, failure)
    }

    fun discarded(
        candidate: ManagedRuntime,
        task: Runnable,
    ) {
        check(candidate === original && candidate.canonicalOps.matchesDiscardedCanonical(canonicalPermit, this, task))
        synchronized(gate) {
            check(!dispatch.entered)
            dispatch = dispatch.markNeverStarted()
        }
    }

    fun returned(candidate: ManagedRuntime) {
        check(candidate === original && candidate.canonicalOps.isCanonicalManager(canonicalPermit, this))
        synchronized(gate) { dispatch = dispatch.markReturned() }
        taskReturned.countDown()
    }

    private fun mergeHistory() {
        val selected = failures.primary ?: return
        FailureBoundary
            .captureThrowable {
            val merged = failures.mergePrimaryWithFailures(selected)
            synchronized(gate) { failures.updatePrimaryIfSame(selected, merged) }
        }?.let { failure -> recordCanonicalMetadataFailure(this, failure) }
    }

    fun start(
        preparationTimeout: Duration,
        closeTimeout: Duration,
    ): ManagedRuntime {
        beginCanonicalStart(this, preparationTimeout, closeTimeout)
        var createdRuntime: ManagedRuntime? = null
        val bootstrapFailure = FailureBoundary.captureThrowable {
            val rt = ManagedRuntime.openCanonical(this, canonicalPermit, preparationTimeout, closeTimeout)
            createdRuntime = rt
            original = rt
            rt.canonicalOps.claimCanonicalOwner(canonicalPermit, this)
            if (synchronized(gate) { lifecycle.state is CanonicalAcquisitionState.Starting }) {
                rt.canonicalOps.canonicalSubmit(canonicalPermit, this)
            } else {
                synchronized(gate) { dispatch = dispatch.markNeverStarted() }
            }
        }
        if (bootstrapFailure != null) {
            failCanonicalBootstrap(this, bootstrapFailure)
            throw bootstrapFailure
        }
        val runtime = checkNotNull(createdRuntime)
        completeCanonicalStart(this, preparationTimeout, { runtime.canonicalOps.canonicalCancel(canonicalPermit, this) }) {
            runtime.canonicalOps.canonicalActivate(canonicalPermit, this)
        }
        return runtime
    }

    fun status(): ManagedRuntimeAcquisitionStatus = synchronized(gate) { snapshotCanonicalStatus(this) }

    private fun publishRetirement(
        report: DrainReport,
        terminated: Boolean,
    ) = publishCanonicalRetirementState(this, report, terminated)

    fun retire(timeout: Duration): ManagedRuntimeAcquisitionStatus {
        requirePositiveTimeout(timeout)
        val (runtime, immediate) = retireCanonicalHistoryOnly(
            this,
            { rt, ctx -> rt.canonicalOps.canonicalTransferredHelperRetired(canonicalPermit, this, ctx) },
            ::retireStartedHelper,
        )?.let { null to it } ?: claimCanonicalRetirement(this)
        immediate?.let { return it }
        try {
            if (runtime == null) {
                retireUnstartedCanonical(this, ::retireStartedHelper)
            } else {
                val report = FailureBoundary.runCatchingAll(
                    action = { runtime.drain(timeout) },
                    onFailure = { failure ->
                        recordCanonicalCleanupFailure(this, failure)
                        null
                    },
                )
                val terminated = if (report == null) {
                    mergeHistory()
                    null
                } else {
                    recordIncompleteDrainFailure(this, report)
                    FailureBoundary.runCatchingAll(
                        action = { runtime.canonicalOps.canonicalManagerTerminated(canonicalPermit, this) },
                        onFailure = { failure ->
                            recordCanonicalMetadataFailure(this, failure)
                            null
                        },
                    )
                }
                finalizeCanonicalTermination(report, terminated, ::mergeHistory, ::retireStartedHelper, ::publishRetirement)
            }
        } finally {
            synchronized(gate) { lifecycle = lifecycle.copy(activity = CanonicalActivity.Idle) }
        }
        return synchronized(gate) { snapshotCanonicalStatus(this) }
    }

    private fun retireStartedHelper() {
        val manager = synchronized(gate) {
            val current = helper as? CanonicalHelperLifecycle.Running ?: return
            helper = CanonicalHelperLifecycle.Stopped(current.manager, current.context)
            current.manager
        }
        FailureBoundary
            .captureThrowable {
            manager.stop()
            manager.requireConfinedHelperRetired()
        }?.let { failure ->
            recordCanonicalCleanupFailure(this, failure)
            if (failure is InterruptedException) Thread.currentThread().interrupt()
            if (failure is Error) throw failure
        }
    }

    fun close() = closeCanonicalAcquisition(this)
}

internal fun snapshotCanonicalStatus(acquisition: CanonicalAcquisition): ManagedRuntimeAcquisitionStatus =
    when (acquisition.lifecycle.state) {
        CanonicalAcquisitionState.New -> ManagedRuntimeAcquisitionStatus.NotStarted
        is CanonicalAcquisitionState.Starting -> ManagedRuntimeAcquisitionStatus.Starting
        CanonicalAcquisitionState.Active -> ManagedRuntimeAcquisitionStatus.Active
        CanonicalAcquisitionState.Retiring -> ManagedRuntimeAcquisitionStatus.Pending(acquisition.failures.primary)
        CanonicalAcquisitionState.Complete -> ManagedRuntimeAcquisitionStatus.Complete(acquisition.failures.primary)
        CanonicalAcquisitionState.Unknown -> ManagedRuntimeAcquisitionStatus.Unknown(acquisition.failures.unknownHistory())
    }

private fun beginCanonicalStart(
    acquisition: CanonicalAcquisition,
    preparationTimeout: Duration,
    closeTimeout: Duration,
) {
    requirePlatformThread()
    requirePositiveTimeout(preparationTimeout)
    requirePositiveTimeout(closeTimeout)
    requireUnrestrictedBootstrapState()
    synchronized(acquisition.gate) {
        check(acquisition.lifecycle.state === CanonicalAcquisitionState.New) { "Runtime acquisition is single use" }
        acquisition.lifecycle = acquisition.lifecycle.copy(
            state = CanonicalAcquisitionState.Starting(Thread.currentThread()),
            closeBudget = closeTimeout,
            activity = CanonicalActivity.SetupInFlight,
        )
    }
}

private fun failCanonicalBootstrap(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) {
    synchronized(acquisition.gate) {
        acquisition.failures.recordCaller(failure)
        val nextState = if (acquisition.failures.cleanupUnknown || acquisition.original != null) {
            acquisition.failures.markInstallUnknown()
            CanonicalAcquisitionState.Unknown
        } else {
            CanonicalAcquisitionState.Retiring
        }
        acquisition.lifecycle = acquisition.lifecycle.copy(state = nextState, activity = CanonicalActivity.Idle)
        if (failure is Error) acquisition.failures.markDelivered(failure)
    }
}

private fun awaitCanonicalStartup(
    acquisition: CanonicalAcquisition,
    preparationTimeout: Duration,
    cancelOnRuntime: () -> Unit,
) {
    val completed = try {
        acquisition.taskReturned.await(preparationTimeout.toNanos(), TimeUnit.NANOSECONDS)
    } catch (failure: InterruptedException) {
        cancelCanonicalWait(acquisition, failure, cancelOnRuntime)
        Thread.currentThread().interrupt()
        throw failure
    }
    if (!completed) {
        val failure = TimeoutException("Canonical runtime startup timed out")
        cancelCanonicalWait(acquisition, failure, cancelOnRuntime)
        throw failure
    }
}

private fun cancelCanonicalWait(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
    cancelOnRuntime: () -> Unit,
) {
    synchronized(acquisition.gate) {
        acquisition.failures.recordCaller(failure)
        if (acquisition.lifecycle.state is CanonicalAcquisitionState.Starting) {
            acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Retiring)
        }
    }
    cancelOnRuntime()
}

private fun publishCanonicalStartOutcome(
    acquisition: CanonicalAcquisition,
    retiredFailure: Throwable,
    activate: () -> Boolean,
): Throwable? =
    synchronized(acquisition.gate) {
        val problem = acquisition.failures.installFailure
        when {
            problem != null -> {
                acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Unknown)
                if (problem is Error) acquisition.failures.markDelivered(problem)
                problem
            }
            !acquisition.dispatch.finished || acquisition.lifecycle.state !is CanonicalAcquisitionState.Starting || !activate() -> {
                acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Retiring)
                retiredFailure.also { acquisition.failures.recordCaller(it) }
            }
            else -> {
                acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Active)
                null
            }
        }
    }

private fun enterCanonicalDispatch(
    acquisition: CanonicalAcquisition,
    reserveDispatch: () -> Boolean,
): Boolean =
    synchronized(acquisition.gate) {
        if (!acquisition.dispatch.canEnter()) {
            false
        } else if (acquisition.lifecycle.state is CanonicalAcquisitionState.Starting && reserveDispatch()) {
            acquisition.dispatch = acquisition.dispatch.markEntered()
            true
        } else {
            acquisition.dispatch = acquisition.dispatch.markNeverStarted()
            false
        }
    }

private fun finishCanonicalDispatch(
    acquisition: CanonicalAcquisition,
    failure: Throwable?,
) = synchronized(acquisition.gate) {
    acquisition.dispatch = acquisition.dispatch.markFinished()
    if (failure != null) acquisition.failures.recordInstall(failure)
}

private fun publishCanonicalRetirementState(
    acquisition: CanonicalAcquisition,
    report: DrainReport,
    terminated: Boolean,
) = synchronized(acquisition.gate) {
    val helperSettled =
        when (acquisition.helper) {
            CanonicalHelperLifecycle.None -> true
            is CanonicalHelperLifecycle.Running -> false
            is CanonicalHelperLifecycle.Starting, is CanonicalHelperLifecycle.Stopped -> terminated
        }
    val complete = acquisition.lifecycle.physicalComplete ||
        (report == DrainReport.Complete && acquisition.dispatch.physicallyExited(terminated) && helperSettled)
    val nextState = when {
        acquisition.failures.retirementTerminalUnknown -> CanonicalAcquisitionState.Unknown
        complete -> CanonicalAcquisitionState.Complete
        else -> CanonicalAcquisitionState.Retiring
    }
    acquisition.lifecycle = acquisition.lifecycle.copy(state = nextState, physicalComplete = complete)
}

private fun claimCanonicalRetirement(acquisition: CanonicalAcquisition): Pair<ManagedRuntime?, ManagedRuntimeAcquisitionStatus?> =
    synchronized(acquisition.gate) {
        if (acquisition.lifecycle.state === CanonicalAcquisitionState.New) {
            acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Complete)
        }
        val current = acquisition.lifecycle
        if (current.state === CanonicalAcquisitionState.Complete || current.physicalComplete || acquisition.failures.claimBlockedByUnknown) {
            null to snapshotCanonicalStatus(acquisition)
        } else {
            val nextState = if (current.state !== CanonicalAcquisitionState.Unknown) CanonicalAcquisitionState.Retiring else current.state
            acquisition.lifecycle = current.copy(state = nextState)
            if (current.setupInFlight || current.retirementInFlight) {
                null to snapshotCanonicalStatus(acquisition)
            } else {
                val claim = acquisition.original to null
                acquisition.lifecycle = acquisition.lifecycle.copy(activity = CanonicalActivity.RetirementInFlight)
                claim
            }
        }
    }

private fun retireCanonicalHistoryOnly(
    acquisition: CanonicalAcquisition,
    transferredHelperRetired: (ManagedRuntime, SupervisorContext) -> Boolean,
    retireStartedHelper: () -> Unit,
): ManagedRuntimeAcquisitionStatus? {
    val historyRuntime = synchronized(acquisition.gate) {
        val eligible = acquisition.failures.isHistoryOnlyHelperEligible &&
            acquisition.helper.isRunning &&
            !acquisition.lifecycle.setupInFlight &&
            !acquisition.lifecycle.retirementInFlight
        if (eligible) {
            acquisition.original?.also {
                acquisition.lifecycle = acquisition.lifecycle.copy(activity = CanonicalActivity.RetirementInFlight)
            }
        } else {
            null
        }
    } ?: return null
    try {
        val context = synchronized(acquisition.gate) {
            val current = (acquisition.helper as? CanonicalHelperLifecycle.Running)?.context
            if (acquisition.originalAssociation?.helperContext === current && current != null && acquisition.dispatch.physicallyExited(true)) current else null
        }
        if (context != null && transferredHelperRetired(historyRuntime, context)) retireStartedHelper()
    } finally {
        synchronized(acquisition.gate) { acquisition.lifecycle = acquisition.lifecycle.copy(activity = CanonicalActivity.Idle) }
    }
    return synchronized(acquisition.gate) { snapshotCanonicalStatus(acquisition) }
}

private fun recordCanonicalCleanupFailure(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) = synchronized(acquisition.gate) {
    acquisition.failures.recordCleanup(failure)
    acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Unknown)
}

private fun recordCanonicalMetadataFailure(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) = synchronized(acquisition.gate) {
    acquisition.failures.recordMetadata(failure)
    acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Unknown)
}

private fun captureCanonicalEnvironment(
    acquisition: CanonicalAcquisition,
    candidatePermit: RuntimeOperationsPermit,
    startHelper: (SupervisorDaemonManager) -> SupervisorContext,
): InstallationEnvironment {
    val request = acquisition.checkedRequest ?: return InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
    check(acquisition.permitsBootstrap(candidatePermit))
    val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
    val association: CheckedBootstrapAssociation = request.check(environment.native)
    synchronized(acquisition.gate) {
        val current = acquisition.lifecycle.state
        check(
            candidatePermit === acquisition.canonicalPermit &&
                current is CanonicalAcquisitionState.Starting &&
                current.startActor === Thread.currentThread() &&
                acquisition.original == null,
        )
        acquisition.originalAssociation = association
    }
    if (request.helperSupport != null) {
        val context = startHelper(
            SupervisorDaemonManager(
                environment.native,
                processLauncher = acquisition.helperProcessLauncherForTest,
                useRealShutdownWait = true,
            ),
        )
        synchronized(acquisition.gate) { association.bindHelperContext(acquisition, context) }
    }
    return environment
}

private fun closeCanonicalAcquisition(acquisition: CanonicalAcquisition) {
    val budget = synchronized(acquisition.gate) {
        if (acquisition.lifecycle.state === CanonicalAcquisitionState.New) {
            acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Complete)
            return
        }
        acquisition.lifecycle.closeBudget
    }
    val result = if (budget == null) acquisition.status() else acquisition.retire(budget)
    val undelivered = synchronized(acquisition.gate) {
        acquisition.failures.nextUndeliveredError()?.also { acquisition.failures.markDelivered(it) }
    }
    if (undelivered != null) throw undelivered
    val failure = canonicalCloseFailure(result)
    if (failure != null) throw failure
}

private fun canonicalCloseFailure(result: ManagedRuntimeAcquisitionStatus): Throwable? =
    when (result) {
        is ManagedRuntimeAcquisitionStatus.Complete -> null
        is ManagedRuntimeAcquisitionStatus.Pending -> RuntimeAcquisitionPendingException(result)
        is ManagedRuntimeAcquisitionStatus.Unknown -> RuntimeAcquisitionUnknownException(result)
        ManagedRuntimeAcquisitionStatus.NotStarted, ManagedRuntimeAcquisitionStatus.Starting, ManagedRuntimeAcquisitionStatus.Active ->
            IllegalStateException("Retirement did not produce a final observation")
    }

private fun completeCanonicalStart(
    acquisition: CanonicalAcquisition,
    preparationTimeout: Duration,
    cancel: () -> Unit,
    activate: () -> Boolean,
) {
    if (synchronized(acquisition.gate) {
            acquisition.lifecycle = acquisition.lifecycle.copy(activity = CanonicalActivity.Idle)
            acquisition.dispatch.neverStarted
        }
    ) {
        val failure = IllegalStateException("Runtime was retired during bootstrap")
        synchronized(acquisition.gate) { acquisition.failures.recordCaller(failure) }
        throw failure
    }
    awaitCanonicalStartup(acquisition, preparationTimeout, cancel)
    publishCanonicalStartOutcome(acquisition, IllegalStateException("Runtime was retired during bootstrap"), activate)?.let { throw it }
}

private fun retireUnstartedCanonical(
    acquisition: CanonicalAcquisition,
    retireHelper: () -> Unit,
) {
    retireHelper()
    synchronized(acquisition.gate) {
        if (!acquisition.failures.cleanupUnknown) {
            acquisition.lifecycle = acquisition.lifecycle.copy(state = CanonicalAcquisitionState.Complete)
        }
    }
}

private fun recordIncompleteDrainFailure(
    acquisition: CanonicalAcquisition,
    report: DrainReport,
) {
    (report as? DrainReport.Incomplete)?.cleanupFailure?.let { recordCanonicalCleanupFailure(acquisition, it) }
}

private fun finalizeCanonicalTermination(
    report: DrainReport?,
    terminated: Boolean?,
    mergeHistory: () -> Unit,
    retireHelper: () -> Unit,
    publishRetirement: (DrainReport, Boolean) -> Unit,
) {
    if (report == null || terminated == null) return
    mergeHistory()
    if (report == DrainReport.Complete && terminated) retireHelper()
    publishRetirement(report, terminated)
}
