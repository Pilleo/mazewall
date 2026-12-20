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
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

internal class CanonicalAcquisition(
    internal val checkedRequest: CheckedBootstrapRequest? = null,
) {
    internal var originalAssociation: CheckedBootstrapAssociation? = null
    internal var helper: CanonicalHelperLifecycle = CanonicalHelperLifecycle.None
        private set

    internal val helperManager: SupervisorDaemonManager?
        get() = helper.managerOrNull

    internal val helperStarted: Boolean
        get() = helper.isRunning

    internal val startedHelperContext: SupervisorContext?
        get() = helper.contextOrNull

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record helper bootstrap failure (incl. IE/Error) on ledger as Unknown before rethrowing.
    private fun startHelper(manager: SupervisorDaemonManager): SupervisorContext {
        synchronized(gate) {
            val current = state
            check(
                current is CanonicalAcquisitionState.Starting &&
                    current.startActor === Thread.currentThread() &&
                    helper === CanonicalHelperLifecycle.None,
            )
            helper = CanonicalHelperLifecycle.Starting(manager)
        }
        return try {
            manager.prepareConfinedReadBootstrap().also { context ->
                synchronized(gate) {
                    check(helper is CanonicalHelperLifecycle.Starting)
                    helper = CanonicalHelperLifecycle.Running(manager, context)
                }
            }
        } catch (failure: InterruptedException) {
            recordCanonicalCleanupFailure(this, failure)
            Thread.currentThread().interrupt()
            throw failure
        } catch (failure: Throwable) {
            recordCanonicalCleanupFailure(this, failure)
            throw failure
        }
    }

    internal val gate = Any()
    internal val canonicalPermit = RuntimeOperationsPermit()
    internal val taskReturned = CountDownLatch(1)

    @Volatile internal var original: ManagedRuntime? = null
    internal var state: CanonicalAcquisitionState = CanonicalAcquisitionState.New
    internal var closeBudget: Duration? = null
    internal var setupInFlight = false
    internal var retirementInFlight = false
    internal var dispatch: CanonicalDispatchState = CanonicalDispatchState()
    internal val failures: CanonicalFailureLedger = CanonicalFailureLedger()
    internal var physicalComplete = false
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
            val current = state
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
        val currentState = state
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

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Isolate failure-ledger merge throws into metadataFailure and Unknown so retire() finishes.
    private fun mergeHistory() {
        val selected = failures.primary ?: return
        try {
            val merged = failures.mergePrimaryWithFailures(selected)
            synchronized(gate) { failures.updatePrimaryIfSame(selected, merged) }
        } catch (failure: Throwable) {
            recordCanonicalMetadataFailure(this, failure)
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record canonical bootstrap failure (incl. Error identity) on ledger before rethrowing.
    fun start(
        preparationTimeout: Duration,
        closeTimeout: Duration,
    ): ManagedRuntime {
        beginCanonicalStart(this, preparationTimeout, closeTimeout)
        val runtime: ManagedRuntime
        try {
            runtime = ManagedRuntime.openCanonical(this, canonicalPermit, preparationTimeout, closeTimeout)
            original = runtime
            runtime.canonicalOps.claimCanonicalOwner(canonicalPermit, this)
            if (synchronized(gate) { state is CanonicalAcquisitionState.Starting }) {
                runtime.canonicalOps.canonicalSubmit(canonicalPermit, this)
            } else {
                synchronized(gate) { dispatch = dispatch.markNeverStarted() }
            }
        } catch (failure: Throwable) {
            failCanonicalBootstrap(this, failure)
            throw failure
        }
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

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record drain/probe failures on ledger so retire() returns Unknown without losing Errors.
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
                val report = try {
                    runtime.drain(timeout)
                } catch (failure: Throwable) {
                    recordCanonicalCleanupFailure(this, failure)
                    null
                }
                val terminated = if (report == null) {
                    mergeHistory()
                    null
                } else {
                    recordIncompleteDrainFailure(this, report)
                    try {
                        runtime.canonicalOps.canonicalManagerTerminated(canonicalPermit, this)
                    } catch (failure: Throwable) {
                        recordCanonicalMetadataFailure(this, failure)
                        null
                    }
                }
                finalizeCanonicalTermination(report, terminated, ::mergeHistory, ::retireStartedHelper, ::publishRetirement)
            }
        } finally {
            synchronized(gate) { retirementInFlight = false }
        }
        return synchronized(gate) { snapshotCanonicalStatus(this) }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record helper-stop failures as Unknown, restore interrupt flag, and rethrow Errors.
    private fun retireStartedHelper() {
        val manager = synchronized(gate) {
            val current = helper as? CanonicalHelperLifecycle.Running ?: return
            helper = CanonicalHelperLifecycle.Stopped(current.manager, current.context)
            current.manager
        }
        try {
            manager.stop()
            manager.requireConfinedHelperRetired()
        } catch (failure: InterruptedException) {
            recordCanonicalCleanupFailure(this, failure)
            Thread.currentThread().interrupt()
        } catch (failure: Error) {
            recordCanonicalCleanupFailure(this, failure)
            throw failure
        } catch (failure: Throwable) {
            recordCanonicalCleanupFailure(this, failure)
        }
    }

    fun close() = closeCanonicalAcquisition(this)
}

internal fun snapshotCanonicalStatus(acquisition: CanonicalAcquisition): ManagedRuntimeAcquisitionStatus =
    when (acquisition.state) {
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
        check(acquisition.state === CanonicalAcquisitionState.New) { "Runtime acquisition is single use" }
        acquisition.state = CanonicalAcquisitionState.Starting(Thread.currentThread())
        acquisition.closeBudget = closeTimeout
        acquisition.setupInFlight = true
    }
}

private fun failCanonicalBootstrap(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) {
    synchronized(acquisition.gate) {
        acquisition.failures.recordCaller(failure)
        acquisition.setupInFlight = false
        if (acquisition.failures.cleanupUnknown || acquisition.original != null) {
            acquisition.failures.markInstallUnknown()
            acquisition.state = CanonicalAcquisitionState.Unknown
        } else {
            acquisition.state = CanonicalAcquisitionState.Retiring
        }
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
        if (acquisition.state is CanonicalAcquisitionState.Starting) acquisition.state = CanonicalAcquisitionState.Retiring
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
                acquisition.state = CanonicalAcquisitionState.Unknown
                if (problem is Error) acquisition.failures.markDelivered(problem)
                problem
            }
            !acquisition.dispatch.finished || acquisition.state !is CanonicalAcquisitionState.Starting || !activate() -> {
                acquisition.state = CanonicalAcquisitionState.Retiring
                retiredFailure.also { acquisition.failures.recordCaller(it) }
            }
            else -> {
                acquisition.state = CanonicalAcquisitionState.Active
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
        } else if (acquisition.state is CanonicalAcquisitionState.Starting && reserveDispatch()) {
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
    if (report == DrainReport.Complete && acquisition.dispatch.physicallyExited(terminated) && helperSettled) {
        acquisition.physicalComplete = true
    }
    acquisition.state = when {
        acquisition.failures.retirementTerminalUnknown -> CanonicalAcquisitionState.Unknown
        acquisition.physicalComplete -> CanonicalAcquisitionState.Complete
        else -> CanonicalAcquisitionState.Retiring
    }
}

private fun claimCanonicalRetirement(acquisition: CanonicalAcquisition): Pair<ManagedRuntime?, ManagedRuntimeAcquisitionStatus?> =
    synchronized(acquisition.gate) {
        if (acquisition.state === CanonicalAcquisitionState.New) acquisition.state = CanonicalAcquisitionState.Complete
        if (acquisition.state === CanonicalAcquisitionState.Complete || acquisition.physicalComplete || acquisition.failures.claimBlockedByUnknown) {
            null to snapshotCanonicalStatus(acquisition)
        } else {
            if (acquisition.state !== CanonicalAcquisitionState.Unknown) acquisition.state = CanonicalAcquisitionState.Retiring
            if (acquisition.setupInFlight || acquisition.retirementInFlight) {
                null to snapshotCanonicalStatus(acquisition)
            } else {
                val claim = acquisition.original to null
                acquisition.retirementInFlight = true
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
            !acquisition.setupInFlight &&
            !acquisition.retirementInFlight
        if (eligible) acquisition.original?.also { acquisition.retirementInFlight = true } else null
    } ?: return null
    try {
        val context = synchronized(acquisition.gate) {
            val current = (acquisition.helper as? CanonicalHelperLifecycle.Running)?.context
            if (acquisition.originalAssociation?.helperContext === current && current != null && acquisition.dispatch.physicallyExited(true)) current else null
        }
        if (context != null && transferredHelperRetired(historyRuntime, context)) retireStartedHelper()
    } finally {
        synchronized(acquisition.gate) { acquisition.retirementInFlight = false }
    }
    return synchronized(acquisition.gate) { snapshotCanonicalStatus(acquisition) }
}

private fun recordCanonicalCleanupFailure(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) = synchronized(acquisition.gate) {
    acquisition.failures.recordCleanup(failure)
    acquisition.state = CanonicalAcquisitionState.Unknown
}

private fun recordCanonicalMetadataFailure(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) = synchronized(acquisition.gate) {
    acquisition.failures.recordMetadata(failure)
    acquisition.state = CanonicalAcquisitionState.Unknown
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
        val current = acquisition.state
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
        if (acquisition.state === CanonicalAcquisitionState.New) {
            acquisition.state = CanonicalAcquisitionState.Complete
            return
        }
        acquisition.closeBudget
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
            acquisition.setupInFlight = false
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
    synchronized(acquisition.gate) { if (!acquisition.failures.cleanupUnknown) acquisition.state = CanonicalAcquisitionState.Complete }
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
