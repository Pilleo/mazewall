package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapAssociation
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import io.mazewall.platform.fd.CleanupFailures
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

internal sealed interface CanonicalAcquisitionState {
    data object New : CanonicalAcquisitionState

    data object Starting : CanonicalAcquisitionState

    data object Active : CanonicalAcquisitionState

    data object Retiring : CanonicalAcquisitionState

    data object Complete : CanonicalAcquisitionState

    data object Unknown : CanonicalAcquisitionState
}

internal class CanonicalAcquisition(
    internal val checkedRequest: CheckedBootstrapRequest? = null,
) {
    internal var originalAssociation: CheckedBootstrapAssociation? = null
    private var helperManager: SupervisorDaemonManager? = null
    internal var helperStarted = false
    internal var startedHelperContext: SupervisorContext? = null

    // Startup records every failure on the owning acquisition before propagating it.
    @Suppress("TooGenericExceptionCaught")
    private fun startHelper(manager: SupervisorDaemonManager): SupervisorContext {
        synchronized(gate) {
            check(state === CanonicalAcquisitionState.Starting && startActor === Thread.currentThread() && helperManager == null)
            helperManager = manager
        }
        return try {
            manager.prepareConfinedReadBootstrap().also { context ->
                synchronized(gate) {
                    helperStarted = true
                    startedHelperContext = context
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
    internal val canonicalPermit = Any()
    internal var startActor: Thread? = null
    internal val taskReturned = CountDownLatch(1)

    @Volatile internal var original: ManagedRuntime? = null
    internal var state: CanonicalAcquisitionState = CanonicalAcquisitionState.New
    internal var closeBudget: Duration? = null
    internal var setupInFlight = false
    internal var retirementInFlight = false
    internal var entered = false
    internal var finished = false
    internal var returned = false
    internal var neverStarted = false

    @Volatile internal var installFailure: Throwable? = null

    @Volatile internal var callerFailure: Throwable? = null

    @Volatile internal var cleanupFailure: Throwable? = null

    @Volatile internal var metadataFailure: Throwable? = null

    @Volatile internal var primary: Throwable? = null
    internal var installDelivered = false
    internal var callerDelivered = false
    internal var cleanupDelivered = false
    internal var metadataDelivered = false
    internal var installUnknown = false
    internal var cleanupUnknown = false
    internal var metadataUnknown = false
    internal var physicalComplete = false

    fun permitsBootstrap(candidatePermit: Any): Boolean =
        synchronized(gate) {
            candidatePermit === canonicalPermit &&
                state === CanonicalAcquisitionState.Starting &&
                startActor === Thread.currentThread() &&
                original == null
        }

    fun captureEnvironment(candidatePermit: Any): InstallationEnvironment = captureCanonicalEnvironment(this, candidatePermit, ::startHelper)

    fun requireHelperContext(
        association: CheckedBootstrapAssociation,
        context: SupervisorContext,
    ) {
        check(Thread.holdsLock(gate) && state === CanonicalAcquisitionState.Starting && startActor === Thread.currentThread() && original == null)
        check(originalAssociation === association && helperManager != null && helperStarted && startedHelperContext === context)
    }

    fun checkedAssociation(candidatePermit: Any): CheckedBootstrapAssociation? =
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
            check(!entered)
            neverStarted = true
        }
    }

    fun returned(candidate: ManagedRuntime) {
        check(candidate === original && candidate.canonicalOps.isCanonicalManager(canonicalPermit, this))
        synchronized(gate) { returned = true }
        taskReturned.countDown()
    }

    // Reconciliation records the exact failure before making its outcome Unknown.
    @Suppress("TooGenericExceptionCaught")
    private fun mergeHistory() {
        val selected = primary ?: return
        try {
            var merged = selected
            installFailure?.let { merged = CleanupFailures.merge(merged, it) }
            callerFailure?.let { merged = CleanupFailures.merge(merged, it) }
            cleanupFailure?.let { merged = CleanupFailures.merge(merged, it) }
            synchronized(gate) { if (primary === selected) primary = merged }
        } catch (failure: Throwable) {
            recordCanonicalMetadataFailure(this, failure)
        }
    }

    // Startup records the original failure before propagating it, including fatal identity.
    @Suppress("TooGenericExceptionCaught", "InstanceOfCheckForException")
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
            if (synchronized(gate) { state === CanonicalAcquisitionState.Starting }) {
                runtime.canonicalOps.canonicalSubmit(canonicalPermit, this)
            } else {
                synchronized(gate) { neverStarted = true }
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
    ) = publishCanonicalRetirementState(this, report, terminated, helperManager != null)

    // Retirement records the original failure and publishes typed Unknown before returning.
    @Suppress("TooGenericExceptionCaught")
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

    // Stop failures remain unknown and fatal failures retain their original identity.
    @Suppress("TooGenericExceptionCaught")
    private fun retireStartedHelper() {
        val manager = synchronized(gate) {
            if (!helperStarted) null else helperManager.also { helperStarted = false }
        } ?: return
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
        CanonicalAcquisitionState.Starting -> ManagedRuntimeAcquisitionStatus.Starting
        CanonicalAcquisitionState.Active -> ManagedRuntimeAcquisitionStatus.Active
        CanonicalAcquisitionState.Retiring -> ManagedRuntimeAcquisitionStatus.Pending(acquisition.primary)
        CanonicalAcquisitionState.Complete -> ManagedRuntimeAcquisitionStatus.Complete(acquisition.primary)
        CanonicalAcquisitionState.Unknown ->
            ManagedRuntimeAcquisitionStatus.Unknown(
                acquisition.primary ?: acquisition.installFailure ?: IllegalStateException("Runtime acquisition outcome is unknown"),
            )
    }

private fun selectPrimaryCanonicalFailure(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) {
    val prior = acquisition.primary
    if (prior == null || (failure is Error && prior !is Error)) acquisition.primary = failure
}

private fun retainCanonicalCallerFailure(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) {
    if (acquisition.callerFailure == null) acquisition.callerFailure = failure
    selectPrimaryCanonicalFailure(acquisition, failure)
}

private fun markCanonicalErrorDelivered(
    acquisition: CanonicalAcquisition,
    failure: Error,
) {
    if (acquisition.installFailure === failure) acquisition.installDelivered = true
    if (acquisition.callerFailure === failure) acquisition.callerDelivered = true
    if (acquisition.cleanupFailure === failure) acquisition.cleanupDelivered = true
    if (acquisition.metadataFailure === failure) acquisition.metadataDelivered = true
}

private fun nextUndeliveredCanonicalError(acquisition: CanonicalAcquisition): Error? {
    val a = acquisition.installFailure
    val b = acquisition.callerFailure
    val c = acquisition.cleanupFailure
    val d = acquisition.metadataFailure
    return when {
        a is Error && !acquisition.installDelivered -> a
        b is Error && !acquisition.callerDelivered -> b
        c is Error && !acquisition.cleanupDelivered -> c
        d is Error && !acquisition.metadataDelivered -> d
        else -> null
    }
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
        acquisition.state = CanonicalAcquisitionState.Starting
        acquisition.startActor = Thread.currentThread()
        acquisition.closeBudget = closeTimeout
        acquisition.setupInFlight = true
    }
}

private fun failCanonicalBootstrap(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) {
    synchronized(acquisition.gate) {
        retainCanonicalCallerFailure(acquisition, failure)
        acquisition.setupInFlight = false
        if (acquisition.cleanupUnknown || acquisition.original != null) {
            acquisition.installUnknown = true
            acquisition.state = CanonicalAcquisitionState.Unknown
        } else {
            acquisition.state = CanonicalAcquisitionState.Retiring
        }
        if (failure is Error) markCanonicalErrorDelivered(acquisition, failure)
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
        retainCanonicalCallerFailure(acquisition, failure)
        if (acquisition.state === CanonicalAcquisitionState.Starting) acquisition.state = CanonicalAcquisitionState.Retiring
    }
    cancelOnRuntime()
}

private fun publishCanonicalStartOutcome(
    acquisition: CanonicalAcquisition,
    retiredFailure: Throwable,
    activate: () -> Boolean,
): Throwable? =
    synchronized(acquisition.gate) {
        val problem = acquisition.installFailure
        when {
            problem != null -> {
                acquisition.state = CanonicalAcquisitionState.Unknown
                if (problem is Error) markCanonicalErrorDelivered(acquisition, problem)
                problem
            }
            !acquisition.finished || acquisition.state !== CanonicalAcquisitionState.Starting || !activate() -> {
                acquisition.state = CanonicalAcquisitionState.Retiring
                retiredFailure.also { retainCanonicalCallerFailure(acquisition, it) }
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
        if (acquisition.entered || acquisition.neverStarted) {
            false
        } else if (acquisition.state === CanonicalAcquisitionState.Starting && reserveDispatch()) {
            acquisition.entered = true
            true
        } else {
            acquisition.neverStarted = true
            false
        }
    }

private fun finishCanonicalDispatch(
    acquisition: CanonicalAcquisition,
    failure: Throwable?,
) = synchronized(acquisition.gate) {
    check(acquisition.entered && !acquisition.finished)
    acquisition.finished = true
    if (failure != null) {
        acquisition.installFailure = failure
        selectPrimaryCanonicalFailure(acquisition, failure)
    }
}

private fun publishCanonicalRetirementState(
    acquisition: CanonicalAcquisition,
    report: DrainReport,
    terminated: Boolean,
    hasHelperManager: Boolean,
) = synchronized(acquisition.gate) {
    if (report == DrainReport.Complete && startupPhysicallyExited(acquisition, terminated) && (!hasHelperManager || (!acquisition.helperStarted && terminated))) {
        acquisition.physicalComplete = true
    }
    acquisition.state = when {
        acquisition.installFailure != null || acquisition.installUnknown || acquisition.cleanupUnknown || acquisition.metadataUnknown -> CanonicalAcquisitionState.Unknown
        acquisition.physicalComplete -> CanonicalAcquisitionState.Complete
        else -> CanonicalAcquisitionState.Retiring
    }
}

private fun startupPhysicallyExited(
    acquisition: CanonicalAcquisition,
    terminated: Boolean,
): Boolean =
    (acquisition.finished || acquisition.neverStarted || (acquisition.returned && !acquisition.entered)) &&
        (acquisition.neverStarted || acquisition.returned || terminated)

private fun claimCanonicalRetirement(acquisition: CanonicalAcquisition): Pair<ManagedRuntime?, ManagedRuntimeAcquisitionStatus?> =
    synchronized(acquisition.gate) {
        if (acquisition.state === CanonicalAcquisitionState.New) acquisition.state = CanonicalAcquisitionState.Complete
        if (acquisition.state === CanonicalAcquisitionState.Complete || acquisition.physicalComplete || acquisition.cleanupUnknown || acquisition.metadataUnknown) {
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
        val eligible = acquisition.cleanupUnknown &&
            !acquisition.metadataUnknown &&
            !acquisition.installUnknown &&
            acquisition.helperStarted &&
            !acquisition.setupInFlight &&
            !acquisition.retirementInFlight
        if (eligible) acquisition.original?.also { acquisition.retirementInFlight = true } else null
    } ?: return null
    try {
        val context = synchronized(acquisition.gate) {
            val current = acquisition.startedHelperContext
            if (acquisition.originalAssociation?.helperContext === current && current != null && startupPhysicallyExited(acquisition, true)) current else null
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
    if (acquisition.cleanupFailure == null) acquisition.cleanupFailure = failure
    selectPrimaryCanonicalFailure(acquisition, failure)
    acquisition.cleanupUnknown = true
    acquisition.state = CanonicalAcquisitionState.Unknown
}

private fun recordCanonicalMetadataFailure(
    acquisition: CanonicalAcquisition,
    failure: Throwable,
) = synchronized(acquisition.gate) {
    if (acquisition.metadataFailure == null) acquisition.metadataFailure = failure
    selectPrimaryCanonicalFailure(acquisition, failure)
    acquisition.metadataUnknown = true
    acquisition.state = CanonicalAcquisitionState.Unknown
}

private fun captureCanonicalEnvironment(
    acquisition: CanonicalAcquisition,
    candidatePermit: Any,
    startHelper: (SupervisorDaemonManager) -> SupervisorContext,
): InstallationEnvironment {
    val request = acquisition.checkedRequest ?: return InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
    check(acquisition.permitsBootstrap(candidatePermit))
    val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
    val association: CheckedBootstrapAssociation = request.check(environment.native)
    synchronized(acquisition.gate) {
        check(
            candidatePermit === acquisition.canonicalPermit &&
                acquisition.state === CanonicalAcquisitionState.Starting &&
                acquisition.startActor === Thread.currentThread() &&
                acquisition.original == null,
        )
        acquisition.originalAssociation = association
    }
    if (request.helperSupport != null) {
        val context = startHelper(SupervisorDaemonManager(environment.native))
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
    val undelivered = synchronized(acquisition.gate) { nextUndeliveredCanonicalError(acquisition)?.also { markCanonicalErrorDelivered(acquisition, it) } }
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
            acquisition.neverStarted
        }
    ) {
        val failure = IllegalStateException("Runtime was retired during bootstrap")
        synchronized(acquisition.gate) { retainCanonicalCallerFailure(acquisition, failure) }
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
    synchronized(acquisition.gate) { if (!acquisition.cleanupUnknown) acquisition.state = CanonicalAcquisitionState.Complete }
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
