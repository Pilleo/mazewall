package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.enforcer.diagnostics.requirePlatformThread
import io.mazewall.enforcer.internal.execution.CheckedOperationsImpl
import io.mazewall.enforcer.internal.execution.RuntimeOperationsPermit
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapAssociation
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import io.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import io.mazewall.platform.MazewallException
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FailureBoundary
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import java.time.Duration
import java.util.concurrent.TimeoutException

/** A snapshot of the retained canonical runtime acquisition. */
public sealed interface ManagedRuntimeAcquisitionStatus {
    public data object NotStarted : ManagedRuntimeAcquisitionStatus

    public data object Starting : ManagedRuntimeAcquisitionStatus

    public data object Active : ManagedRuntimeAcquisitionStatus

    public data class Pending(
        public val history: Throwable?,
    ) : ManagedRuntimeAcquisitionStatus

    public data class Complete(
        public val history: Throwable?,
    ) : ManagedRuntimeAcquisitionStatus

    public data class Unknown(
        public val history: Throwable,
    ) : ManagedRuntimeAcquisitionStatus
}

/** The original runtime still has outstanding physical retirement work. */
public class RuntimeAcquisitionPendingException(
    public val status: ManagedRuntimeAcquisitionStatus.Pending,
) : MazewallException("Runtime acquisition retirement remains pending", status.history)

/** The original installation has an ambiguous outcome. */
public class RuntimeAcquisitionUnknownException(
    public val status: ManagedRuntimeAcquisitionStatus.Unknown,
) : MazewallException("Runtime acquisition installation outcome is unknown", status.history)

/**
 * Thin compatibility facade owning a single HotSpot process baseline and its [ManagedRuntime].
 * Retained until open PR #922 merges so `LiveCorridorBootstrap.kt` stays conflict-free.
 */
public class ManagedRuntimeAcquisitionOwner private constructor(
    private val checkedRequest: CheckedBootstrapRequest?,
) : AutoCloseable {
    private constructor() : this(null)

    private data class OwnerSnapshot(
        val state: ManagedRuntimeAcquisitionStatus = ManagedRuntimeAcquisitionStatus.NotStarted,
        val runtime: ManagedRuntime? = null,
        val helperManager: SupervisorDaemonManager? = null,
        val helperContext: SupervisorContext? = null,
        val closeBudget: Duration = DEFAULT_CLOSE_TIMEOUT,
        val primaryFailure: Throwable? = null,
        val physicalComplete: Boolean = false,
        val installOutcomeUnknown: Boolean = false,
        val enteredInstallBoundary: Boolean = false,
        val retiring: Boolean = false,
        val deliveredFatal: Boolean = false,
    )

    private val gate = Any()
    private var snapshot: OwnerSnapshot = OwnerSnapshot()
    internal var helperProcessLauncherForTest: ProcessLauncher = RealProcessLauncher

    internal fun helperManagerForTest(): SupervisorDaemonManager? = synchronized(gate) { snapshot.helperManager }

    internal fun helperContextForTest(): SupervisorContext? = synchronized(gate) { snapshot.helperContext }

    public companion object {
        private val DEFAULT_CLOSE_TIMEOUT: Duration = Duration.ofSeconds(5)

        @JvmStatic
        public fun create(): ManagedRuntimeAcquisitionOwner = ManagedRuntimeAcquisitionOwner()

        internal fun createChecked(request: CheckedBootstrapRequest): ManagedRuntimeAcquisitionOwner = ManagedRuntimeAcquisitionOwner(request)
    }

    public fun start(
        preparationTimeout: Duration,
        closeTimeout: Duration,
    ): ManagedRuntime {
        requirePlatformThread()
        require(!preparationTimeout.isZero && !preparationTimeout.isNegative) { "preparationTimeout must be positive" }
        require(!closeTimeout.isZero && !closeTimeout.isNegative) { "closeTimeout must be positive" }
        synchronized(gate) {
            check(snapshot.state === ManagedRuntimeAcquisitionStatus.NotStarted) { "Runtime acquisition is single use" }
            snapshot = snapshot.copy(state = ManagedRuntimeAcquisitionStatus.Starting, closeBudget = closeTimeout)
        }
        return FailureBoundary.runCatchingAll(
            action = { bootstrapRuntime(preparationTimeout, closeTimeout) },
            onFailure = { failure -> handleStartFailure(failure) },
        )
    }

    private fun bootstrapRuntime(
        preparationTimeout: Duration,
        closeTimeout: Duration,
    ): ManagedRuntime {
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val association = checkedRequest?.check(environment.native)
        synchronized(gate) {
            check(!snapshot.retiring && snapshot.state is ManagedRuntimeAcquisitionStatus.Starting) {
                "Runtime acquisition retired before installation began"
            }
            snapshot = snapshot.copy(enteredInstallBoundary = true)
        }
        startHelperIfRequested(environment, association)
        val runtime = ManagedRuntime.openForOwner(
            allowExecutableMappings = true,
            environment = environment,
            preparationTimeout = preparationTimeout,
            closeTimeout = closeTimeout,
            permit = RuntimeOperationsPermit(),
            baseline = ProcessPolicyBuilder.denyList().blockProcessCreation().build(),
            checkedFactory = association?.let { assoc ->
                { owner, shared, opPermit -> CheckedOperationsImpl(owner, shared, assoc, opPermit) }
            },
            onCreated = { created -> attachCreatedRuntime(created) },
        )
        val retiredMidStart = synchronized(gate) {
            if (snapshot.retiring || snapshot.state !is ManagedRuntimeAcquisitionStatus.Starting) {
                snapshot = snapshot.copy(runtime = runtime)
                true
            } else {
                snapshot = snapshot.copy(runtime = runtime, state = ManagedRuntimeAcquisitionStatus.Active)
                false
            }
        }
        if (retiredMidStart) {
            val drainFailure = FailureBoundary.captureThrowable { val _ = runtime.drain(closeTimeout) }
            val retiredErr = IllegalStateException("Runtime acquisition retired during startup")
            if (drainFailure != null) {
                retiredErr.addSuppressed(drainFailure)
            }
            throw retiredErr
        }
        return runtime
    }

    private fun startHelperIfRequested(
        environment: InstallationEnvironment,
        association: CheckedBootstrapAssociation?,
    ) {
        if (checkedRequest?.helperSupport == null) return
        val manager = SupervisorDaemonManager(engine = environment.native, processLauncher = helperProcessLauncherForTest)
        val context = manager.prepareConfinedReadBootstrap()
        synchronized(gate) {
            snapshot = snapshot.copy(helperManager = manager, helperContext = context)
        }
        association?.bindHelperContext(context)
    }

    private fun attachCreatedRuntime(created: ManagedRuntime) {
        created.onBaselineFailure = { failure ->
            synchronized(gate) {
                val merged = CleanupFailures.merge(snapshot.primaryFailure, failure)
                val nextState =
                    if (snapshot.state is ManagedRuntimeAcquisitionStatus.Pending || snapshot.state is ManagedRuntimeAcquisitionStatus.Starting) {
                        ManagedRuntimeAcquisitionStatus.Unknown(merged)
                    } else {
                        snapshot.state
                    }
                snapshot = snapshot.copy(primaryFailure = merged, installOutcomeUnknown = true, state = nextState)
            }
        }
        synchronized(gate) {
            snapshot = snapshot.copy(runtime = created)
        }
    }

    private fun handleStartFailure(failure: Throwable): Nothing {
        val budget = synchronized(gate) {
            val merged = CleanupFailures.merge(snapshot.primaryFailure, failure)
            val unknown = snapshot.installOutcomeUnknown || (snapshot.enteredInstallBoundary && failure !is TimeoutException)
            val nextState = if (unknown) ManagedRuntimeAcquisitionStatus.Unknown(merged) else ManagedRuntimeAcquisitionStatus.Pending(merged)
            snapshot = snapshot.copy(
                primaryFailure = merged,
                installOutcomeUnknown = unknown,
                deliveredFatal = snapshot.deliveredFatal || failure is Error,
                state = nextState,
            )
            snapshot.closeBudget
        }
        FailureBoundary.captureThrowable { retire(budget) }?.let { retireFailure ->
            synchronized(gate) {
                snapshot = snapshot.copy(primaryFailure = CleanupFailures.merge(snapshot.primaryFailure, retireFailure))
            }
        }
        throw failure
    }

    /**
     * Returns whether [candidate] is the exact runtime retained by this owner, including after
     * retirement. This observation does not establish readiness, admission or physical completion,
     * and grants no lease. A null or unrelated runtime returns false.
     */
    public fun ownsRuntime(candidate: ManagedRuntime?): Boolean = synchronized(gate) { candidate != null && snapshot.runtime === candidate }

    internal fun isPhysicalCompleteForTest(): Boolean = synchronized(gate) { snapshot.physicalComplete }

    internal fun checkedHelperSupportForTest(): TrustedHelperSupport? = checkedRequest?.helperSupport

    public fun status(): ManagedRuntimeAcquisitionStatus = synchronized(gate) { snapshot.state }

    public fun retire(timeout: Duration): ManagedRuntimeAcquisitionStatus {
        val targets = claimRetirementTargets() ?: return status()
        val (runtime, helper, initialFailure) = targets
        val runtimeOutcome = drainRetainedRuntime(runtime, timeout, initialFailure)
        val helperOutcome = stopRetainedHelper(helper, runtimeOutcome.failure)
        val fatalDuringClose = runtimeOutcome.fatal ?: helperOutcome.fatal
        return commitRetirementOutcome(
            complete = runtimeOutcome.complete && helperOutcome.complete,
            failure = helperOutcome.failure,
            fatalDuringClose = fatalDuringClose,
        )
    }

    private data class RetirementStepOutcome(
        val complete: Boolean,
        val failure: Throwable?,
        val fatal: Error? = null,
    )

    private fun claimRetirementTargets(): Triple<ManagedRuntime?, SupervisorDaemonManager?, Throwable?>? =
        synchronized(gate) {
            val current = snapshot
            if (current.retiring) return null
            when (current.state) {
                ManagedRuntimeAcquisitionStatus.NotStarted -> {
                    snapshot = current.copy(physicalComplete = true, state = ManagedRuntimeAcquisitionStatus.Complete(null))
                    null
                }
                is ManagedRuntimeAcquisitionStatus.Complete -> null
                is ManagedRuntimeAcquisitionStatus.Unknown ->
                    if (current.physicalComplete) {
                        null
                    } else {
                        snapshot = current.copy(retiring = true)
                        Triple(current.runtime, current.helperManager, current.primaryFailure)
                    }
                ManagedRuntimeAcquisitionStatus.Starting,
                ManagedRuntimeAcquisitionStatus.Active,
                is ManagedRuntimeAcquisitionStatus.Pending,
                -> {
                    snapshot = current.copy(retiring = true, state = ManagedRuntimeAcquisitionStatus.Pending(current.primaryFailure))
                    Triple(current.runtime, current.helperManager, current.primaryFailure)
                }
            }
        }

    private fun drainRetainedRuntime(
        runtime: ManagedRuntime?,
        timeout: Duration,
        initialFailure: Throwable?,
    ): RetirementStepOutcome {
        if (runtime == null) return RetirementStepOutcome(complete = true, failure = initialFailure)
        var failure = initialFailure
        var fatal: Error? = null
        val report = FailureBoundary.runCatchingAll(
            action = { runtime.drain(timeout) },
            onFailure = { problem ->
                if (problem is Error) fatal = problem
                failure = CleanupFailures.merge(failure, problem)
                null
            },
        )
        if (report is DrainReport.Incomplete) {
            report.cleanupFailure?.let { cleanup ->
                if (fatal == null && cleanup is Error) fatal = cleanup
                failure = CleanupFailures.merge(failure, cleanup)
            }
        }
        return RetirementStepOutcome(complete = report == DrainReport.Complete, failure = failure, fatal = fatal)
    }

    private fun stopRetainedHelper(
        helper: SupervisorDaemonManager?,
        initialFailure: Throwable?,
    ): RetirementStepOutcome {
        if (helper == null) return RetirementStepOutcome(complete = true, failure = initialFailure)
        val helperFailure = FailureBoundary.captureThrowable { helper.stop() }
        return if (helperFailure == null) {
            RetirementStepOutcome(complete = true, failure = initialFailure)
        } else {
            RetirementStepOutcome(
                complete = false,
                failure = CleanupFailures.merge(initialFailure, helperFailure),
                fatal = helperFailure as? Error,
            )
        }
    }

    private fun commitRetirementOutcome(
        complete: Boolean,
        failure: Throwable?,
        fatalDuringClose: Error?,
    ): ManagedRuntimeAcquisitionStatus =
        synchronized(gate) {
            val currentPrimary = snapshot.primaryFailure
            val merged =
                when {
                    fatalDuringClose != null && currentPrimary !is Error ->
                        if (currentPrimary != null && currentPrimary !== fatalDuringClose) {
                            CleanupFailures.merge(fatalDuringClose, currentPrimary)
                        } else {
                            fatalDuringClose
                        }
                    failure != null -> CleanupFailures.merge(currentPrimary, failure)
                    else -> currentPrimary
                }
            val nextState =
                when {
                    fatalDuringClose != null -> ManagedRuntimeAcquisitionStatus.Unknown(merged ?: fatalDuringClose)
                    !complete -> ManagedRuntimeAcquisitionStatus.Pending(merged)
                    snapshot.installOutcomeUnknown && merged != null -> ManagedRuntimeAcquisitionStatus.Unknown(merged)
                    else -> ManagedRuntimeAcquisitionStatus.Complete(merged)
                }
            val terminal = complete || fatalDuringClose != null
            val nextUnknown = snapshot.installOutcomeUnknown || fatalDuringClose != null
            snapshot = snapshot.copy(
                primaryFailure = merged,
                physicalComplete = terminal,
                installOutcomeUnknown = nextUnknown,
                retiring = false,
                state = nextState,
            )
            nextState
        }

    override fun close() {
        when (val result = retire(synchronized(gate) { snapshot.closeBudget })) {
            is ManagedRuntimeAcquisitionStatus.Pending -> throw RuntimeAcquisitionPendingException(result)
            is ManagedRuntimeAcquisitionStatus.Unknown -> throwUnknown(result)
            is ManagedRuntimeAcquisitionStatus.Complete,
            ManagedRuntimeAcquisitionStatus.NotStarted,
            ManagedRuntimeAcquisitionStatus.Starting,
            ManagedRuntimeAcquisitionStatus.Active,
            -> Unit
        }
    }

    private fun throwUnknown(result: ManagedRuntimeAcquisitionStatus.Unknown): Nothing {
        val fatal = result.history as? Error
        val deliver = fatal != null && synchronized(gate) {
            val first = !snapshot.deliveredFatal
            if (first) snapshot = snapshot.copy(deliveredFatal = true)
            first
        }
        throw if (deliver) fatal else RuntimeAcquisitionUnknownException(result)
    }
}
