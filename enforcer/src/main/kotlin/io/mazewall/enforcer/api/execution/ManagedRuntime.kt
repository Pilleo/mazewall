package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.enforcer.internal.containmentFailureForCaller
import io.mazewall.enforcer.internal.execution.BoundLiveWorkerAdmission
import io.mazewall.enforcer.internal.execution.CheckedOperations
import io.mazewall.enforcer.internal.execution.ConfinedHelperConfiguration
import io.mazewall.enforcer.internal.execution.DomainPreparationContext
import io.mazewall.enforcer.internal.execution.DomainPreparationRequest
import io.mazewall.enforcer.internal.execution.DrainBoundary
import io.mazewall.enforcer.internal.execution.ExecutionTransition
import io.mazewall.enforcer.internal.execution.FrozenStackScoping
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.HelperSweepController
import io.mazewall.enforcer.internal.execution.LiveWorkerSlot
import io.mazewall.enforcer.internal.execution.ManagedRuntimePhase
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.internal.execution.RuntimeOperationsPermit
import io.mazewall.enforcer.internal.execution.RuntimeOperationsState
import io.mazewall.enforcer.internal.execution.RuntimeScopingState
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.execution.ScopingTestEffects
import io.mazewall.enforcer.internal.execution.abandonScopingPreparationFlow
import io.mazewall.enforcer.internal.execution.admitScopingPreparationFlow
import io.mazewall.enforcer.internal.execution.attachCheckedScopingOwnerStep
import io.mazewall.enforcer.internal.execution.awaitConfinedSweepFlow
import io.mazewall.enforcer.internal.execution.awaitHelperSweepFlow
import io.mazewall.enforcer.internal.execution.awaitInvocation
import io.mazewall.enforcer.internal.execution.awaitPreparation
import io.mazewall.enforcer.internal.execution.beginScopingWaitFailureLocked
import io.mazewall.enforcer.internal.execution.captureInvocationFlow
import io.mazewall.enforcer.internal.execution.closeScopingPreparationFlow
import io.mazewall.enforcer.internal.execution.defaultScopingEffects
import io.mazewall.enforcer.internal.execution.drainRuntime
import io.mazewall.enforcer.internal.execution.executeDrain
import io.mazewall.enforcer.internal.execution.finishScopingWaitFailureLocked
import io.mazewall.enforcer.internal.execution.firstFatalError
import io.mazewall.enforcer.internal.execution.installBaselineOnManager
import io.mazewall.enforcer.internal.execution.installInitialBaselineFlow
import io.mazewall.enforcer.internal.execution.mayAwaitHelperSweepOp
import io.mazewall.enforcer.internal.execution.mayReleaseScopingOp
import io.mazewall.enforcer.internal.execution.noWaitFailureObserver
import io.mazewall.enforcer.internal.execution.prepareAndCommitScopingDomain
import io.mazewall.enforcer.internal.execution.prepareArtifactDomain
import io.mazewall.enforcer.internal.execution.prepareDomainOnManager
import io.mazewall.enforcer.internal.execution.prepareDomainSubmissionValidation
import io.mazewall.enforcer.internal.execution.prepareScopingClaimResources
import io.mazewall.enforcer.internal.execution.publishScopingPreparationFlow
import io.mazewall.enforcer.internal.execution.readDomainDiagnostics
import io.mazewall.enforcer.internal.execution.recordResourcesClaimedLocked
import io.mazewall.enforcer.internal.execution.rejectTransition
import io.mazewall.enforcer.internal.execution.releaseCarrierHelper
import io.mazewall.enforcer.internal.execution.releaseScopingOnManagerFlow
import io.mazewall.enforcer.internal.execution.requestScopingReleaseFlow
import io.mazewall.enforcer.internal.execution.requireAdmissionOp
import io.mazewall.enforcer.internal.execution.requireRuntimeOpen
import io.mazewall.enforcer.internal.execution.requireUnrestrictedBootstrapState
import io.mazewall.enforcer.internal.execution.reserveBaselineDispatchOp
import io.mazewall.enforcer.internal.execution.resolveCallContainedTransition
import io.mazewall.enforcer.internal.execution.resolveFailedScopingClaimOrigin
import io.mazewall.enforcer.internal.execution.retainHelperDrainFailure
import io.mazewall.enforcer.internal.execution.rethrowScopingFailure
import io.mazewall.enforcer.internal.execution.runNativeScopingReleaseSteps
import io.mazewall.enforcer.internal.execution.shouldAwaitScopingDrainRelease
import io.mazewall.enforcer.internal.execution.submitPreparedScopingClaim
import io.mazewall.enforcer.internal.execution.submitWithRuntimeAdmission
import io.mazewall.enforcer.internal.execution.transitionScoping
import io.mazewall.enforcer.internal.execution.validateConfinedReadConfiguration
import io.mazewall.enforcer.internal.execution.validateOpenBaseline
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.platform.engine.Enrollment
import io.mazewall.platform.engine.InstallationOwner
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FailureBoundary
import io.mazewall.platform.lifecycle.Deadline
import java.time.Duration
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Application-owned synchronous platform workers. The explicit process baseline is permanent.
 * Caller timeout/cancellation is not physical completion; no caller-runs or shared-worker fallback.
 * Completion observers, lazy results and unrelated helper executors are outside the body contract.
 */
public class ManagedRuntime internal constructor(
    public val allowExecutableMappings: Boolean,
    private val environment: InstallationEnvironment,
    private val preparationTimeout: Duration,
    private val closeTimeout: Duration,
    internal val operationsPermit: RuntimeOperationsPermit = RuntimeOperationsPermit(),
) : AutoCloseable {
    private constructor(allowExecutableMappings: Boolean, preparationTimeout: Duration, closeTimeout: Duration) :
        this(allowExecutableMappings, InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL), preparationTimeout, closeTimeout) {
        shared.phase = ManagedRuntimePhase.Bootstrapping
    }

    internal var checkedOperations: CheckedOperations? = null
        private set

    internal class RuntimeState {
        val lock = Any()
        var phase: ManagedRuntimePhase = ManagedRuntimePhase.Open
        val domains = LinkedHashMap<Long, OwnedDomain>()
        var preparations = 0
        val scoping = RuntimeScopingState()
        val helperDrainFailure = AtomicReference<Throwable?>()
        val submitPhaser = java.util.concurrent.Phaser(1)
        var nextGeneration = 0L
    }

    private val shared = RuntimeState()
    private val lock = shared.lock
    private val id = identities.incrementAndGet()
    private val helperDrainFailure = shared.helperDrainFailure
    private val managerThread = AtomicReference<Thread?>()
    private val manager = ThreadPoolExecutor(
        1,
        1,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(1),
        ThreadFactory { task ->
            check(managerThread.get() == null) { "A failed manager cannot be replaced by a caller" }
            Thread
                .ofPlatform()
                .name("mazewall-manager-$id")
                .inheritInheritableThreadLocals(false)
                .unstarted(task)
                .also { check(managerThread.compareAndSet(null, it)) }
        },
        ThreadPoolExecutor.AbortPolicy(),
    )
    internal val helperSweep = HelperSweepController(shared, manager)
    private val activePreparation = AtomicReference<Future<*>?>()
    private val operations = RuntimeOperations(this, shared, operationsPermit, manager, managerThread, environment, preparationTimeout, closeTimeout, allowExecutableMappings)
    private val scopingFailureBoundary = ScopingFailureBoundary(this, shared, operationsPermit)
    private val legacyDrainBoundary = DrainBoundary(
        this,
        shared,
        managerThread,
        operationsPermit,
        operations::awaitConfinedSweep,
        operations::managerTerminated,
        operations::awaitScopingDrainRelease,
        activePreparation,
    )

    internal var onBaselineFailure: ((Throwable) -> Unit)? = null

    internal class RuntimeOperations(
        private val runtimeOwner: ManagedRuntime,
        private val shared: RuntimeState,
        private val permit: RuntimeOperationsPermit,
        private val manager: ThreadPoolExecutor,
        private val managerThread: AtomicReference<Thread?>,
        private val environment: InstallationEnvironment,
        private val preparationTimeout: Duration,
        private val closeTimeout: Duration,
        private val allowExecutableMappings: Boolean,
    ) {
        private val lock = shared.lock
        private val opsState = RuntimeOperationsState()

        private fun authenticate(candidatePermit: RuntimeOperationsPermit) {
            check(candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, this, candidatePermit))
        }

        fun installInitialBaseline(
            candidatePermit: RuntimeOperationsPermit,
            baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
        ) = authenticate(candidatePermit).let {
                installInitialBaselineFlow(shared, opsState, allowExecutableMappings, preparationTimeout, closeTimeout, baseline) {
                    manager.submit(Callable { installInitialBaselineOnManager(candidatePermit, baseline) })
                }
            }

        fun installInitialBaselineOnManager(
            candidatePermit: RuntimeOperationsPermit,
            baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
        ) {
            authenticate(candidatePermit)
            check(candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, this, candidatePermit) && reserveBaselineDispatchOp(shared, opsState, managerThread))
            FailureBoundary.runCatchingAll(
                action = { installBaselineOnManager(environment, baseline) },
                onFailure = { failure ->
                    runtimeOwner.onBaselineFailure?.invoke(failure)
                    throw failure
                },
            )
        }

        fun managerTerminated(candidatePermit: RuntimeOperationsPermit): Boolean =
            candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, this, candidatePermit) && manager.isTerminated

        fun requireAdmission(candidatePermit: RuntimeOperationsPermit) = authenticate(candidatePermit).let { requireAdmissionOp(shared) }

        fun retireFailedScopingClaim(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
        ) {
            authenticate(candidatePermit)
            synchronized(lock) { check(Thread.currentThread() === managerThread.get() && shared.scoping.preparation === preparation) }
            val _ = requestScopingRelease(candidatePermit, preparation)
        }

        fun mayAwaitHelperSweep(candidatePermit: RuntimeOperationsPermit): Boolean = authenticate(candidatePermit).let { mayAwaitHelperSweepOp(shared) }

        fun mayReleaseScoping(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
        ): Boolean = authenticate(candidatePermit).let { mayReleaseScopingOp(shared, managerThread, preparation) }

        fun awaitConfinedSweep(
            candidatePermit: RuntimeOperationsPermit,
            deadline: Deadline,
        ) = authenticate(candidatePermit).let {
                awaitConfinedSweepFlow(shared, manager, managerThread, deadline) { runtimeOwner.awaitHelperSweep(deadline) }
            }

        fun awaitScopingDrainRelease(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
            deadline: Deadline,
        ) {
            authenticate(candidatePermit)
            if (shouldAwaitScopingDrainRelease(shared, preparation)) {
                requestScopingRelease(candidatePermit, preparation)?.get(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
            }
        }

        fun drainLegacy(
            candidatePermit: RuntimeOperationsPermit,
            deadline: Deadline,
        ): DrainReport = authenticate(candidatePermit).let { drainRuntime(shared, manager, managerThread, deadline) }

        private fun requestScopingRelease(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
        ): Future<*>? =
            authenticate(candidatePermit).let {
                requestScopingReleaseFlow(shared, opsState, manager, preparation) { runtimeOwner.releaseScopingOnManager(preparation) }
            }

        fun closeScopingPreparation(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
        ) = authenticate(candidatePermit).let {
                closeScopingPreparationFlow(shared, preparation, closeTimeout) { requestScopingRelease(candidatePermit, preparation) }
            }
    }

    public companion object {
        private val identities = AtomicLong()

        internal fun openForOwner(
            allowExecutableMappings: Boolean,
            environment: InstallationEnvironment,
            preparationTimeout: Duration,
            closeTimeout: Duration,
            permit: RuntimeOperationsPermit,
            baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
            checkedFactory: ((ManagedRuntime, RuntimeState, RuntimeOperationsPermit) -> CheckedOperations)? = null,
            onCreated: (ManagedRuntime) -> Unit = {},
        ): ManagedRuntime {
            val owner = ManagedRuntime(allowExecutableMappings, environment, preparationTimeout, closeTimeout, permit)
            owner.initializeForOwner(permit, checkedFactory)
            onCreated(owner)
            return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    owner.installOrdinaryBaseline(baseline)
                    owner
                },
                rollback = {
                    owner.drain(closeTimeout).let { if (it is DrainReport.Incomplete) throw IncompleteDrainException(it) }
                },
            )
        }

        /** Open during trusted platform-thread bootstrap using a [io.mazewall.enforcer.api.ProcessLockdown.Preset]. */
        @JvmStatic
        @JvmOverloads
        public fun open(
            preset: ProcessLockdown.Preset,
            preparationTimeout: Duration = DEFAULT_PREPARATION_TIMEOUT,
            closeTimeout: Duration = DEFAULT_CLOSE_TIMEOUT,
        ): ManagedRuntime = open(Policy(ProcessLockdown.builder(preset).buildSeccompPolicy()), preparationTimeout, closeTimeout)

        /** Creates a fluent [Builder] for configuring a [ManagedRuntime] from a baseline policy. */
        @JvmStatic
        public fun builder(baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>): Builder = Builder(baseline)

        /** Creates a fluent [Builder] for configuring a [ManagedRuntime] from a [ProcessLockdown.Preset]. */
        @JvmStatic
        public fun builder(preset: ProcessLockdown.Preset): Builder = Builder(Policy(ProcessLockdown.builder(preset).buildSeccompPolicy()))

        private val DEFAULT_PREPARATION_TIMEOUT: Duration = Duration.ofSeconds(10)
        private val DEFAULT_CLOSE_TIMEOUT: Duration = Duration.ofSeconds(10)

        /** Open during trusted platform-thread bootstrap, before entering a narrower worker domain. */
        @JvmStatic
        public fun open(
            baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
            preparationTimeout: Duration,
            closeTimeout: Duration,
        ): ManagedRuntime {
            val allowExecutableMappings = baseline.allowMmapExec
            validateOpenBaseline(allowExecutableMappings, baseline, preparationTimeout, closeTimeout)
            val owner = ManagedRuntime(allowExecutableMappings, preparationTimeout, closeTimeout)
            return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    owner.installOrdinaryBaseline(baseline)
                    owner
                },
                rollback = {
                    owner.drain(closeTimeout).let { if (it is DrainReport.Incomplete) throw IncompleteDrainException(it) }
                },
            )
        }
    }

    /** Fluent builder for opening a [ManagedRuntime] without adjacent bare [Duration] arguments. */
    public class Builder internal constructor(
        private val baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
    ) {
        private var preparationTimeout: Duration = DEFAULT_PREPARATION_TIMEOUT
        private var closeTimeout: Duration = DEFAULT_CLOSE_TIMEOUT

        public fun preparationTimeout(timeout: Duration): Builder = apply { this.preparationTimeout = timeout }

        public fun closeTimeout(timeout: Duration): Builder = apply { this.closeTimeout = timeout }

        public fun open(): ManagedRuntime = ManagedRuntime.open(baseline, preparationTimeout, closeTimeout)
    }

    private fun installOrdinaryBaseline(baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) = operations.installInitialBaseline(operationsPermit, baseline)

    internal fun matchesOriginalState(
        candidate: RuntimeState,
        candidateOps: RuntimeOperations?,
        permit: RuntimeOperationsPermit?,
    ): Boolean = candidate === shared && permit === operationsPermit && (candidateOps == null || candidateOps === operations)

    internal fun admitScopingPreparation(): ScopingPreparation = admitScopingPreparationFlow(shared, environment, manager, helperSweep, checkedOperations != null)

    internal fun attachScopingOwner(
        preparation: ScopingPreparation,
        owner: InstallationOwner,
    ) {
        synchronized(lock) {
            if (shared.scoping.checkedOrigin?.preparation !== preparation) {
                transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.Reserved(owner))
            } else {
                FailureBoundary
                    .captureThrowable {
                    attachCheckedScopingOwnerStep(shared, preparation, owner)
                }?.let { failure ->
                    shared.scoping.recordCheckedAttachmentFailure(failure)
                    shared.scoping.setCheckedUnknown(true)
                    throw failure
                }
            }
        }
    }

    internal val liveWorkerAdmission: LiveWorkerAdmission = BoundLiveWorkerAdmission(shared)

    internal interface LiveWorkerAdmission {
        fun reserve(
            preparation: ScopingPreparation,
            bootstrap: OwnedStackScopingBootstrap,
            domain: OwnedDomain,
            slot: LiveWorkerSlot,
        )
    }

    internal fun attachScopingEnrollment(
        preparation: ScopingPreparation,
        enrollment: Enrollment,
    ) = synchronized(lock) { transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.Enrolled(enrollment)) }

    internal fun attachSealedScopingOwner(
        preparation: ScopingPreparation,
        owner: InstallationOwner,
    ) = synchronized(lock) { transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.Sealed(owner)) }

    internal fun attachScopingCapture(
        preparation: ScopingPreparation,
        owner: InstallationOwner,
        frozen: FrozenStackScoping.Live,
        result: LiveSetup.Ready<PreparedStackScoping>,
    ) = synchronized(lock) { transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.Sealed(owner, frozen, result)) }

    internal fun publishScopingPreparation(
        preparation: ScopingPreparation,
        ready: ScopingPreparation.State.Ready,
    ): Boolean = publishScopingPreparationFlow(shared, preparation, ready)

    internal fun abandonScopingPreparation(
        preparation: ScopingPreparation,
        cause: Throwable? = null,
    ) = abandonScopingPreparationFlow(shared, checkedOperations, preparation, cause)

    internal fun closeScopingPreparation(preparation: ScopingPreparation) = operations.closeScopingPreparation(operationsPermit, preparation)

    /** Claims matching prepared scoping once; closing the wrapper does not revoke the domain, use [drain]. */
    internal fun prepare(
        policy: Policy<*, Uncompiled>,
        limits: DomainLimits,
        scoping: PreparedStackScoping,
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        return prepareScoping(policy, limits, scoping, defaultScopingEffects)
    }

    internal fun prepareScoping(
        policy: Policy<*, Uncompiled>,
        limits: DomainLimits,
        scoping: PreparedStackScoping,
        effects: ScopingTestEffects,
    ): InProcessDomain {
        val (preparation, task) = submitPreparedScopingClaim(
            this,
            shared,
            manager,
            policy,
            limits,
            scoping,
            scopingFailureBoundary::refuseMissingHelperSupport,
            effects.beforePolicySnapshot,
        ) { prep, carrier, def -> scopingFailureBoundary.executeScopingClaim(prep, carrier, def, limits, effects) }
        var preparedDomain: InProcessDomain? = null
        val cause = FailureBoundary.runCatchingAll(
            action = {
                effects.beforeWait()
                preparedDomain = task.get(preparationTimeout.toNanos(), TimeUnit.NANOSECONDS)
                null
            },
            onFailure = { failure ->
                when (failure) {
                    is InterruptedException -> {
                        Thread.currentThread().interrupt()
                        failure
                    }
                    is ExecutionException -> failure.cause ?: failure
                    else -> failure
                }
            },
        )
        if (cause == null) return checkNotNull(preparedDomain)
        throw scopingFailureBoundary.recordScopingWaitFailure(preparation, cause, effects.waitFailureObserver)
    }

    private class ScopingFailureBoundary(
        private val owner: ManagedRuntime,
        private val shared: RuntimeState,
        private val opsPermit: RuntimeOperationsPermit,
    ) {
        init {
            check(owner.matchesOriginalState(shared, null, opsPermit))
        }

        fun executeScopingClaim(
            preparation: ScopingPreparation,
            carrier: ScopingPreparation.ClaimProgress,
            definition: PolicyDefinition<*>,
            limits: DomainLimits,
            effects: ScopingTestEffects,
        ): InProcessDomain {
            var committed: OwnedDomain? = null
            var claimed = false
            var claimRecorded = false
            var domainPreparationStarted = false
            try {
                return FailureBoundary.runCatchingAll(
                    action = {
                        prepareScopingClaimResources(shared, preparation, carrier)
                        claimed = true
                        recordResourcesClaimedLocked(shared, preparation)
                        claimRecorded = true
                        val domain = prepareAndCommitScopingDomain(shared, owner.id, preparation, carrier, definition, limits, effects) { committed = it }
                        domainPreparationStarted = true
                        domain.prepare(Deadline.afterDuration(owner.preparationTimeout), effects.afterDomainCommit)
                        InProcessDomain(owner, domain, carrier.scoping.bootstrap.artifact.binding)
                    },
                    onFailure = { failure ->
                        if (claimed && !claimRecorded) {
                            FailureBoundary
                                .captureThrowable {
                                recordResourcesClaimedLocked(shared, preparation)
                            }?.let { recordFailure -> throw CleanupFailures.merge(failure, recordFailure) }
                        }
                        val committedDomain = committed
                        val retainedFailure = if (committedDomain != null && !domainPreparationStarted) {
                            FailureBoundary.foldFailure(failure) {
                                committedDomain.liveHelperRetirement.abortBeforePrepare()
                            } ?: failure
                        } else {
                            failure
                        }
                        throw finishFailedScopingClaim(preparation, committed, retainedFailure)
                    },
                )
            } finally {
                preparation.claimFinished.complete(Unit)
            }
        }

        fun refuseMissingHelperSupport(): Nothing = throw UnsupportedOperationException("Reviewed helper support is unavailable")

        private fun finishFailedScopingClaim(
            preparation: ScopingPreparation,
            domain: OwnedDomain?,
            failure: Throwable,
        ): Throwable =
            FailureBoundary.runCatchingAll(
                action = {
                    resolveFailedScopingClaimOrigin(
                        shared,
                        preparation,
                        domain,
                        failure,
                        { recordScopingWaitFailure(preparation, failure, noWaitFailureObserver) },
                        { owner.operations.retireFailedScopingClaim(opsPermit, preparation) },
                    )
                },
                onFailure = { problem -> CleanupFailures.merge(failure, problem) },
            )

        fun recordScopingWaitFailure(
            preparation: ScopingPreparation,
            failure: Throwable,
            observer: () -> Unit,
        ): Throwable {
            var result = invokeWaitFailureObserver(observer, failure)
            val (origin, effects) = beginScopingWaitFailureLocked(shared, preparation, failure, result)
            effects.filterIsInstance<ScopingPreparation.Effect.FailDomain>().forEach { effect ->
                result = invokeWaitFailureObserver(observer, result)
                result = FailureBoundary.foldFailure(result) {
                    effect.domain.fail(effect.cause)
                } ?: result
            }
            finishScopingWaitFailureLocked(shared, preparation, failure, result, origin)
            return result
        }

        private fun invokeWaitFailureObserver(
            observer: () -> Unit,
            prior: Throwable,
        ): Throwable = FailureBoundary.foldFailure(prior, observer) ?: prior
    }

    /** Prepare the exact externally reviewed implementation and retained resource acquisitions. */
    public fun prepare(
        artifact: ReviewedOperationArtifact,
        limits: DomainLimits,
        resources: PreparedOperationResources,
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        return prepareArtifactDomain(this, allowExecutableMappings, artifact, limits, resources) { def, lim, art, res -> prepareDefinition(def, lim, art, res) }
    }

    internal fun prepareConfinedRead(
        artifact: ReviewedOperationArtifact,
        limits: DomainLimits,
        resources: PreparedOperationResources,
        context: SupervisorContext,
        support: List<ReviewedHelperSupport>,
        lifetime: HelperSupportLifetime,
        observations: HelperSecurityObservation = HelperSecurityObservation(),
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        val configuration = validateConfinedReadConfiguration(allowExecutableMappings, artifact, resources, context, support, lifetime, observations)
        return InProcessDomain(this, prepareDefinition(configuration.policy.definition.frozenCopy(), limits, artifact, resources, confined = configuration).resource, artifact.binding)
    }

    public fun prepare(
        policy: Policy<*, Uncompiled>,
        limits: DomainLimits,
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        return prepareDefinition(policy.definition.frozenCopy(), limits)
    }

    /** Capture custom supervision handlers once on this trusted caller, before readiness. */
    public fun prepare(
        policy: Policy<*, Uncompiled>,
        limits: DomainLimits,
        scopingPolicy: StacktraceScopingPolicy,
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        requireUnrestrictedBootstrapState()
        return prepareDefinition(policy.definition.frozenCopy(), limits, frozenScoping = FrozenStackScoping.Legacy(scopingPolicy))
    }

    internal fun prepareDefinition(
        definition: PolicyDefinition<*>,
        limits: DomainLimits,
        artifact: ReviewedOperationArtifact? = null,
        resources: PreparedOperationResources? = null,
        frozenScoping: FrozenStackScoping.Legacy = FrozenStackScoping.Legacy(DefaultStacktraceScopingPolicy),
        confined: ConfinedHelperConfiguration? = null,
    ): InProcessDomain {
        io.mazewall.seccomp.WxRuntimeGuard
            .requireSupported(definition.allowMmapExec, "ManagedRuntime.prepare")
        requireUnrestrictedBootstrapState()
        val resourceRef = AtomicReference<OwnedDomain?>()
        val task = synchronized(lock) {
            requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
            if (confined == null) {
                check(!helperSweep.mode) { "Confined runtime cannot mix legacy domains" }
            } else {
                check(!helperSweep.mode && shared.preparations == 0 && shared.domains.isEmpty()) { "Confined runtime requires one exclusive preparation" }
                helperSweep.mode = true
            }
            shared.preparations++
            var submitted = false
            try {
                val createdRef = AtomicReference<FutureTask<InProcessDomain>?>()
                val created = FutureTask {
                    try {
                        FailureBoundary.runCatchingAll(
                            action = { prepareOnManager(definition, limits, artifact, resources, frozenScoping, confined, resourceRef) },
                            onFailure = { failure ->
                                if (createdRef.get()?.isCancelled == true) {
                                    firstFatalError(failure)?.let { fatal ->
                                        shared.helperDrainFailure.updateAndGet { existing -> CleanupFailures.merge(existing, fatal) }
                                    }
                                }
                                throw failure
                            },
                        )
                    } finally {
                        synchronized(lock) { shared.preparations-- }
                    }
                }
                createdRef.set(created)
                activePreparation.set(created)
                manager.execute(created)
                submitted = true
                created
            } finally {
                if (!submitted) shared.preparations--
            }
        }
        return FailureBoundary.runCatchingAll(
            action = { awaitPreparation(task, preparationTimeout) },
            onFailure = { failure ->
                resourceRef.get()?.fail(failure)
                throw failure
            },
        )
    }

    private fun initializeForOwner(
        permit: RuntimeOperationsPermit,
        checkedFactory: ((ManagedRuntime, RuntimeState, RuntimeOperationsPermit) -> CheckedOperations)?,
    ) {
        shared.phase = ManagedRuntimePhase.Bootstrapping
        checkedFactory?.let { checkedOperations = it(this, shared, permit) }
    }

    private fun prepareOnManager(
        definition: PolicyDefinition<*>,
        limits: DomainLimits,
        artifact: ReviewedOperationArtifact?,
        resources: PreparedOperationResources?,
        frozenScoping: FrozenStackScoping.Legacy,
        confined: ConfinedHelperConfiguration?,
        resourceRef: AtomicReference<OwnedDomain?>,
    ): InProcessDomain =
        prepareDomainOnManager(
            DomainPreparationRequest(
                context = DomainPreparationContext(this, shared, id, environment, preparationTimeout),
                definition = definition,
                limits = limits,
                artifact = artifact,
                resources = resources,
                frozenScoping = frozenScoping,
                confined = confined,
                resourceRef = resourceRef,
            ),
        )

    /** Capture declared metadata now, outside lifecycle locks and before submission/admission. */
    public fun <T> captureInvocation(
        domain: InProcessDomain,
        contexts: InvocationContextBridge,
        action: Callable<T>,
    ): Callable<T> {
        operations.requireAdmission(operationsPermit)
        return captureInvocationFlow(this, domain, contexts, action)
    }

    public fun <T> submit(
        domain: InProcessDomain,
        action: Callable<T>,
    ): InvocationHandle<T> {
        val (immediate, validation) = prepareDomainSubmissionValidation(this, shared, manager, domain, action)
        if (immediate != null) return immediate
        FailureBoundary
            .captureThrowable {
            awaitPreparation(checkNotNull(validation), preparationTimeout)
        }?.let { failure ->
            domain.resource.fail(failure)
            throw failure
        }
        return submitWithRuntimeAdmission(shared, domain.resource, action)
    }

    internal fun diagnostics(domain: InProcessDomain): ExecutionDiagnostics = readDomainDiagnostics(this, shared, domain)

    internal fun <T> callContained(
        domain: InProcessDomain,
        action: Callable<T>,
    ): T =
        when (resolveCallContainedTransition(this, shared, domain)) {
            ExecutionTransition.Dispatch -> awaitInvocation(submit(domain, action))
            ExecutionTransition.InlineCurrentWorker -> if (!domain.resource.permitsInlineContinuation()) rejectTransition() else callInline(action)
            ExecutionTransition.Reject -> rejectTransition()
        }

    internal fun <T> callInlineForTest(
        permit: RuntimeOperationsPermit,
        action: Callable<T>,
    ): T {
        check(permit === operationsPermit)
        return callInline(action)
    }

    private fun <T> callInline(action: Callable<T>): T =
        FailureBoundary.runCatchingAll(
            action = {
                RuntimeWorkerContext.invocation?.refuseUnhealthyInstallation()
                action.call()
            },
            onFailure = { bodyFailure ->
                val classified = containmentFailureForCaller(bodyFailure)
                val invocation = RuntimeWorkerContext.invocation
                if (classified is Error) {
                    invocation?.retainInlineFatal(classified)
                } else if (classified is ContainmentViolationException) {
                    invocation?.recordObservedFailure(classified)
                }
                throw classified
            },
        )

    public fun drain(timeout: Duration): DrainReport =
        executeDrain(shared, Deadline.afterDuration(timeout), { helperSweep.mode }, legacyDrainBoundary::drainConfined) { operations.drainLegacy(operationsPermit, it) }

    internal fun awaitHelperSweep(deadline: Deadline): Future<*>? =
        awaitHelperSweepFlow(shared, manager, lock, helperSweep, helperDrainFailure, deadline, { operations.mayAwaitHelperSweep(operationsPermit) }, ::retainHelperDrainFailure, environment.native)

    private fun releaseScopingOnManager(preparation: ScopingPreparation) =
        releaseScopingOnManagerFlow(
            shared,
            preparation,
            lock,
            { operations.mayReleaseScoping(operationsPermit, preparation) },
            ::runNativeScopingReleaseSteps,
            ::releaseCarrierHelper,
            ::rethrowScopingFailure,
        )

    override fun close() {
        when (val report = drain(closeTimeout)) {
            DrainReport.Complete -> Unit
            is DrainReport.Incomplete -> throw IncompleteDrainException(report)
        }
    }
}
