package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.enforcer.internal.containmentFailureForCaller
import io.mazewall.enforcer.internal.execution.*
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.platform.engine.Enrollment
import io.mazewall.platform.engine.InstallationOwner
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.fd.CleanupFailures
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
public class ManagedRuntime private constructor(
    public val runtime: RuntimeProfile,
    private val environment: InstallationEnvironment,
    private val preparationTimeout: Duration,
    private val closeTimeout: Duration,
    legacyAcquisitionEffects: LegacyAcquisitionEffects,
    private val operationsPermit: RuntimeOperationsPermit,
) : AutoCloseable {
    private constructor(runtime: RuntimeProfile, environment: InstallationEnvironment, preparationTimeout: Duration, closeTimeout: Duration, effects: LegacyAcquisitionEffects) :
        this(runtime, environment, preparationTimeout, closeTimeout, effects, RuntimeOperationsPermit())

    private constructor(canonical: CanonicalAcquisition, permit: RuntimeOperationsPermit, preparationTimeout: Duration, closeTimeout: Duration) :
        this(
            RuntimeProfile.HOTSPOT_JIT.also { check(canonical.permitsBootstrap(permit)) },
            canonical.captureEnvironment(permit),
            preparationTimeout,
            closeTimeout,
            defaultLegacyAcquisitionEffects,
            permit,
        ) {
        canonical.checkedAssociation(permit)?.let { checkedOperations = CheckedOperationsImpl(this, shared, it, permit) }
        shared.phase = ManagedRuntimePhase.Bootstrapping
    }

    private constructor(runtime: RuntimeProfile, environment: InstallationEnvironment, preparationTimeout: Duration, closeTimeout: Duration) :
        this(runtime, environment, preparationTimeout, closeTimeout, defaultLegacyAcquisitionEffects)

    private constructor(runtime: RuntimeProfile, preparationTimeout: Duration, closeTimeout: Duration) :
        this(runtime, InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL), preparationTimeout, closeTimeout) {
        shared.phase = ManagedRuntimePhase.Bootstrapping
    }

    internal var checkedOperations: CheckedOperations? = null
        private set

    internal class RuntimeState {
        val lock = Any()
        var phase: ManagedRuntimePhase = ManagedRuntimePhase.Open
        val domains = LinkedHashMap<Long, OwnedDomain>()
        var preparations = 0
        var scopingPreparation: ScopingPreparation? = null
        var checkedPreparation: ScopingPreparation? = null
        var checkedProducer: Thread? = null
        var checkedClaimed = false

        @Volatile var checkedAttachPhase: CheckedAttachPhase = CheckedAttachPhase.Awaiting

        val checkedRawOwner: InstallationOwner?
            get() = (checkedAttachPhase as? CheckedAttachPhase.RawRetained)?.rawOwner

        @Volatile var checkedRawFailure: Throwable? = null

        @Volatile var checkedAttachmentFailure: Throwable? = null

        @Volatile var checkedNotificationFailure: Throwable? = null
        var checkedUnknown = false
        val helperDrainFailure = AtomicReference<Throwable?>()
        var nextGeneration = 0L
    }

    private val shared = RuntimeState()
    private val lock = shared.lock
    private val id = identities.incrementAndGet()
    private val legacyOwnershipKey = LegacyOwnershipKey()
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
    private val helperSweep = HelperSweepController(shared, manager)
    private val operations = RuntimeOperations(this, shared, operationsPermit, manager, managerThread, environment, preparationTimeout, closeTimeout, runtime)
    internal val canonicalOps: CanonicalRuntimeOps get() = operations.canonicalBridge
    private val scopingFailureBoundary = ScopingFailureBoundary(this, shared, operationsPermit)
    private val legacyControl = RuntimeLegacyControl(
        this,
        shared,
        legacyOwnershipKey,
        lock,
        manager,
        managerThread,
        environment,
        legacyAcquisitionEffects,
        operationsPermit,
        operations::legacyGenerationOperation,
    )
    private val legacyEnv = LegacyRuntimeEnv(this, shared, legacyControl, legacyOwnershipKey, manager, managerThread, environment, legacyAcquisitionEffects, id)
    private val legacyDrainBoundary = DrainBoundary(
        this,
        shared,
        legacyControl,
        managerThread,
        operationsPermit,
        operations::awaitConfinedSweep,
        operations::managerTerminated,
        operations::awaitScopingDrainRelease,
    )

    internal class RuntimeOperations(
        private val runtimeOwner: ManagedRuntime,
        private val shared: RuntimeState,
        private val permit: RuntimeOperationsPermit,
        private val manager: ThreadPoolExecutor,
        private val managerThread: AtomicReference<Thread?>,
        private val environment: InstallationEnvironment,
        private val preparationTimeout: Duration,
        private val closeTimeout: Duration,
        private val runtime: RuntimeProfile,
    ) {
        private val lock = shared.lock
        private val opsState = RuntimeOperationsState()
        internal val canonicalBridge = CanonicalRuntimeOps(runtimeOwner, shared, permit, this, opsState, manager, managerThread, ::authenticate, ::canonicalSubmit)

        private fun authenticate(candidatePermit: RuntimeOperationsPermit) {
            check(candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, this, candidatePermit))
        }

        // The original manager records any failure before the waiting owner observes its outcome.
        @Suppress("TooGenericExceptionCaught")
        fun canonicalSubmit(
            candidatePermit: RuntimeOperationsPermit,
            owner: CanonicalAcquisition,
        ) {
            authenticate(candidatePermit)
            val task = FutureTask {
                check(canonicalBridge.isCanonicalManager(candidatePermit, owner))
                if (owner.entered(runtimeOwner)) {
                    try {
                        installBaselineOnManager(environment, Policy.NO_EXEC_HOTSPOT)
                        owner.finished(runtimeOwner, null)
                    } catch (failure: Throwable) {
                        owner.finished(runtimeOwner, failure)
                    }
                }
            }
            enqueueCanonicalTaskOp(shared, opsState, owner, task, manager) { owner.returned(runtimeOwner) }
        }

        fun installInitialBaseline(
            candidatePermit: RuntimeOperationsPermit,
            baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
        ) = authenticate(candidatePermit).let {
                installInitialBaselineFlow(shared, opsState, runtime, preparationTimeout, closeTimeout, baseline) {
                    manager.submit(Callable { installInitialBaselineOnManager(candidatePermit, baseline) })
                }
            }

        fun installInitialBaselineOnManager(
            candidatePermit: RuntimeOperationsPermit,
            baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
        ) {
            authenticate(candidatePermit)
            check(candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, this, candidatePermit) && reserveBaselineDispatchOp(shared, opsState, managerThread, null))
            installBaselineOnManager(environment, baseline)
        }

        fun managerTerminated(candidatePermit: RuntimeOperationsPermit): Boolean =
            candidatePermit === permit && runtimeOwner.matchesOriginalState(shared, this, candidatePermit) && manager.isTerminated

        fun requireAdmission(candidatePermit: RuntimeOperationsPermit) = authenticate(candidatePermit).let { requireAdmissionOp(shared) }

        fun retireFailedScopingClaim(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
        ) {
            authenticate(candidatePermit)
            synchronized(lock) { check(Thread.currentThread() === managerThread.get() && shared.scopingPreparation === preparation) }
            requestScopingRelease(candidatePermit, preparation)
        }

        fun mayAwaitHelperSweep(
            candidatePermit: RuntimeOperationsPermit,
            control: RuntimeLegacyControl,
        ): Boolean = authenticate(candidatePermit).let { mayAwaitHelperSweepOp(shared, runtimeOwner.legacyControl, control) }

        fun mayReleaseScoping(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
        ): Boolean = authenticate(candidatePermit).let { mayReleaseScopingOp(shared, managerThread, preparation) }

        fun awaitConfinedSweep(
            candidatePermit: RuntimeOperationsPermit,
            control: RuntimeLegacyControl,
            deadline: Deadline,
        ) = authenticate(candidatePermit).let {
                awaitConfinedSweepFlow(shared, runtimeOwner.legacyControl, control, manager, managerThread, deadline) { runtimeOwner.awaitHelperSweep(control, deadline) }
            }

        fun awaitScopingDrainRelease(
            candidatePermit: RuntimeOperationsPermit,
            control: RuntimeLegacyControl,
            preparation: ScopingPreparation,
            deadline: Deadline,
        ) {
            authenticate(candidatePermit)
            if (shouldAwaitScopingDrainRelease(shared, runtimeOwner.legacyControl, control, preparation)) {
                requestScopingRelease(candidatePermit, preparation)?.get(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
            }
        }

        fun drainLegacy(
            candidatePermit: RuntimeOperationsPermit,
            deadline: Deadline,
        ): DrainReport =
            authenticate(candidatePermit).let {
                drainLegacyWithCanonicalOp(shared, opsState, manager, managerThread, runtimeOwner.legacyControl, runtimeOwner, deadline) { owner, task ->
                    canonicalBridge.matchesDiscardedCanonical(candidatePermit, owner, task)
                }
            }

        private fun requestScopingRelease(
            candidatePermit: RuntimeOperationsPermit,
            preparation: ScopingPreparation,
        ): Future<*>? =
            authenticate(candidatePermit).let {
                requestScopingReleaseFlow(shared, opsState, manager, preparation) { runtimeOwner.releaseScopingOnManager(preparation) }
            }

        fun legacyGenerationOperation(
            candidatePermit: RuntimeOperationsPermit,
            candidate: LegacyAcquisition,
            candidateKey: LegacyOwnershipKey,
            action: LegacyGenerationAction,
        ): Long =
            synchronized(lock) {
                authenticate(candidatePermit)
                executeLegacyGenerationOperation(shared, runtimeOwner.legacyControl, candidate, candidateKey, action)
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

        internal fun newCanonicalAcquisition(): CanonicalAcquisition = CanonicalAcquisition()

        internal fun newCanonicalAcquisition(request: CheckedBootstrapRequest?): CanonicalAcquisition = CanonicalAcquisition(request)

        internal fun openCanonical(
            canonical: CanonicalAcquisition,
            permit: RuntimeOperationsPermit,
            preparationTimeout: Duration,
            closeTimeout: Duration,
        ): ManagedRuntime = ManagedRuntime(canonical, permit, preparationTimeout, closeTimeout)

        /** Open during trusted platform-thread bootstrap, before entering a narrower worker domain. */
        @JvmStatic
        @Suppress("TooGenericExceptionCaught") // startup resource boundary drains before preserving original native/fatal failure
        public fun open(runtime: RuntimeProfile, baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>, preparationTimeout: Duration, closeTimeout: Duration): ManagedRuntime {
            validateOpenBaseline(runtime, baseline, preparationTimeout, closeTimeout)
            val owner = ManagedRuntime(runtime, preparationTimeout, closeTimeout)
            try {
                owner.installOrdinaryBaseline(baseline)
            } catch (startupFailure: Exception) {
                owner.drain(closeTimeout).let { if (it is DrainReport.Incomplete) startupFailure.addSuppressed(IncompleteDrainException(it)) }
                throw startupFailure
            } catch (startupFatal: Error) {
                owner.drain(closeTimeout).let { if (it is DrainReport.Incomplete) startupFatal.addSuppressed(IncompleteDrainException(it)) }
                throw startupFatal
            }
            return owner
        }
    }

    private fun installOrdinaryBaseline(baseline: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) = operations.installInitialBaseline(operationsPermit, baseline)

    internal fun matchesOriginalState(
        candidate: RuntimeState,
        candidateOps: Any?,
        permit: RuntimeOperationsPermit?,
    ): Boolean = candidate === shared && permit === operationsPermit && (candidateOps == null || candidateOps === operations)

    internal fun admitScopingPreparation(): ScopingPreparation = admitScopingPreparationFlow(shared, environment, manager, helperSweep, checkedOperations != null)

    @Suppress("TooGenericExceptionCaught") // Retain uncertain attachment failures before rethrowing.
    internal fun attachScopingOwner(preparation: ScopingPreparation, owner: InstallationOwner) {
        synchronized(lock) {
            if (shared.checkedPreparation !== preparation) {
                transitionScoping(shared.scopingPreparation, preparation, ScopingPreparation.Event.Reserved(owner))
            } else {
                try {
                    attachCheckedScopingOwnerStep(shared, preparation, owner)
                } catch (failure: Throwable) {
                    if (shared.checkedAttachmentFailure == null) shared.checkedAttachmentFailure = failure
                    shared.checkedUnknown = true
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
    ) = synchronized(lock) { transitionScoping(shared.scopingPreparation, preparation, ScopingPreparation.Event.Enrolled(enrollment)) }

    internal fun attachSealedScopingOwner(
        preparation: ScopingPreparation,
        owner: InstallationOwner,
    ) = synchronized(lock) { transitionScoping(shared.scopingPreparation, preparation, ScopingPreparation.Event.Sealed(owner)) }

    internal fun attachScopingCapture(
        preparation: ScopingPreparation,
        owner: InstallationOwner,
        frozen: FrozenStackScoping.Live,
        result: LiveSetup.Ready<PreparedStackScoping>,
    ) = synchronized(lock) { transitionScoping(shared.scopingPreparation, preparation, ScopingPreparation.Event.Sealed(owner, frozen, result)) }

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
    public fun prepare(
        policy: Policy<*, Uncompiled>,
        limits: DomainLimits,
        scoping: PreparedStackScoping,
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        return prepareScoping(policy, limits, scoping, defaultScopingEffects)
    }

    @Suppress("TooGenericExceptionCaught") // A failed wait must retain its original cause without cancelling accepted work.
    private fun prepareScoping(policy: Policy<*, Uncompiled>, limits: DomainLimits, scoping: PreparedStackScoping, effects: ScopingTestEffects): InProcessDomain {
        val (preparation, task) = submitPreparedScopingClaim(
            this,
            shared,
            manager,
            policy,
            limits,
            scoping,
            scopingFailureBoundary::refuseMissingHelperSupport,
        ) { prep, carrier, def -> scopingFailureBoundary.executeScopingClaim(prep, carrier, def, limits, effects) }
        val cause = try {
            effects.beforeWait()
            return task.get(preparationTimeout.toNanos(), TimeUnit.NANOSECONDS)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            interrupted
        } catch (failed: ExecutionException) {
            failed.cause ?: failed
        } catch (failure: Throwable) {
            failure
        }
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

        @Suppress("TooGenericExceptionCaught") // Every claim failure retains acquired originals before quiescence and rethrows.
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
                prepareScopingClaimResources(shared, preparation, carrier)
                claimed = true
                recordResourcesClaimedLocked(shared, preparation)
                claimRecorded = true
                val domain = prepareAndCommitScopingDomain(shared, owner.id, preparation, carrier, definition, limits, effects) { committed = it }
                domainPreparationStarted = true
                domain.prepare(Deadline.afterDuration(owner.preparationTimeout), effects.afterDomainCommit)
                return InProcessDomain(owner, domain, carrier.scoping.bootstrap.artifact.binding)
            } catch (failure: Throwable) {
                if (claimed && !claimRecorded) {
                    try {
                        recordResourcesClaimedLocked(shared, preparation)
                    } catch (recordFailure: Throwable) {
                        throw CleanupFailures.merge(failure, recordFailure)
                    }
                }
                var retainedFailure = failure
                val committedDomain = committed
                if (committedDomain != null && !domainPreparationStarted) {
                    try {
                        committedDomain.liveHelperRetirement.abortBeforePrepare()
                    } catch (cleanupFailure: Throwable) {
                        retainedFailure = CleanupFailures.merge(retainedFailure, cleanupFailure)
                    }
                }
                throw finishFailedScopingClaim(preparation, committed, retainedFailure)
            } finally {
                preparation.claimFinished.complete(Unit)
            }
        }

        fun refuseMissingHelperSupport(): Nothing = throw UnsupportedOperationException("Reviewed helper support is unavailable")

        @Suppress("TooGenericExceptionCaught") // Preserve original claim failure while retaining cleanup failures.
        private fun finishFailedScopingClaim(preparation: ScopingPreparation, domain: OwnedDomain?, failure: Throwable): Throwable =
            try {
                resolveFailedScopingClaimOrigin(
                    shared,
                    preparation,
                    domain,
                    failure,
                    { recordScopingWaitFailure(preparation, failure, noWaitFailureObserver) },
                    { owner.operations.retireFailedScopingClaim(opsPermit, preparation) },
                )
            } catch (problem: Throwable) {
                CleanupFailures.merge(failure, problem)
            }

        @Suppress("TooGenericExceptionCaught") // A reserved exact-domain failure must preserve any handler failure.
        fun recordScopingWaitFailure(
            preparation: ScopingPreparation,
            failure: Throwable,
            observer: () -> Unit,
        ): Throwable {
            var result = invokeWaitFailureObserver(observer, failure)
            val (origin, effects) = beginScopingWaitFailureLocked(shared, preparation, failure, result)
            effects.filterIsInstance<ScopingPreparation.Effect.FailDomain>().forEach { effect ->
                result = invokeWaitFailureObserver(observer, result)
                try {
                    effect.domain.fail(effect.cause)
                } catch (problem: Throwable) {
                    result = CleanupFailures.merge(result, problem)
                }
            }
            finishScopingWaitFailureLocked(shared, preparation, failure, result, origin)
            return result
        }

        @Suppress("TooGenericExceptionCaught") // Observer failure cannot replace or prevent the original failure transaction.
        private fun invokeWaitFailureObserver(observer: () -> Unit, prior: Throwable): Throwable =
            try {
                observer()
                prior
            } catch (failure: Throwable) {
                CleanupFailures.merge(prior, failure)
            }
    }

    /** Prepare configured review metadata. Actual implementation identity requires the resource-owner overload. */
    public fun prepare(
        artifact: ReviewedOperationArtifact,
        limits: DomainLimits,
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        return prepareArtifactDomain(this, runtime, artifact, limits, null) { def, lim, art, res -> prepareDefinition(def, lim, art, res) }
    }

    /** Prepare the exact externally reviewed implementation and retained resource acquisitions. */
    public fun prepare(
        artifact: ReviewedOperationArtifact,
        limits: DomainLimits,
        resources: PreparedOperationResources,
    ): InProcessDomain {
        operations.requireAdmission(operationsPermit)
        return prepareArtifactDomain(this, runtime, artifact, limits, resources) { def, lim, art, res -> prepareDefinition(def, lim, art, res) }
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
        val configuration = validateConfinedReadConfiguration(runtime, artifact, resources, context, support, lifetime, observations)
        return InProcessDomain(this, prepareDefinition(configuration.policy.definition.frozenCopy(), limits, artifact, resources, confined = configuration).resource, artifact.binding)
    }

    @Suppress("TooGenericExceptionCaught") // preparation boundary retires its generation and preserves original failure
    public fun prepare(policy: Policy<*, Uncompiled>, limits: DomainLimits): InProcessDomain {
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

    @Suppress("TooGenericExceptionCaught") // preparation boundary retains manager-owned resources until physical retirement
    private fun prepareDefinition(
        definition: PolicyDefinition<*>,
        limits: DomainLimits,
        artifact: ReviewedOperationArtifact? = null,
        resources: PreparedOperationResources? = null,
        frozenScoping: FrozenStackScoping.Legacy = FrozenStackScoping.Legacy(DefaultStacktraceScopingPolicy),
        confined: ConfinedHelperConfiguration? = null,
    ): InProcessDomain {
        val resourceRef = AtomicReference<OwnedDomain?>()
        val request = LegacyAcquisitionRequest(definition, limits, artifact, resources, frozenScoping, confined, resourceRef, legacyEnv.domainThreadPrefix())
        val (acquisition, prepared) = legacyEnv.submit(request, helperSweep.mode, { helperSweep.mode = true }, ::prepareOnManager)
        return try {
            awaitLegacyPreparation(prepared, preparationTimeout, acquisition)
        } catch (preparationFailure: Exception) {
            resourceRef.get()?.fail(preparationFailure)
            throw preparationFailure
        } catch (preparationFatal: Error) {
            resourceRef.get()?.fail(preparationFatal)
            throw preparationFatal
        }
    }

    @Suppress("TooGenericExceptionCaught") // manager resource boundary retires preparation on every original failure
    private fun prepareOnManager(acquisition: LegacyAcquisition): InProcessDomain {
        synchronized(lock) {
            requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
            legacyControl.attach(acquisition)
        }
        val resource = acquisition.acquireAndCommit()
        return try {
            resource.prepare(Deadline.afterDuration(preparationTimeout))
            synchronized(lock) { requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open) }
            InProcessDomain(this, resource)
        } catch (preparationFailure: Throwable) {
            resource.fail(preparationFailure)
            throw preparationFailure
        }
    }

    /** Capture declared metadata now, outside lifecycle locks and before submission/admission. */
    public fun <T> captureInvocation(
        domain: InProcessDomain,
        contexts: InvocationContextBridge,
        action: Callable<T>,
    ): Callable<T> {
        operations.requireAdmission(operationsPermit)
        return captureInvocationFlow(this, domain, contexts, action)
    }

    @Suppress("TooGenericExceptionCaught") // failed resource revalidation quarantines this generation and rethrows original failure
    public fun <T> submit(domain: InProcessDomain, action: Callable<T>): InvocationHandle<T> {
        val (immediate, validation) = prepareDomainSubmissionValidation(this, shared, manager, domain, action)
        if (immediate != null) return immediate
        try {
            awaitPreparation(checkNotNull(validation), preparationTimeout)
        } catch (failure: Throwable) {
            domain.resource.fail(failure)
            throw failure
        }
        return synchronized(lock) {
            requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open, domain.resource)
            domain.resource.submit(action)
        }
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

    @Suppress("TooGenericExceptionCaught") // nested body boundary uses canonical classification and retains observed enforcement failure
    private fun <T> callInline(action: Callable<T>): T =
        try {
            RuntimeWorkerContext.invocation?.refuseUnhealthyInstallation()
            action.call()
        } catch (bodyFailure: Throwable) {
            val classified = containmentFailureForCaller(bodyFailure)
            val invocation = RuntimeWorkerContext.invocation
            if (classified is Error) {
                invocation?.retainInlineFatal(classified)
            } else if (classified is ContainmentViolationException) {
                invocation?.recordObservedFailure(classified)
            }
            throw classified
        }

    public fun drain(timeout: Duration): DrainReport =
        executeDrain(shared, legacyControl, Deadline.afterDuration(timeout), { helperSweep.mode }, legacyDrainBoundary::drainConfined) { operations.drainLegacy(operationsPermit, it) }

    internal fun matchesLegacyControl(
        key: LegacyOwnershipKey,
        candidate: LegacyControlOps,
    ): Boolean = key === legacyOwnershipKey && candidate === legacyControl

    @Suppress("TooGenericExceptionCaught") // The manager must retain a detached sweep's fatal failure before its future completes.
    private fun awaitHelperSweep(control: RuntimeLegacyControl, deadline: Deadline): Future<*>? =
        helperSweep.awaitSweep(deadline, { operations.mayAwaitHelperSweep(operationsPermit, control) }) { retry, liveRetryEligible ->
            FutureTask {
                try {
                    executeConfinedSweep(shared, manager, deadline, retry, liveRetryEligible) { res ->
                        try {
                            res.retryConfinedRetirement(ConfinedDeadline.mint(environment.native, deadline::remainingNanos))
                        } catch (failure: Exception) {
                            retainHelperDrainFailure(lock, helperDrainFailure, failure)
                        }
                    }
                } catch (failure: Throwable) {
                    retainHelperDrainFailure(lock, helperDrainFailure, failure)
                    throw failure
                }
            }
        }

    @Suppress("TooGenericExceptionCaught")
    private fun releaseScopingOnManager(preparation: ScopingPreparation) {
        var progress = claimRetainedForScopingRelease(shared, preparation) { operations.mayReleaseScoping(operationsPermit, preparation) }
        var fatalFailure: Error? = null
        try {
            progress = runNativeScopingReleaseSteps(progress)
            val helperResult = releaseCarrierHelper(progress)
            progress = helperResult.first
            fatalFailure = helperResult.second
            if (canReleaseScopingLandlock(progress)) {
                try {
                    progress.landlock?.close()
                    progress = progress.copy(landlockStep = ScopingPreparation.ReleaseStep.Complete)
                } catch (failure: Throwable) {
                    progress = markScopingLandlockUnknown(progress, failure)
                    fatalFailure = (failure as? Error) ?: fatalFailure
                }
            }
            if (progress.step == ScopingPreparation.ReleaseStage.RESOURCES) {
                try {
                    closeRetainedScopingResources(progress)
                    progress = progress.copy(step = ScopingPreparation.ReleaseStage.SETTLED, resourceStep = ScopingPreparation.ReleaseStep.Complete)
                } catch (failure: Throwable) {
                    progress = markScopingResourceUnknown(progress, failure)
                    fatalFailure = (failure as? Error) ?: fatalFailure
                }
            }
        } catch (failure: Throwable) {
            progress = markScopingNativeUnknown(progress, failure)
            fatalFailure = (failure as? Error) ?: fatalFailure
        } finally {
            val effects = synchronized(lock) { transitionScoping(shared.scopingPreparation, preparation, ScopingPreparation.Event.ReleaseCompleted(progress)) }
            check(ScopingPreparation.Effect.Notify in effects)
        }
        rethrowScopingFailure(fatalFailure)
    }

    override fun close() {
        when (val report = drain(closeTimeout)) {
            DrainReport.Complete -> Unit
            is DrainReport.Incomplete -> throw IncompleteDrainException(report)
        }
    }
}

@Suppress("TooGenericExceptionCaught") // Preserve original fatal, Unknown, cause and interruption history.
private fun releaseCarrierHelper(initial: ScopingPreparation.Retained): Pair<ScopingPreparation.Retained, Error?> {
    if (initial.step != ScopingPreparation.ReleaseStage.RESOURCES || initial.helperStep != ScopingPreparation.ReleaseStep.NotAttempted) return initial to null
    return try {
        initial.helperCapture?.close()
        initial.copy(helperStep = ScopingPreparation.ReleaseStep.Complete) to null
    } catch (fatal: Error) {
        initial.copy(
            step = ScopingPreparation.ReleaseStage.RESOURCES_UNKNOWN,
            helperStep = ScopingPreparation.ReleaseStep.Unknown,
            failure = CleanupFailures.merge(initial.failure, fatal),
        ) to fatal
    } catch (failure: Throwable) {
        initial.copy(
            step = ScopingPreparation.ReleaseStage.RESOURCES_UNKNOWN,
            helperStep = ScopingPreparation.ReleaseStep.Unknown,
            failure = CleanupFailures.merge(initial.failure, failure),
        ) to null
    }
}
