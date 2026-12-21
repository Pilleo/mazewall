package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.execution.ExecutionTransitionException
import io.mazewall.enforcer.api.execution.InProcessDomain
import io.mazewall.enforcer.api.execution.InvocationHandle
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.platform.lifecycle.Deadline
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

internal val noWaitFailureObserver: () -> Unit = {}

internal class LegacyAcquisitionEffects(
    val afterTypedStore: () -> Unit,
    val beforeRollbackDispatch: () -> Unit,
    val afterGenerationReserved: () -> Unit,
    val afterPathStore: () -> Unit,
) {
    constructor(
        afterTypedStore: () -> Unit,
        beforeRollbackDispatch: () -> Unit,
        afterGenerationReserved: () -> Unit,
    ) : this(afterTypedStore, beforeRollbackDispatch, afterGenerationReserved, noWaitFailureObserver)

    constructor(
        afterTypedStore: () -> Unit,
        beforeRollbackDispatch: () -> Unit,
    ) : this(afterTypedStore, beforeRollbackDispatch, noWaitFailureObserver, noWaitFailureObserver)
}

internal val defaultLegacyAcquisitionEffects = LegacyAcquisitionEffects(noWaitFailureObserver, noWaitFailureObserver)

internal class LegacyAcquisitionRequest(
    val definition: PolicyDefinition<*>,
    val limits: io.mazewall.enforcer.api.execution.DomainLimits,
    val artifact: ReviewedOperationArtifact?,
    val operation: PreparedOperationResources?,
    val frozenScoping: FrozenStackScoping.Legacy,
    val confined: ConfinedHelperConfiguration?,
    val resourceRef: AtomicReference<OwnedDomain?>,
    val namePrefix: String,
)

internal interface LegacyControlOps {
    fun contextMatches(
        key: LegacyOwnershipKey,
        candidateGate: Any,
        candidateManager: ThreadPoolExecutor,
        candidateEnvironment: InstallationEnvironment,
        candidateEffects: LegacyAcquisitionEffects,
    ): Boolean

    fun isCurrent(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ): Boolean

    fun isOnManager(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ): Boolean

    fun matchesDirectCommitted(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        permit: DirectClaimPermit,
        domain: OwnedDomain,
        action: DirectClaimAction,
    ): Boolean

    fun boundaryQuiescent(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        permit: LegacyDrainPermit,
    ): Boolean

    fun drainEpoch(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        permit: LegacyDrainPermit,
    ): Long

    fun canReserve(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        expectedEpoch: Long,
        permit: LegacyDrainPermit,
    ): Boolean

    fun releaseClean(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    )

    fun acknowledgeClean(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    )

    fun commitDomain(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        domain: OwnedDomain,
        ref: AtomicReference<OwnedDomain?>,
    )

    fun nextGeneration(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ): Long

    fun retireStopped(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    )
}

internal class RuntimeLegacyControl(
    private val owner: ManagedRuntime,
    private val shared: ManagedRuntime.RuntimeState,
    private val key: LegacyOwnershipKey,
    private val gate: Any,
    private val worker: ThreadPoolExecutor,
    private val physicalManager: AtomicReference<Thread?>,
    private val capturedEnvironment: InstallationEnvironment,
    private val capturedEffects: LegacyAcquisitionEffects,
    private val opsPermit: RuntimeOperationsPermit,
    private val legacyGenerationOp: (RuntimeOperationsPermit, LegacyAcquisition, LegacyOwnershipKey, LegacyGenerationAction) -> Long,
) : LegacyControlOps {
    internal var active: LegacyAcquisition? = null
        private set
    internal var quiescence: CountDownLatch = CountDownLatch(0)
        private set
    internal var participants: Int = 0
        private set
    private var epoch = 0L
    private var drainPermit: LegacyDrainPermit? = null

    init {
        check(owner.matchesOriginalState(shared, null, opsPermit) && gate === shared.lock)
    }

    fun matchesState(candidate: ManagedRuntime.RuntimeState): Boolean = candidate === shared && owner.matchesLegacyControl(key, this)

    private fun authentic(candidateKey: LegacyOwnershipKey): Boolean = candidateKey === key && owner.matchesLegacyControl(candidateKey, this)

    private fun current(
        candidate: LegacyAcquisition,
        candidateKey: LegacyOwnershipKey,
    ): Boolean = authentic(candidateKey) && active === candidate

    private fun managerCurrent(
        candidate: LegacyAcquisition,
        candidateKey: LegacyOwnershipKey,
    ): Boolean = current(candidate, candidateKey) && Thread.currentThread() === physicalManager.get()

    fun onPhysicalManager(): Boolean = Thread.currentThread() === physicalManager.get()

    fun matchesTaskContext(
        candidateGate: Any,
        candidateManagerThread: AtomicReference<Thread?>,
    ): Boolean = owner.matchesLegacyControl(key, this) && candidateGate === gate && candidateManagerThread === physicalManager

    fun beginJob() {
        check(Thread.holdsLock(gate) && owner.matchesLegacyControl(key, this))
        if (shared.preparations == 0) quiescence = CountDownLatch(1)
    }

    fun jobFinished() {
        check(Thread.holdsLock(gate) && owner.matchesLegacyControl(key, this))
        if (shared.preparations == 0) quiescence.countDown()
    }

    fun attach(candidate: LegacyAcquisition) {
        check(Thread.holdsLock(gate) && owner.matchesLegacyControl(key, this) && Thread.currentThread() === physicalManager.get())
        requireRuntimeOpen(shared.phase == ManagedRuntimePhase.Open)
        check(active == null) { "Earlier acquisition has not retired" }
        active = candidate
    }

    fun beginDrain() {
        check(Thread.holdsLock(gate) && owner.matchesLegacyControl(key, this) && shared.phase == ManagedRuntimePhase.Draining)
        if (participants == 0) {
            epoch++
            drainPermit = LegacyDrainPermit()
        }
        participants++
    }

    fun endDrain() {
        check(Thread.holdsLock(gate) && owner.matchesLegacyControl(key, this) && participants > 0)
        participants--
        if (participants == 0) drainPermit = null
    }

    fun failureObservation(): Throwable? = synchronized(gate) { active?.failureObservation() }

    fun acquisitionSnapshot(): DomainDrainSnapshot? = synchronized(gate) { active?.retirementSnapshot() }

    fun awaitCurrent(deadline: Deadline): Boolean {
        val latch = synchronized(gate) { quiescence }
        val finished = try {
            latch.await(deadline.remainingNanos(), TimeUnit.NANOSECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!finished) return false
        val candidate = synchronized(gate) { active }
        val permit = synchronized(gate) { drainPermit }
        return when {
            candidate == null -> synchronized(gate) { shared.preparations == 0 }
            permit == null -> false
            else -> candidate.awaitCleanup(deadline, permit)
        }
    }

    override fun contextMatches(
        key: LegacyOwnershipKey,
        candidateGate: Any,
        candidateManager: ThreadPoolExecutor,
        candidateEnvironment: InstallationEnvironment,
        candidateEffects: LegacyAcquisitionEffects,
    ): Boolean = authentic(key) && candidateGate === gate && candidateManager === worker && candidateEnvironment === capturedEnvironment && candidateEffects === capturedEffects

    override fun isCurrent(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ): Boolean = synchronized(gate) { current(candidate, key) }

    override fun isOnManager(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ): Boolean = synchronized(gate) { managerCurrent(candidate, key) }

    override fun matchesDirectCommitted(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        permit: DirectClaimPermit,
        domain: OwnedDomain,
        action: DirectClaimAction,
    ): Boolean =
        Thread.holdsLock(gate) &&
            authentic(key) &&
            candidate.isDirectAssociation(permit) &&
            shared.domains[domain.generation] === domain &&
            when (action) {
                DirectClaimAction.PREPARE_LANDLOCK -> onPhysicalManager() && domain.allowsDirectValidation
                DirectClaimAction.APPLY_WORKER -> domain.isDirectWorkerActor
                DirectClaimAction.RETIRE_DOMAIN -> domain.isDirectRetirementActor
                DirectClaimAction.CLAIM, DirectClaimAction.ALLOCATE_LANDLOCK, DirectClaimAction.ROLLBACK_RULESET -> false
            }

    override fun boundaryQuiescent(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        permit: LegacyDrainPermit,
    ): Boolean =
        synchronized(gate) {
            current(candidate, key) && permit === drainPermit && shared.phase == ManagedRuntimePhase.Draining && participants > 0 && shared.preparations == 0 && quiescence.count == 0L
        }

    override fun drainEpoch(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        permit: LegacyDrainPermit,
    ): Long =
        synchronized(gate) {
            check(current(candidate, key) && permit === drainPermit && shared.phase == ManagedRuntimePhase.Draining && participants > 0)
            epoch
        }

    override fun canReserve(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        expectedEpoch: Long,
        permit: LegacyDrainPermit,
    ): Boolean =
        synchronized(gate) {
            current(candidate, key) &&
                permit === drainPermit &&
                shared.phase == ManagedRuntimePhase.Draining &&
                participants > 0 &&
                epoch == expectedEpoch &&
                shared.preparations == 0 &&
                quiescence.count == 0L
        }

    override fun releaseClean(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ) {
        synchronized(gate) {
            check(managerCurrent(candidate, key) && candidate.cleanForRelease())
            active = null
        }
    }

    override fun acknowledgeClean(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ) {
        check(Thread.holdsLock(gate))
        if (current(candidate, key) && candidate.cleanForAcknowledgment()) active = null
    }

    override fun commitDomain(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
        domain: OwnedDomain,
        ref: AtomicReference<OwnedDomain?>,
    ) {
        val _ = legacyGenerationOp(opsPermit, candidate, key, LegacyGenerationAction.Commit(domain, ref))
    }

    fun transfer(
        candidate: LegacyAcquisition,
        candidateKey: LegacyOwnershipKey,
    ) {
        check(Thread.holdsLock(gate) && managerCurrent(candidate, candidateKey))
        active = null
    }

    override fun nextGeneration(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ): Long = legacyGenerationOp(opsPermit, candidate, key, LegacyGenerationAction.Reserve)

    override fun retireStopped(
        candidate: LegacyAcquisition,
        key: LegacyOwnershipKey,
    ) {
        val previous = synchronized(gate) {
            check(managerCurrent(candidate, key))
            shared.domains.values.toList()
        }
        previous.forEach { it.retireIfStopped() }
    }
}

internal class LegacyPreparationTask(
    private val shared: ManagedRuntime.RuntimeState,
    private val jobControl: RuntimeLegacyControl,
    private val gate: Any,
    private val physicalManager: AtomicReference<Thread?>,
    action: Callable<InProcessDomain>,
) : FutureTask<InProcessDomain>(action) {
    private val entered = AtomicBoolean()

    init {
        check(jobControl.matchesState(shared) && jobControl.matchesTaskContext(gate, physicalManager))
    }

    internal fun belongsToControlForTest(expected: RuntimeLegacyControl): Boolean = jobControl === expected

    override fun run() {
        check(jobControl.matchesTaskContext(gate, physicalManager) && Thread.currentThread() === physicalManager.get())
        if (!entered.compareAndSet(false, true)) return
        try {
            super.run()
        } finally {
            // Canceled queued tasks skip their Callable but still exit this manager boundary once.
            synchronized(gate) {
                shared.preparations--
                jobControl.jobFinished()
            }
        }
    }
}

internal fun rejectTransition(): Nothing {
    val failure = ExecutionTransitionException("Requested domain transition is not approved for this active scope")
    RuntimeWorkerContext.invocation?.recordObservedFailure(failure)
    throw failure
}

internal fun <T> awaitInvocation(handle: InvocationHandle<T>): T =
    try {
        handle.result().toCompletableFuture().get()
    } catch (failed: ExecutionException) {
        throw failed.cause ?: failed
    } catch (interrupted: InterruptedException) {
        val _ = handle.requestCancellation()
        Thread.currentThread().interrupt()
        throw interrupted
    }

internal fun <T> awaitLegacyPreparation(
    future: Future<T>,
    timeout: Duration,
    acquisition: LegacyAcquisition,
): T =
    try {
        val value = future.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
        acquisition.markWaiter(true)
        value
    } catch (failure: ExecutionException) {
        val cause = failure.cause ?: failure
        acquisition.markWaiter(true)
        throw cause
    } catch (timeoutFailure: TimeoutException) {
        acquisition.markWaiter(false)
        future.cancel(true)
        throw timeoutFailure
    } catch (interrupted: InterruptedException) {
        acquisition.markWaiter(false)
        future.cancel(true)
        Thread.currentThread().interrupt()
        throw interrupted
    }

internal fun <T> awaitPreparation(
    future: Future<T>,
    timeout: Duration,
): T =
    try {
        future.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
    } catch (failure: ExecutionException) {
        throw failure.cause ?: failure
    } catch (timeout: TimeoutException) {
        future.cancel(true)
        throw timeout
    } catch (interrupted: InterruptedException) {
        future.cancel(true)
        Thread.currentThread().interrupt()
        throw interrupted
    }

internal fun requirePositiveTimeout(value: Duration) {
    require(!value.isNegative && !value.isZero && value.toNanos() > 0L) { "Timeout must be positive and finite" }
}

internal fun requireUnrestrictedBootstrapState() {
    check(RuntimeWorkerContext.current == null) { "Cannot bootstrap from an owned worker" }
    val local = ContainmentStateRegistry.threadState
    check(local.filterDepth == 0 && local.landlockPolicy == null && local.installationFailure == null) { "Cannot bootstrap from a narrower or failed thread scope" }
}
