package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.InstallationReceipt
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.internal.supervisor.SupervisorContext
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.landlock.PreparedLandlock
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

internal object OwnedDomainLifecycleOps {
    private const val HELPER_TIMEOUT_NANOS = 5_000_000_000L

    internal data class PrepareParams(
        val deadline: Deadline,
        val afterDomainCommit: () -> Unit,
        val retirement: PreparedRetirement?,
        val executor: ThreadPoolExecutor,
        val helperPreparationEnded: CountDownLatch,
        val prepareHelper: (Deadline) -> Unit,
        val liveHelperContext: SupervisorContext?,
        val requireHelperReady: (ConfinedDeadline) -> Unit,
        val environment: InstallationEnvironment,
        val scoping: FrozenStackScoping,
        val validateResources: () -> Unit,
        val limits: DomainLimits,
        val startup: CountDownLatch,
        val fail: (Throwable) -> Unit,
        val lock: Any,
        val liveWorkers: LiveWorkers,
        val getPhase: () -> GenerationPhase,
        val setPhase: (GenerationPhase) -> Unit,
        val awaitRetirement: (Deadline) -> Unit,
    )

    internal data class WorkerRunParams(
        val domain: OwnedDomain,
        val runnable: Runnable,
        val slot: LiveWorkerSlot,
        val policy: PolicyDefinition<*>,
        val scoping: FrozenStackScoping,
        val environment: InstallationEnvironment,
        val preparedLandlock: PreparedLandlock?,
        val confined: ConfinedHelperConfiguration?,
        val liveHelperContext: SupervisorContext?,
        val liveWorkers: LiveWorkers,
        val liveWorkerAdmission: LiveWorkerAdmission,
        val startup: CountDownLatch,
        val cleanupFailure: AtomicReference<Throwable?>,
        val requireHelperReady: (ConfinedDeadline) -> Unit,
        val fail: (Throwable) -> Unit,
    )

    fun prepare(params: PrepareParams) {
        val deadline = params.deadline
        val afterDomainCommit = params.afterDomainCommit
        val retirement = params.retirement
        val executor = params.executor
        val helperPreparationEnded = params.helperPreparationEnded
        val prepareHelper = params.prepareHelper
        val liveHelperContext = params.liveHelperContext
        val requireHelperReady = params.requireHelperReady
        val environment = params.environment
        val scoping = params.scoping
        val validateResources = params.validateResources
        val limits = params.limits
        val startup = params.startup
        val fail = params.fail
        val lock = params.lock
        val liveWorkers = params.liveWorkers
        val getPhase = params.getPhase
        val setPhase = params.setPhase
        val awaitRetirement = params.awaitRetirement
        retirement?.let { owner ->
            ResourceRetirement.runWithRollback({ owner.start() }, {
                executor.shutdownNow()
                helperPreparationEnded.countDown()
                owner.releaseUnstarted()
            })
        }
        try {
            afterDomainCommit()
            prepareHelper(deadline)
            if (liveHelperContext != null) requireHelperReady(ConfinedDeadline.mint(environment.native, deadline::remainingNanos))
        } finally {
            helperPreparationEnded.countDown()
        }
        if (liveHelperContext == null) requireSupportedScopingStart(scoping)
        validateResources()
        val started = executor.prestartAllCoreThreads()
        // Early failure can stop the executor before the remaining workers are created.
        repeat((limits.workers - started).coerceAtLeast(0)) { startup.countDown() }
        if (!startup.await(deadline.remainingNanos(), TimeUnit.NANOSECONDS)) fail(TimeoutException("Required worker preparation did not finish"))
        val problem = synchronized(lock) {
            val event = if (scoping is FrozenStackScoping.Live && !liveWorkers.allObservationInstalled()) {
                GenerationEvent.Failed(IllegalStateException("Live observation endpoint was not installed"))
            } else {
                GenerationEvent.Prepared
            }
            val next = GenerationLifecycle.evaluate(getPhase(), event)
            setPhase(next)
            next.failure ?: if (next != GenerationPhase.Ready) RejectedExecutionException("Domain preparation ended during drain") else null
        }
        if (problem != null) {
            fail(problem)
            awaitRetirement(deadline)
            throw problem
        }
        validateResources()
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Record worker startup/body/receipt failures, retire executor, rethrow only Errors.
    fun runWorker(params: WorkerRunParams) {
        val domain = params.domain
        val runnable = params.runnable
        val slot = params.slot
        val policy = params.policy
        val scoping = params.scoping
        val environment = params.environment
        val preparedLandlock = params.preparedLandlock
        val confined = params.confined
        val liveHelperContext = params.liveHelperContext
        val liveWorkers = params.liveWorkers
        val liveWorkerAdmission = params.liveWorkerAdmission
        val startup = params.startup
        val cleanupFailure = params.cleanupFailure
        val requireHelperReady = params.requireHelperReady
        val fail = params.fail
        var receipt: InstallationReceipt? = null
        var terminal: Throwable? = null
        RuntimeWorkerContext.enter(domain, scoping)
        try {
            try {
                FailureBoundary
                    .captureThrowable {
                        if (confined != null || liveHelperContext != null) requireHelperReady(ConfinedDeadline.mint(environment.native) { HELPER_TIMEOUT_NANOS })
                        receipt =
                            installOwnedWorkerSlot(
                                liveHelperContextPresent = liveHelperContext != null,
                                policy = policy,
                                scoping = scoping,
                                environment = environment,
                                preparedLandlock = preparedLandlock,
                                liveWorkers = liveWorkers,
                                liveWorkerAdmission = liveWorkerAdmission,
                                slot = slot,
                            )
                    }?.let { installationFailure ->
                        terminal = recordSlotInstallFailure(slot, installationFailure, fail)
                    }
            } finally {
                startup.countDown()
            }
            try {
                runnable.run()
            } catch (workerFailure: Error) {
                terminal = terminal ?: workerFailure
                fail(workerFailure)
                throw workerFailure
            } catch (workerFailure: Exception) {
                terminal = terminal ?: workerFailure
                fail(workerFailure)
            }
        } finally {
            try {
                FailureBoundary.captureThrowable { receipt?.close() }?.let { closeFailure ->
                    recordCleanupFailure(cleanupFailure, closeFailure)
                    terminal = CleanupFailures.merge(terminal, closeFailure)
                    fail(closeFailure)
                }
            } finally {
                RuntimeWorkerContext.exit()
            }
        }
        if (terminal is Error) throw terminal
    }

    private fun installOwnedWorkerSlot(
        liveHelperContextPresent: Boolean,
        policy: PolicyDefinition<*>,
        scoping: FrozenStackScoping,
        environment: InstallationEnvironment,
        preparedLandlock: PreparedLandlock?,
        liveWorkers: LiveWorkers,
        liveWorkerAdmission: LiveWorkerAdmission,
        slot: LiveWorkerSlot,
    ): InstallationReceipt {
        val validation = when (scoping) {
            is FrozenStackScoping.Live -> {
                RuntimeWorkerContext.bindLiveWorker(liveWorkers.register(slot, scoping))
                liveWorkerAdmission.reserveLiveValidation(slot)
            }
            is FrozenStackScoping.Legacy -> null
        }
        if (!liveHelperContextPresent) requireSupportedScopingStart(scoping)
        return ContainedExecutors
            .installOnCurrentThread(policy, scoping, environment, preparedLandlock, validation)
            .also { val _ = it.requireInstalled() }
    }

    private fun recordSlotInstallFailure(
        slot: LiveWorkerSlot,
        installationFailure: Throwable,
        onFail: (Throwable) -> Unit,
    ): Throwable {
        if (slot.registrationReserved && slot.worker == null && slot.registrationFailure == null) slot.registrationFailure = installationFailure
        onFail(installationFailure)
        return installationFailure
    }
}
