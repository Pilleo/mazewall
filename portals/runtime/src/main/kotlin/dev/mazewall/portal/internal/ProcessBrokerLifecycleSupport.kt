// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCgroupUsage
import dev.mazewall.portal.PortalHealthMetrics
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalServiceHealth
import dev.mazewall.portal.spi.PortalGenerationCaptures
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.spi.ProcessBrokerLifecycleEvent
import dev.mazewall.portal.spi.ProcessBrokerLifecycleMachine
import dev.mazewall.portal.spi.ProcessBrokerLifecycleTransition
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger

/** Legacy system-property injection is test-only and cannot affect production resolution. */
internal fun defaultPortalWorkerClasspath(): String =
    if (System.getProperty("dev.mazewall.test") == "true") {
        System.getProperty("dev.mazewall.portal.worker.classpath").orEmpty()
    } else {
        ""
    }

internal data class ProcessBrokerLifecycleDeps(
    val limits: PortalRuntimeLimits,
    val policy: PortalBrokerPolicy,
    val registries: BrokerRegistries,
    val operations: PortalOperationOwner,
    val workerOwnership: WorkerOwnership,
    val slotDestroyer: SlotDestroyer,
    val startupRetirement: StartupRetirement,
    val recycleCoordinator: PortalRecycleCoordinator,
    val elasticScaler: PortalElasticScaler,
    val handleRegistry: BrokerHandleRegistry,
    val multiplexedPool: MultiplexedPool?,
    val generationCaptures: PortalGenerationCaptures,
    val deathDispatcher: PortalDeathDispatcher,
    val lifecycleCounters: PortalLifecycleCounters,
    val observationRef: AtomicReference<BrokerObservation>,
    val spawned: AtomicInteger,
    val spawnContext: BrokerSpawnContext,
    val spawnState: BrokerSpawnState,
    val isolationGroup: String,
    val logger: Logger,
    val getRuntimeState: () -> BrokerRuntimeState,
    val setRuntimeState: (BrokerRuntimeState) -> Unit,
)

/**
 * Extracted startup, teardown, and diagnostics coordinator for `ProcessBroker`.
 * Keeps `ProcessBroker.kt` well within Detekt's `LargeClass` and `TooManyFunctions` limits.
 */
internal class ProcessBrokerLifecycleCoordinator(
    private val deps: ProcessBrokerLifecycleDeps,
) {
    private val isStartupCancelled: Boolean
        get() =
            when (val current = deps.getRuntimeState().transition) {
                is BrokerTransition.Starting -> current.cancelled
                is BrokerTransition.Closing -> true
                BrokerTransition.Idle -> false
            }

    fun spawnWorker(
        deadline: Deadline = Deadline.afterMillis(deps.limits.startupTimeoutMs),
        scaleFromZero: Boolean = false,
        active: () -> Boolean = { deps.getRuntimeState().lifecycle == ProcessBrokerLifecycle.Running },
    ): AcquiredWorker = spawnWorkerWithJfr(deps.isolationGroup, scaleFromZero) { spawnWorkerFlow(deps.spawnContext, deps.spawnState, deadline, active) }

    fun start() {
        dev.mazewall.portal.PortalContainmentPolicy
            .requireAllowed(deps.policy.containmentPolicy)
        synchronized(deps.registries.lifecycleGate) {
            val current = deps.getRuntimeState()
            val next = ProcessBrokerLifecycleMachine.evaluate(current.lifecycle, ProcessBrokerLifecycleEvent.StartRequested)
            val nextLifecycle =
                when (next) {
                    is ProcessBrokerLifecycleTransition.Advanced -> next.state
                    is ProcessBrokerLifecycleTransition.ProtocolViolation -> error(next.reason)
                }
            deps.setRuntimeState(BrokerRuntimeState(nextLifecycle, BrokerTransition.Starting(CountDownLatch(1))))
        }
        val deadline = Deadline.afterMillis(deps.limits.startupTimeoutMs)
        val acquired = ArrayList<AcquiredWorker>(deps.limits.minWorkers)
        try {
            ResourceRetirement.runWithFailureRollback(
                action = {
                    repeat(deps.limits.minWorkers) {
                        check(deps.getRuntimeState().lifecycle == ProcessBrokerLifecycle.Starting && !isStartupCancelled) { "broker startup cancelled" }
                        val worker = spawnWorker(deadline) { deps.getRuntimeState().lifecycle == ProcessBrokerLifecycle.Starting && !isStartupCancelled }
                        acquired += worker
                        check(deps.getRuntimeState().lifecycle == ProcessBrokerLifecycle.Starting && !isStartupCancelled) { "broker startup cancelled" }
                    }
                    synchronized(deps.registries.lifecycleGate) {
                        val current = deps.getRuntimeState()
                        check(current.lifecycle == ProcessBrokerLifecycle.Starting) { "broker closed during startup" }
                        acquired.forEach { check(deps.workerOwnership.publishSlot(it)) { "portal idle queue rejected startup worker" } }
                        deps.setRuntimeState(
                            current.copy(
                                lifecycle = ProcessBrokerLifecycleMachine.evaluate(current.lifecycle, ProcessBrokerLifecycleEvent.StartupSucceeded).state,
                            ),
                        )
                    }
                    acquired.forEach { worker -> deps.multiplexedPool?.register(worker.slot) }
                    deps.recycleCoordinator.refillStandby()
                    deps.elasticScaler.start()
                },
                rollback = { failure ->
                    attempt { deps.multiplexedPool?.stopAll() }
                    acquired.forEach { worker -> attempt { deps.slotDestroyer.destroySlot(worker.slot) } }
                    synchronized(deps.registries.lifecycleGate) {
                        val current = deps.getRuntimeState()
                        if (current.lifecycle == ProcessBrokerLifecycle.Starting) {
                            deps.setRuntimeState(
                                current.copy(
                                    lifecycle =
                                        ProcessBrokerLifecycleMachine
                                            .evaluate(
                                                current.lifecycle,
                                                ProcessBrokerLifecycleEvent.StartupFailed(failure.message ?: "worker startup failed"),
                                            ).state,
                                ),
                            )
                        }
                    }
                },
            )
        } finally {
            when (val current = deps.getRuntimeState().transition) {
                is BrokerTransition.Starting -> current.completion.countDown()
                is BrokerTransition.Closing -> current.startupCompletion?.countDown()
                BrokerTransition.Idle -> Unit
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture any teardown Throwable without clearing interrupts so lifecycle and close waiters settle.
    @Suppress("TooGenericExceptionCaught")
    fun close() {
        deps.operations.assertExternalClose()
        val preparation =
            when (val outcome = prepareClose()) {
                ClosePreparation.AlreadyClosed -> return
                is ClosePreparation.Wait -> {
                    awaitBrokerCloseOperation(outcome.operation).raiseIfFailed()
                    return
                }
                is ClosePreparation.Execute -> outcome
            }
        val operation = preparation.operation
        val cleanup = ResourceRetirement()
        val failures = mutableListOf<BrokerCleanupFailure>()
        var allRetired = false
        var failure: Throwable? = null
        try {
            allRetired = retireOwnedResources(cleanup, failures, preparation.startupToJoin, operation.deadline)
            failure = cleanup.finishFailure()
            if (failure == null && !allRetired) {
                failure =
                    IncompleteBrokerCleanupException(
                        "ProcessBroker close did not retire every owned resource",
                        failures,
                    )
            }
        } catch (unexpected: Error) {
            failure = cleanup.finishFailure()?.let { CleanupFailures.merge(it, unexpected) } ?: unexpected
            throw unexpected
        } catch (unexpected: Exception) {
            failure = cleanup.finishFailure()?.let { CleanupFailures.merge(it, unexpected) } ?: unexpected
        } finally {
            synchronized(deps.registries.lifecycleGate) {
                val current = deps.getRuntimeState()
                deps.setRuntimeState(
                    current.copy(
                        lifecycle =
                            ProcessBrokerLifecycleMachine
                                .evaluate(
                                    current.lifecycle,
                                    if (allRetired && failure == null) {
                                        ProcessBrokerLifecycleEvent.CleanupSucceeded
                                    } else {
                                        ProcessBrokerLifecycleEvent.CleanupFailed("broker cleanup failed")
                                    },
                                ).state,
                    ),
                )
                operation.result.complete(failure?.let(BrokerCloseResult::Failed) ?: BrokerCloseResult.Succeeded)
            }
        }
        failure?.let(::raiseBrokerFailure)
    }

    fun buildHealth(
        baseline: PortalServiceHealth,
        workerPids: () -> List<Long>,
        cgroupUsage: List<PortalCgroupUsage>,
    ): PortalServiceHealth {
        val (obs, pids) = synchronized(deps.registries.lifecycleGate) { deps.observationRef.get() to workerPids() }
        val cnt = deps.lifecycleCounters.snapshot()
        return baseline
            .copy(
                cgroupUsage = cgroupUsage,
                lastWorkerLifecycle = obs.workerLifecycle,
                workerPids = pids,
                lastInvocation = obs.invocation,
            ).withMetrics(
                PortalHealthMetrics(
                    spawnCount = deps.spawned.get().toLong(),
                    retirementCount = obs.retirementCount,
                    oomKillCount = obs.oomKillCount,
                    crashCount = obs.crashCount,
                    lastCrash = obs.lastCrash,
                    standbyHitCount = cnt.standbyHitCount,
                    standbyMissCount = cnt.standbyMissCount,
                    scaleFromZeroSpawnCount = cnt.scaleFromZeroSpawnCount,
                    deterministicRecycleCounts = cnt.deterministicRecycleCounts,
                    protocolViolationCount = obs.protocolViolationCount,
                ),
            )
    }

    fun buildDiagnostics(): ExecutionDiagnostics {
        val state =
            when (deps.getRuntimeState().lifecycle) {
                ProcessBrokerLifecycle.New -> ExecutionDiagnosticState.UNKNOWN
                ProcessBrokerLifecycle.Starting -> ExecutionDiagnosticState.PREPARING
                ProcessBrokerLifecycle.Running -> ExecutionDiagnosticState.READY
                ProcessBrokerLifecycle.Closing -> ExecutionDiagnosticState.DRAINING
                ProcessBrokerLifecycle.Closed -> ExecutionDiagnosticState.CLOSED
                is ProcessBrokerLifecycle.Failed -> ExecutionDiagnosticState.FAILED
            }
        return ExecutionDiagnostics(
            state,
            deps.observationRef.get().generation,
            deps.operations.diagnostics(),
            deps.registries.trackedSlots.count { it.process.isAlive },
            deps.operations.unfinishedInvocations(),
            state == ExecutionDiagnosticState.CLOSED,
        )
    }

    /** Retires every ownership registry after admission has been closed. */
    private fun retireOwnedResources(
        cleanup: ResourceRetirement,
        failures: MutableList<BrokerCleanupFailure>,
        startupToJoin: CountDownLatch?,
        deadline: Deadline,
    ): Boolean {
        cleanup.attemptStep("operation dispatch shutdown", failures) { deps.operations.stop() }
        cleanup.attemptStep("elastic scaler shutdown", failures) { deps.elasticScaler.stop() }
        cleanup.attemptStep("handle registry shutdown", failures) { deps.handleRegistry.retireAllEpochs(deadline) }
        cleanup.attemptStep("maintenance shutdown", failures) { deps.workerOwnership.maintenance.shutdownNow() }
        deps.generationCaptures.cancel()
        val maintenanceStopped = awaitMaintenance(deps.workerOwnership.maintenance, deps.logger, deadline)
        deps.multiplexedPool?.stopAll()
        deps.workerOwnership.retireHandoffs(cleanup, failures)
        if (startupToJoin?.count == 1L) {
            deps.registries.provisionalSlots.toList().forEach { slot ->
                cleanup.attemptStep("provisional worker", failures) { deps.slotDestroyer.destroySlot(slot, deadline) }
            }
        }
        val startupStopped = awaitBrokerStartup(startupToJoin, deadline)
        deps.recycleCoordinator.drainStandby()
        deps.workerOwnership.retireAllSlots(cleanup, deadline, failures)
        deps.registries.provisionalAttempts.toList().forEach { attempt ->
            cleanup.attemptStep("startup acquisition", failures) {
                deps.startupRetirement.retireStartupAttempt(attempt, deps.registries.provisionalAttempts, deadline)
            }
        }
        deps.workerOwnership.retireHandoffs(cleanup, failures)
        val operationsStopped = deps.operations.await(deadline)
        var capturesStopped = false
        cleanup.attemptStep("generation capture ownership", failures) { capturesStopped = deps.generationCaptures.retire(deadline) }
        cleanup.attemptStep("death notification dispatcher shutdown", failures) { deps.deathDispatcher.shutdown() }
        return capturesStopped && operationsStopped && maintenanceStopped && startupStopped && deps.workerOwnership.allOwnedResourcesRetired(cleanup)
    }

    private fun prepareClose(): ClosePreparation =
        synchronized(deps.registries.lifecycleGate) {
            val current = deps.getRuntimeState()
            if (current.lifecycle == ProcessBrokerLifecycle.Closed) return@synchronized ClosePreparation.AlreadyClosed
            if (current.lifecycle == ProcessBrokerLifecycle.Closing) {
                return@synchronized ClosePreparation.Wait((current.transition as BrokerTransition.Closing).operation)
            }
            val next = ProcessBrokerLifecycleMachine.evaluate(current.lifecycle, ProcessBrokerLifecycleEvent.CloseRequested)
            val nextLifecycle =
                when (next) {
                    is ProcessBrokerLifecycleTransition.Advanced -> next.state
                    is ProcessBrokerLifecycleTransition.ProtocolViolation -> error(next.reason)
                }
            val startupLatch = (current.transition as? BrokerTransition.Starting)?.completion
            val operation = CloseOperation(Deadline.afterMillis(deps.limits.closeTimeoutMs), CompletableFuture())
            deps.setRuntimeState(BrokerRuntimeState(nextLifecycle, BrokerTransition.Closing(operation, startupLatch)))
            ClosePreparation.Execute(operation, startupLatch)
        }
}
