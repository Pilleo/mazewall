@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal.internal

import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.PortalDeathEvent
import dev.mazewall.portal.PortalWorkerCrashReport
import dev.mazewall.portal.PortalWorkerLifecycle
import dev.mazewall.portal.PortalWorkerLifecycleState
import dev.mazewall.portal.SlotRetirementReason
import java.util.logging.Logger

internal class SlotDestroyer(
    private val sockets: SocketManager,
    private val cgroupController: PortalCgroupController,
    private val registries: BrokerRegistries,
    private val logger: Logger,
    private val onRetiredLifecycle: (PortalWorkerLifecycle) -> Unit,
    private val onCrashObserved: (PortalWorkerCrashReport) -> Unit = {},
    private val isolationGroup: String = "default",
    private val onDeathObserved: (PortalDeathEvent) -> Unit = {},
    private val onEpochRetired: (Int) -> Unit = {},
) {
    @Volatile private var onSlotRetired: ((WorkerSlot) -> Unit)? = null

    fun attachOnSlotRetired(callback: (WorkerSlot) -> Unit) {
        onSlotRetired = callback
    }

    fun captureCrashReport(
        slot: WorkerSlot,
        deadline: Deadline? = null,
    ) {
        val _ = slot.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (slot.fullyRetired) return@withRetirementDeadlineOrInterrupted
            PortalSlotCrashReporter.captureBeforeRetirement(
                slot = slot,
                cgroupController = cgroupController,
                logger = logger,
                deadline = deadline,
                onCrashObserved = onCrashObserved,
            )
        }
    }

    /**
     * Handles asynchronous process exit callbacks under [WorkerSlot.retirementLock] so
     * [PortalSlotCrashReporter.captureBeforeRetirement] always populates [SlotCrashState.report]
     * before claiming [SlotCrashState.deathNotified] and emitting [PortalDeathEvent].
     */
    fun onProcessExited(
        slot: WorkerSlot,
        exitCode: Int?,
        unexpectedWhileRunning: Boolean,
    ) {
        var eventToDispatch: PortalDeathEvent? = null
        val _ =
            slot.retirementLock.withRetirementDeadlineOrInterrupted(deadline = null) {
                if (!slot.fullyRetired) {
                    if (slot.retirement.process is ProcessLifecycle.Running &&
                        unexpectedWhileRunning &&
                        slot !in registries.retiringSlots &&
                        slot.crash.retirementReason == SlotRetirementReason.SHUTDOWN
                    ) {
                        slot.crash.retirementReason = SlotRetirementReason.WORKER_FAILURE
                    }
                    PortalSlotCrashReporter.captureBeforeRetirement(
                        slot = slot,
                        cgroupController = cgroupController,
                        logger = logger,
                        deadline = null,
                        exitCodeOverride = exitCode,
                        onCrashObserved = onCrashObserved,
                    )
                }
                if (slot.crash.deathNotified.compareAndSet(false, true)) {
                    eventToDispatch = PortalSlotCrashReporter.buildDeathEvent(isolationGroup, slot, exitCodeOverride = exitCode)
                }
            }
        onEpochRetired(slot.workerEpoch)
        eventToDispatch?.let(onDeathObserved)
    }

    @IgnorableReturnValue
    fun destroySlot(
        slot: WorkerSlot,
        deadline: Deadline? = null,
    ): Boolean {
        onEpochRetired(slot.workerEpoch)
        return slot.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (slot.fullyRetired) return@withRetirementDeadlineOrInterrupted true
            val cleanup = ResourceRetirement()
            val failures = mutableListOf<BrokerCleanupFailure>()
            // Sample cgroup, exit status, and buffered output strictly before tearing down cgroup or pump.
            cleanup.attemptStep("worker crash diagnostics", failures) {
                PortalSlotCrashReporter.captureBeforeRetirement(
                    slot = slot,
                    cgroupController = cgroupController,
                    logger = logger,
                    deadline = deadline,
                    onCrashObserved = onCrashObserved,
                )
            }
            WorkerResourceBundle.retireInto(
                tracker = slot.retirement,
                cleanup = cleanup,
                services = WorkerRetirementServices(sockets, cgroupController),
                deadline = deadline,
                spec =
                    WorkerRetirementSpec(
                        labelPrefix = "worker",
                        auditCanary = null,
                        landlockCanary = null,
                        scratchDir = slot.direct?.scratchDir,
                        nativeLibDir = slot.direct?.nativeLibDir,
                        finalizeAbsent = true,
                        unreapedMessage = "portal worker did not exit after forced termination",
                        unstoppedMessage = "portal worker output pump did not exit",
                    ),
                output = slot.process.output,
                audit = slot.direct?.audit,
                endpoint = slot.direct?.endpoint,
                devEndpoint = slot.direct?.devEndpoint,
                failures = failures,
            )
            val attemptFailure = recordCleanupOutcome(slot, cleanup, failures)
            if (slot.fullyRetired) finalizeRetiredSlot(slot)
            attemptFailure?.let(::raiseBrokerFailure)
            slot.fullyRetired
        } ?: false
    }

    private fun recordCleanupOutcome(
        slot: WorkerSlot,
        cleanup: ResourceRetirement,
        failures: List<BrokerCleanupFailure>,
    ): Throwable? {
        val attemptFailure = cleanup.finishFailure()
        if (attemptFailure != null) slot.retirementFailure = CleanupFailures.merge(slot.retirementFailure, attemptFailure)
        WorkerResourceBundle.logFailures(logger, failures)
        return attemptFailure
    }

    private fun finalizeRetiredSlot(slot: WorkerSlot) {
        val retiredLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.RETIRED, slot.process.brokerPid)
        synchronized(registries.lifecycleGate) {
            onRetiredLifecycle(retiredLifecycle)
            registries.trackedSlots.remove(slot)
            registries.retiringSlots.remove(slot)
            registries.provisionalSlots.remove(slot)
        }
        val report = slot.crash.report.get()
        PortalJfrBridge.sink.recordRetire(
            isolationGroup = isolationGroup,
            pid = slot.process.brokerPid,
            reason = slot.crash.retirementReason.name,
            crashed = report != null,
            oomKilled = report?.oomKilled == true,
            exitCode = report?.exitCode ?: slot.process.exitCodeOrNull() ?: -1,
        )
        onSlotRetired?.invoke(slot)
        if (slot.crash.deathNotified.compareAndSet(false, true)) {
            onDeathObserved(PortalSlotCrashReporter.buildDeathEvent(isolationGroup, slot))
        }
        val retirementFailure = slot.retirementFailure
        if (retirementFailure == null) slot.retired.complete(Unit) else slot.retired.completeExceptionally(retirementFailure)
    }
}
