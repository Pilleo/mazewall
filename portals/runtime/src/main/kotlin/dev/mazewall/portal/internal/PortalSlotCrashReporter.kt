package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.diagnostics.MazewallEvents
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalDeathEvent
import dev.mazewall.portal.PortalWorkerCrashReport
import dev.mazewall.portal.SlotRetirementReason
import dev.mazewall.portal.spi.retirementWaitMillis
import java.time.Instant
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Level
import java.util.logging.Logger

@OptIn(MazewallExperimental::class)
internal class SlotCrashState {
    val report = AtomicReference<PortalWorkerCrashReport?>()
    val recorded = AtomicBoolean(false)
    val deathNotified = AtomicBoolean(false)

    @Volatile var retirementReason: SlotRetirementReason = SlotRetirementReason.SHUTDOWN

    @Volatile var failureReason: String? = null

    @Volatile var awaitGracefulExit: Boolean = false
}

@OptIn(MazewallExperimental::class)
internal object PortalSlotCrashReporter {
    private const val CRASH_EXIT_GRACE_MS = 1_000L
    private const val PUMP_DRAIN_GRACE_MS = 200L
    private const val OOM_KILL_EVENT = "oom_kill"

    fun buildDeathEvent(
        isolationGroup: String,
        slot: WorkerSlot,
        exitCodeOverride: Int? = null,
    ): PortalDeathEvent {
        val report = slot.crash.report.get()
        val exitCode = exitCodeOverride ?: report?.exitCode ?: slot.process.exitCodeOrNull()
        val signal = report?.signal ?: PortalWorkerCrashReport.signalFromExitCode(exitCode)
        val oomKilled = report?.oomKilled == true
        return PortalDeathEvent(
            isolationGroup = isolationGroup,
            workerPid = slot.process.brokerPid,
            workerEpoch = slot.workerEpoch,
            reason = slot.crash.retirementReason,
            exitCode = exitCode,
            signal = signal,
            oomKilled = oomKilled,
            crashReport = report,
            timestamp = Instant.now(),
        )
    }

    fun captureBeforeRetirement(
        slot: WorkerSlot,
        cgroupController: PortalCgroupController,
        logger: Logger,
        deadline: Deadline? = null,
        exitCodeOverride: Int? = null,
        onCrashObserved: (PortalWorkerCrashReport) -> Unit,
    ) {
        if (slot.crash.recorded.get()) return
        val failureRetirement =
            when (slot.crash.retirementReason) {
                SlotRetirementReason.WORKER_FAILURE,
                SlotRetirementReason.PROTOCOL_VIOLATION,
                -> true
                SlotRetirementReason.CALLER_TIMEOUT,
                SlotRetirementReason.SHUTDOWN,
                -> false
            }
        if (failureRetirement && slot.crash.awaitGracefulExit && slot.process.exitCodeOrNull() == null && exitCodeOverride == null) {
            awaitDyingProcess(slot.process, deadline)
        }
        val cgroupHandle = slot.retirement.cgroup.liveOrNull
        val cgroupUsage = cgroupHandle?.let(cgroupController::sample)
        val memoryPeakBytes = cgroupHandle?.let(cgroupController::sampleMemoryPeakBytes)
        val exitCode = slot.process.exitCodeOrNull() ?: exitCodeOverride
        if (failureRetirement && exitCode != null) {
            awaitPumpDrain(slot.pump.thread, deadline)
        }
        val output = slot.pump.snapshot()
        val oomKilled = (cgroupUsage?.memoryEvents?.get(OOM_KILL_EVENT) ?: 0L) > 0L
        if (!failureRetirement && !oomKilled) return
        val signal = PortalWorkerCrashReport.signalFromExitCode(exitCode)
        val report =
            PortalWorkerCrashReport(
                pid = slot.process.brokerPid,
                exitCode = exitCode,
                signal = signal,
                oomKilled = oomKilled,
                memoryPeakBytes = memoryPeakBytes,
                lastOutputLines = java.util.List.copyOf(output.lines),
                truncatedLines = output.truncatedLines,
                droppedLines = output.droppedLines,
                reason = resolveCrashReason(slot.crash.failureReason, oomKilled, exitCode, signal),
            )
        slot.crash.report.compareAndSet(null, report)
        if (slot.crash.recorded.compareAndSet(false, true)) {
            onCrashObserved(report)
            emitCrashEvent(report)
            logCrashReport(logger, report)
        }
    }

    private fun awaitDyingProcess(
        process: PortalWorkerLaunchHandle,
        deadline: Deadline?,
    ) {
        val waitMs = deadline.retirementWaitMillis(CRASH_EXIT_GRACE_MS)
        if (waitMs <= 0L) return
        try {
            val _ = process.awaitExit(waitMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun awaitPumpDrain(
        pumpThread: Thread,
        deadline: Deadline?,
    ) {
        val waitMs = deadline.retirementWaitMillis(PUMP_DRAIN_GRACE_MS)
        if (waitMs <= 0L) return
        try {
            pumpThread.join(waitMs)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun resolveCrashReason(
        failureReason: String?,
        oomKilled: Boolean,
        exitCode: Int?,
        signal: Int?,
    ): String {
        val exitText = exitCode?.toString() ?: "unknown"
        return when {
            oomKilled && !failureReason.isNullOrBlank() -> "cgroup OOM kill: $failureReason"
            oomKilled -> "cgroup OOM kill"
            !failureReason.isNullOrBlank() -> failureReason
            signal != null -> "terminated by signal $signal (exit $exitText)"
            exitCode != null -> "exited with code $exitCode"
            else -> "worker retired after failure"
        }
    }

    private fun emitCrashEvent(report: PortalWorkerCrashReport) {
        MazewallEvents.emit(
            MazewallEvents.PortalWorkerCrashed(
                pid = report.pid,
                exitCode = report.exitCode,
                signal = report.signal,
                oomKilled = report.oomKilled,
                memoryPeakBytes = report.memoryPeakBytes,
                reason = report.reason,
                lastOutputLines = report.lastOutputLines,
                truncatedLines = report.truncatedLines,
                droppedLines = report.droppedLines,
            ),
        )
    }

    private fun logCrashReport(
        logger: Logger,
        report: PortalWorkerCrashReport,
    ) {
        val exitText = report.exitCode?.toString() ?: "null"
        val signalText = report.signal?.toString() ?: "null"
        val peakText = report.memoryPeakBytes?.toString() ?: "null"
        logger.log(
            Level.WARNING,
            "portal worker crashed: pid=${report.pid} exitCode=$exitText signal=$signalText " +
                "oomKilled=${report.oomKilled} memoryPeakBytes=$peakText reason=${report.reason} " +
                "droppedLines=${report.droppedLines} truncatedLines=${report.truncatedLines} " +
                "tail=${report.lastOutputLines.joinToString(" | ")}",
        )
    }
}
