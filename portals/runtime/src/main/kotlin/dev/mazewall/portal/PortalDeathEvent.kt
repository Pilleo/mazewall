// @ref: docs/architecture/portals.md
package dev.mazewall.portal

import java.time.Instant

/** Broker-authoritative reason for retiring a portal worker slot. */
public enum class SlotRetirementReason {
    WORKER_FAILURE,
    CALLER_TIMEOUT,
    SHUTDOWN,
    PROTOCOL_VIOLATION,
}

/**
 * Immutable, broker-authoritative notification emitted when a portal worker process dies or is
 * retired. Never populated from untrusted worker wire frames.
 */
public class PortalDeathEvent(
    public val isolationGroup: String,
    public val workerPid: Long,
    public val workerEpoch: Int,
    public val reason: SlotRetirementReason,
    public val exitCode: Int?,
    public val signal: Int?,
    public val oomKilled: Boolean,
    public val crashReport: PortalWorkerCrashReport?,
    public val timestamp: Instant,
) {
    public fun copy(
        isolationGroup: String = this.isolationGroup,
        workerPid: Long = this.workerPid,
        workerEpoch: Int = this.workerEpoch,
        reason: SlotRetirementReason = this.reason,
        exitCode: Int? = this.exitCode,
        signal: Int? = this.signal,
        oomKilled: Boolean = this.oomKilled,
        crashReport: PortalWorkerCrashReport? = this.crashReport,
        timestamp: Instant = this.timestamp,
    ): PortalDeathEvent =
        PortalDeathEvent(
            isolationGroup = isolationGroup,
            workerPid = workerPid,
            workerEpoch = workerEpoch,
            reason = reason,
            exitCode = exitCode,
            signal = signal,
            oomKilled = oomKilled,
            crashReport = crashReport,
            timestamp = timestamp,
        )

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is PortalDeathEvent &&
                    isolationGroup == other.isolationGroup &&
                    workerPid == other.workerPid &&
                    workerEpoch == other.workerEpoch &&
                    reason == other.reason &&
                    exitCode == other.exitCode &&
                    signal == other.signal &&
                    oomKilled == other.oomKilled &&
                    crashReport == other.crashReport &&
                    timestamp == other.timestamp
            )

    override fun hashCode(): Int {
        var result = isolationGroup.hashCode()
        result = 31 * result + workerPid.hashCode()
        result = 31 * result + workerEpoch
        result = 31 * result + reason.hashCode()
        result = 31 * result + (exitCode ?: 0)
        result = 31 * result + (signal ?: 0)
        result = 31 * result + oomKilled.hashCode()
        result = 31 * result + (crashReport?.hashCode() ?: 0)
        result = 31 * result + timestamp.hashCode()
        return result
    }

    override fun toString(): String =
        "PortalDeathEvent(isolationGroup=$isolationGroup, workerPid=$workerPid, workerEpoch=$workerEpoch, " +
            "reason=$reason, exitCode=${java.util.Objects.toString(exitCode)}, signal=${java.util.Objects.toString(signal)}, " +
            "oomKilled=$oomKilled, timestamp=$timestamp)"
}
