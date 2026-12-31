package dev.mazewall.portal

import java.nio.file.Path
import java.time.Instant
import java.util.UUID

/** An operator-provisioned local audit collector. Only enable this for a trusted collector account. */
public data class PortalDenialObservation(
    val socket: Path,
    val collectorUser: String = "root",
    val required: Boolean = false,
) {
    init {
        require(socket.isAbsolute) { "Portal audit collector socket must be an absolute path" }
        require(collectorUser.isNotBlank()) { "Portal audit collector user is required" }
    }
}

public enum class PortalDenialSource { LANDLOCK, SECCOMP }

public enum class PortalDenialCoverageFailure { UNVERIFIED, COLLECTOR_LOST, CLOSED }

public enum class PortalDenialGapReason { SOURCE_LOSS, READER_OVERFLOW }

public sealed interface PortalDenialCoverage {
    public data object Disabled : PortalDenialCoverage

    public data class Unavailable(
        val reason: PortalDenialCoverageFailure,
    ) : PortalDenialCoverage

    public data class Active(
        val source: PortalDenialSource,
    ) : PortalDenialCoverage
}

/** A kernel-observed denial attributed to a physical worker, with no request or user attribution. */
public class WorkerPolicyDenial internal constructor(
    public val source: PortalDenialSource,
    public val sourceEventId: String,
    public val observedAt: Instant,
    public val workerInstanceId: UUID,
    public val isolationGroup: String,
    public val operation: String,
)

public sealed interface PortalDenialRecord {
    public data class Observed(
        val denial: WorkerPolicyDenial,
    ) : PortalDenialRecord

    public data class CoverageChanged(
        val coverage: PortalDenialCoverage,
    ) : PortalDenialRecord

    public data class Gap(
        val reason: PortalDenialGapReason,
    ) : PortalDenialRecord
}

public class PortalDenialCursor internal constructor(
    internal val reader: PortalDenialReader,
    internal val index: Long,
)

public data class PortalDenialBatch(
    val next: PortalDenialCursor,
    val records: List<PortalDenialRecord>,
)

/** Bounded, nonblocking observation independent of invocation results. */
public class PortalDenialReader internal constructor(
    enabled: Boolean,
    private val capacity: Int = MAX_BATCH_RECORDS,
) {
    private val lock = Any()
    private val records = ArrayDeque<PortalDenialRecord>()
    private var next = 0L
    private var current: PortalDenialCoverage =
        if (enabled) PortalDenialCoverage.Unavailable(PortalDenialCoverageFailure.UNVERIFIED) else PortalDenialCoverage.Disabled

    public val coverage: PortalDenialCoverage
        get() = synchronized(lock) { current }

    public fun cursor(): PortalDenialCursor = synchronized(lock) { PortalDenialCursor(this, next - records.size) }

    @JvmOverloads
    public fun read(
        cursor: PortalDenialCursor,
        limit: Int = DEFAULT_BATCH_RECORDS,
    ): PortalDenialBatch =
        synchronized(lock) {
            require(cursor.reader === this) { "Portal denial cursor belongs to a different runtime" }
            require(limit in 1..MAX_BATCH_RECORDS) { "Portal denial read limit must be between 1 and 256" }
            val first = next - records.size
            val start = maxOf(cursor.index, first)
            val batch = buildList {
                if (cursor.index < first) add(PortalDenialRecord.Gap(PortalDenialGapReason.READER_OVERFLOW))
                addAll(records.drop((start - first).toInt()).take(limit - size))
            }
            val readRecords = minOf(next - start, (limit - if (cursor.index < first) 1 else 0).toLong())
            PortalDenialBatch(PortalDenialCursor(this, start + readRecords), batch)
        }

    internal fun publish(record: PortalDenialRecord) {
        synchronized(lock) {
            when (record) {
                is PortalDenialRecord.CoverageChanged -> {
                    if (record.coverage == current) return
                    current = record.coverage
                }
                is PortalDenialRecord.Observed, is PortalDenialRecord.Gap -> Unit
            }
            if (records.size == capacity) records.removeFirst()
            records.addLast(record)
            next++
        }
    }

    private companion object {
        const val MAX_BATCH_RECORDS = 256
        const val DEFAULT_BATCH_RECORDS = 64
    }
}
