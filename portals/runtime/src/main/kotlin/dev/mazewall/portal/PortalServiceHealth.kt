package dev.mazewall.portal

/** Deterministic worker retirement cause tracked by [PortalServiceHealth.deterministicRecycleCounts]. */
public enum class PortalRecycleReason {
    ONE_SHOT,
    MAX_CALLS,
    MAX_UPTIME,
    TENANT_IDLE,
    TENANT_EVICTION,
    IDLE_SCALE_IN,
}

/** Internal cumulative broker lifecycle diagnostics and recycle counters attached to [PortalServiceHealth]. */
internal data class PortalHealthMetrics(
    val spawnCount: Long = 0L,
    val retirementCount: Long = 0L,
    val oomKillCount: Long = 0L,
    val crashCount: Long = 0L,
    val lastCrash: PortalWorkerCrashReport? = null,
    val standbyHitCount: Long = 0L,
    val standbyMissCount: Long = 0L,
    val scaleFromZeroSpawnCount: Long = 0L,
    val deterministicRecycleCounts: Map<PortalRecycleReason, Long> = emptyMap(),
    val protocolViolationCount: Long = 0L,
) {
    fun validated(): PortalHealthMetrics {
        require(spawnCount >= 0L) { "portal health spawnCount must be non-negative" }
        require(retirementCount >= 0L) { "portal health retirementCount must be non-negative" }
        require(oomKillCount >= 0L) { "portal health oomKillCount must be non-negative" }
        require(crashCount >= 0L) { "portal health crashCount must be non-negative" }
        require(standbyHitCount >= 0L) { "portal health standbyHitCount must be non-negative" }
        require(standbyMissCount >= 0L) { "portal health standbyMissCount must be non-negative" }
        require(scaleFromZeroSpawnCount >= 0L) { "portal health scaleFromZeroSpawnCount must be non-negative" }
        require(protocolViolationCount >= 0L) { "portal health protocolViolationCount must be non-negative" }
        for ((reason, count) in deterministicRecycleCounts) {
            require(count >= 0L) { "portal health deterministicRecycleCounts[$reason] must be non-negative" }
        }
        return if (deterministicRecycleCounts.isEmpty()) {
            this
        } else {
            copy(deterministicRecycleCounts = java.util.Map.copyOf(deterministicRecycleCounts))
        }
    }
}

/** Read-only local diagnostic state for one isolation group. */
public class PortalServiceHealth private constructor(
    private val snapshot: HealthSnapshot,
) {
    public constructor(
        isolationGroup: String,
        instanceMode: PortalInstanceMode,
        state: PortalServiceHealthState,
        policyProfile: String? = null,
        workerProfile: PortalWorkerProfile? = null,
        cgroupUsage: List<PortalCgroupUsage> = emptyList(),
        lastWorkerLifecycle: PortalWorkerLifecycle = PortalWorkerLifecycle.notStarted(),
        workerPids: List<Long> = emptyList(),
        lastInvocation: PortalInvocationTiming? = null,
    ) : this(
        HealthSnapshot.of(
            state,
            Details(
                isolationGroup = isolationGroup,
                instanceMode = instanceMode,
                policyProfile = policyProfile,
                workerProfile = workerProfile,
                cgroupUsage = java.util.List.copyOf(cgroupUsage),
                lastWorkerLifecycle = lastWorkerLifecycle,
                workerPids = java.util.List.copyOf(workerPids),
                lastInvocation = lastInvocation,
                metrics = PortalHealthMetrics(),
            ),
        ),
    )

    public val isolationGroup: String get() = snapshot.details.isolationGroup
    public val instanceMode: PortalInstanceMode get() = snapshot.details.instanceMode
    public val state: PortalServiceHealthState get() = snapshot.state
    public val policyProfile: String? get() = snapshot.details.policyProfile
    public val workerProfile: PortalWorkerProfile? get() = snapshot.details.workerProfile
    public val cgroupUsage: List<PortalCgroupUsage> get() = snapshot.details.cgroupUsage
    public val lastWorkerLifecycle: PortalWorkerLifecycle get() = snapshot.details.lastWorkerLifecycle
    public val workerPids: List<Long> get() = snapshot.details.workerPids
    public val lastInvocation: PortalInvocationTiming? get() = snapshot.details.lastInvocation
    public val spawnCount: Long get() = snapshot.details.metrics.spawnCount
    public val retirementCount: Long get() = snapshot.details.metrics.retirementCount
    public val oomKillCount: Long get() = snapshot.details.metrics.oomKillCount
    public val crashCount: Long get() = snapshot.details.metrics.crashCount
    public val lastCrash: PortalWorkerCrashReport? get() = snapshot.details.metrics.lastCrash
    public val standbyHitCount: Long get() = snapshot.details.metrics.standbyHitCount
    public val standbyMissCount: Long get() = snapshot.details.metrics.standbyMissCount
    public val scaleFromZeroSpawnCount: Long get() = snapshot.details.metrics.scaleFromZeroSpawnCount
    public val deterministicRecycleCounts: Map<PortalRecycleReason, Long> get() = snapshot.details.metrics.deterministicRecycleCounts
    public val protocolViolationCount: Long get() = snapshot.details.metrics.protocolViolationCount

    public fun copy(
        isolationGroup: String = this.isolationGroup,
        instanceMode: PortalInstanceMode = this.instanceMode,
        state: PortalServiceHealthState = this.state,
        policyProfile: String? = this.policyProfile,
        workerProfile: PortalWorkerProfile? = this.workerProfile,
        cgroupUsage: List<PortalCgroupUsage> = this.cgroupUsage,
        lastWorkerLifecycle: PortalWorkerLifecycle = this.lastWorkerLifecycle,
        workerPids: List<Long> = this.workerPids,
        lastInvocation: PortalInvocationTiming? = this.lastInvocation,
    ): PortalServiceHealth =
        PortalServiceHealth(
            HealthSnapshot.of(
                state,
                snapshot.details.copy(
                    isolationGroup = isolationGroup,
                    instanceMode = instanceMode,
                    policyProfile = policyProfile,
                    workerProfile = workerProfile,
                    cgroupUsage = java.util.List.copyOf(cgroupUsage),
                    lastWorkerLifecycle = lastWorkerLifecycle,
                    workerPids = java.util.List.copyOf(workerPids),
                    lastInvocation = lastInvocation,
                ),
            ),
        )

    internal fun withMetrics(metrics: PortalHealthMetrics): PortalServiceHealth = PortalServiceHealth(HealthSnapshot.of(state, snapshot.details.copy(metrics = metrics)))

    override fun equals(other: Any?): Boolean = other is PortalServiceHealth && other.snapshot == snapshot

    override fun hashCode(): Int = snapshot.hashCode()

    override fun toString(): String =
        "PortalServiceHealth(isolationGroup=$isolationGroup, instanceMode=$instanceMode, state=$state, " +
            "policyProfile=${java.util.Objects.toString(policyProfile)}, " +
            "workerProfile=${java.util.Objects.toString(workerProfile)}, cgroupUsage=$cgroupUsage, " +
            "lastWorkerLifecycle=$lastWorkerLifecycle, workerPids=$workerPids, " +
            "lastInvocation=${java.util.Objects.toString(lastInvocation)}, spawnCount=$spawnCount, " +
            "retirementCount=$retirementCount, oomKillCount=$oomKillCount, crashCount=$crashCount, " +
            "lastCrash=${java.util.Objects.toString(lastCrash)}, standbyHitCount=$standbyHitCount, " +
            "standbyMissCount=$standbyMissCount, scaleFromZeroSpawnCount=$scaleFromZeroSpawnCount, " +
            "deterministicRecycleCounts=$deterministicRecycleCounts, protocolViolationCount=$protocolViolationCount)"

    private data class Details(
        val isolationGroup: String,
        val instanceMode: PortalInstanceMode,
        val policyProfile: String?,
        val workerProfile: PortalWorkerProfile?,
        val cgroupUsage: List<PortalCgroupUsage>,
        val lastWorkerLifecycle: PortalWorkerLifecycle,
        val workerPids: List<Long>,
        val lastInvocation: PortalInvocationTiming?,
        val metrics: PortalHealthMetrics,
    )

    private sealed interface HealthSnapshot {
        val state: PortalServiceHealthState
        val details: Details

        data class Available(
            override val details: Details,
        ) : HealthSnapshot {
            override val state: PortalServiceHealthState get() = PortalServiceHealthState.AVAILABLE
        }

        data class StateLost(
            override val details: Details,
        ) : HealthSnapshot {
            override val state: PortalServiceHealthState get() = PortalServiceHealthState.STATE_LOST
        }

        companion object {
            fun of(
                state: PortalServiceHealthState,
                details: Details,
            ): HealthSnapshot {
                val validated = details.copy(metrics = details.metrics.validated())
                return when (state) {
                    PortalServiceHealthState.AVAILABLE -> Available(validated)
                    PortalServiceHealthState.STATE_LOST -> StateLost(validated)
                }
            }
        }
    }
}

public enum class PortalServiceHealthState {
    AVAILABLE,
    STATE_LOST,
}

public class PortalWorkerLifecycle private constructor(
    private val data: LifecycleData,
) {
    public constructor(
        state: PortalWorkerLifecycleState,
        pid: Long? = null,
        detail: String? = null,
    ) : this(LifecycleData.of(state, pid, detail))

    public val state: PortalWorkerLifecycleState get() = data.state
    public val pid: Long? get() = data.pid
    public val detail: String? get() = data.detail

    public fun copy(
        state: PortalWorkerLifecycleState = this.state,
        pid: Long? = this.pid,
        detail: String? = this.detail,
    ): PortalWorkerLifecycle = PortalWorkerLifecycle(state = state, pid = pid, detail = detail)

    override fun equals(other: Any?): Boolean = other is PortalWorkerLifecycle && other.data == data

    override fun hashCode(): Int = data.hashCode()

    override fun toString(): String = "PortalWorkerLifecycle(state=$state, pid=${java.util.Objects.toString(pid)}, detail=${java.util.Objects.toString(detail)})"

    internal companion object {
        internal fun notStarted(): PortalWorkerLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.NOT_STARTED)
    }

    private sealed interface LifecycleData {
        val state: PortalWorkerLifecycleState
        val pid: Long?
        val detail: String?

        data class NotStarted(
            override val pid: Long?,
            override val detail: String?,
        ) : LifecycleData {
            override val state: PortalWorkerLifecycleState get() = PortalWorkerLifecycleState.NOT_STARTED
        }

        data class Started(
            override val pid: Long,
            override val detail: String?,
        ) : LifecycleData {
            override val state: PortalWorkerLifecycleState get() = PortalWorkerLifecycleState.STARTED
        }

        data class StartupFailed(
            override val pid: Long?,
            override val detail: String?,
        ) : LifecycleData {
            override val state: PortalWorkerLifecycleState get() = PortalWorkerLifecycleState.STARTUP_FAILED
        }

        data class Retired(
            override val pid: Long?,
            override val detail: String?,
        ) : LifecycleData {
            override val state: PortalWorkerLifecycleState get() = PortalWorkerLifecycleState.RETIRED
        }

        data class Closed(
            override val pid: Long?,
            override val detail: String?,
        ) : LifecycleData {
            override val state: PortalWorkerLifecycleState get() = PortalWorkerLifecycleState.CLOSED
        }

        companion object {
            fun of(
                state: PortalWorkerLifecycleState,
                pid: Long?,
                detail: String?,
            ): LifecycleData =
                when (state) {
                    PortalWorkerLifecycleState.NOT_STARTED -> NotStarted(pid, detail)
                    PortalWorkerLifecycleState.STARTED -> {
                        require(pid != null && pid > 0L) { "started worker lifecycle requires a positive pid" }
                        Started(pid, detail)
                    }
                    PortalWorkerLifecycleState.STARTUP_FAILED -> StartupFailed(pid, detail)
                    PortalWorkerLifecycleState.RETIRED -> Retired(pid, detail)
                    PortalWorkerLifecycleState.CLOSED -> Closed(pid, detail)
                }
        }
    }
}

public enum class PortalWorkerLifecycleState {
    NOT_STARTED,
    STARTED,
    STARTUP_FAILED,
    RETIRED,
    CLOSED,
}

/** Read-only cgroup v2 observation collected by [PortalRuntime.health]. */
public data class PortalCgroupUsage(
    public val directory: String,
    public val memoryCurrentBytes: Long?,
    public val memoryEvents: Map<String, Long?>,
    public val cpuUsageMicros: Long?,
)
