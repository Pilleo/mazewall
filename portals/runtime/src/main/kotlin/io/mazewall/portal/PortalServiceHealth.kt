package io.mazewall.portal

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
            isolationGroup = isolationGroup,
            instanceMode = instanceMode,
            state = state,
            policyProfile = policyProfile,
            workerProfile = workerProfile,
            cgroupUsage = cgroupUsage,
            lastWorkerLifecycle = lastWorkerLifecycle,
            workerPids = workerPids,
            lastInvocation = lastInvocation,
        ),
    )

    public val isolationGroup: String get() = snapshot.details.isolationGroup
    public val instanceMode: PortalInstanceMode get() = snapshot.details.instanceMode
    public val state: PortalServiceHealthState
        get() = when (snapshot) {
            is HealthSnapshot.Available -> PortalServiceHealthState.AVAILABLE
            is HealthSnapshot.StateLost -> PortalServiceHealthState.STATE_LOST
        }
    public val policyProfile: String? get() = snapshot.details.policyProfile
    public val workerProfile: PortalWorkerProfile? get() = snapshot.details.workerProfile
    public val cgroupUsage: List<PortalCgroupUsage> get() = snapshot.details.cgroupUsage
    public val lastWorkerLifecycle: PortalWorkerLifecycle get() = snapshot.details.lastWorkerLifecycle
    public val workerPids: List<Long> get() = snapshot.details.workerPids
    public val lastInvocation: PortalInvocationTiming? get() = snapshot.details.lastInvocation

    public operator fun component1(): String = isolationGroup

    public operator fun component2(): PortalInstanceMode = instanceMode

    public operator fun component3(): PortalServiceHealthState = state

    public operator fun component4(): String? = policyProfile

    public operator fun component5(): PortalWorkerProfile? = workerProfile

    public operator fun component6(): List<PortalCgroupUsage> = cgroupUsage

    public operator fun component7(): PortalWorkerLifecycle = lastWorkerLifecycle

    public operator fun component8(): List<Long> = workerPids

    public operator fun component9(): PortalInvocationTiming? = lastInvocation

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
            isolationGroup = isolationGroup,
            instanceMode = instanceMode,
            state = state,
            policyProfile = policyProfile,
            workerProfile = workerProfile,
            cgroupUsage = cgroupUsage,
            lastWorkerLifecycle = lastWorkerLifecycle,
            workerPids = workerPids,
            lastInvocation = lastInvocation,
        )

    override fun equals(other: Any?): Boolean = other is PortalServiceHealth && other.snapshot == snapshot

    override fun hashCode(): Int = snapshot.hashCode()

    override fun toString(): String =
        "PortalServiceHealth(isolationGroup=$isolationGroup, instanceMode=$instanceMode, state=$state, policyProfile=${java.util.Objects.toString(policyProfile)}, " +
            "workerProfile=${java.util.Objects.toString(workerProfile)}, cgroupUsage=$cgroupUsage, lastWorkerLifecycle=$lastWorkerLifecycle, workerPids=$workerPids, " +
            "lastInvocation=${java.util.Objects.toString(lastInvocation)})"

    private data class Details(
        val isolationGroup: String,
        val instanceMode: PortalInstanceMode,
        val policyProfile: String?,
        val workerProfile: PortalWorkerProfile?,
        val cgroupUsage: List<PortalCgroupUsage>,
        val lastWorkerLifecycle: PortalWorkerLifecycle,
        val workerPids: List<Long>,
        val lastInvocation: PortalInvocationTiming?,
    )

    private sealed interface HealthSnapshot {
        val details: Details

        data class Available(
            override val details: Details,
        ) : HealthSnapshot

        data class StateLost(
            override val details: Details,
        ) : HealthSnapshot

        companion object {
            fun of(
                isolationGroup: String,
                instanceMode: PortalInstanceMode,
                state: PortalServiceHealthState,
                policyProfile: String?,
                workerProfile: PortalWorkerProfile?,
                cgroupUsage: List<PortalCgroupUsage>,
                lastWorkerLifecycle: PortalWorkerLifecycle,
                workerPids: List<Long>,
                lastInvocation: PortalInvocationTiming?,
            ): HealthSnapshot {
                val details = Details(isolationGroup, instanceMode, policyProfile, workerProfile, cgroupUsage, lastWorkerLifecycle, workerPids, lastInvocation)
                return when (state) {
                    PortalServiceHealthState.AVAILABLE -> Available(details)
                    PortalServiceHealthState.STATE_LOST -> StateLost(details)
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
    private val lifecycle: LifecycleData,
) {
    public constructor(
        state: PortalWorkerLifecycleState,
        pid: Long? = null,
        detail: String? = null,
    ) : this(LifecycleData.from(state, pid, detail))

    public val state: PortalWorkerLifecycleState
        get() = when (lifecycle) {
            is LifecycleData.NotStarted -> PortalWorkerLifecycleState.NOT_STARTED
            is LifecycleData.Started -> PortalWorkerLifecycleState.STARTED
            is LifecycleData.StartupFailed -> PortalWorkerLifecycleState.STARTUP_FAILED
            is LifecycleData.Retired -> PortalWorkerLifecycleState.RETIRED
            is LifecycleData.Closed -> PortalWorkerLifecycleState.CLOSED
        }

    public val pid: Long?
        get() = when (lifecycle) {
            is LifecycleData.Started -> lifecycle.pid
            is LifecycleData.NotStarted -> lifecycle.pid
            is LifecycleData.StartupFailed -> lifecycle.pid
            is LifecycleData.Retired -> lifecycle.pid
            is LifecycleData.Closed -> lifecycle.pid
        }

    public val detail: String? get() = lifecycle.detail

    public operator fun component1(): PortalWorkerLifecycleState = state

    public operator fun component2(): Long? = pid

    public operator fun component3(): String? = detail

    public fun copy(
        state: PortalWorkerLifecycleState = this.state,
        pid: Long? = this.pid,
        detail: String? = this.detail,
    ): PortalWorkerLifecycle = PortalWorkerLifecycle(state = state, pid = pid, detail = detail)

    override fun equals(other: Any?): Boolean = other is PortalWorkerLifecycle && other.lifecycle == lifecycle

    override fun hashCode(): Int = lifecycle.hashCode()

    override fun toString(): String = "PortalWorkerLifecycle(state=$state, pid=${java.util.Objects.toString(pid)}, detail=${java.util.Objects.toString(detail)})"

    internal companion object {
        internal fun notStarted(): PortalWorkerLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.NOT_STARTED)
    }

    private sealed interface LifecycleData {
        val detail: String?

        data class NotStarted(
            val pid: Long?,
            override val detail: String?,
        ) : LifecycleData

        data class Started(
            val pid: Long,
            override val detail: String?,
        ) : LifecycleData

        data class StartupFailed(
            val pid: Long?,
            override val detail: String?,
        ) : LifecycleData

        data class Retired(
            val pid: Long?,
            override val detail: String?,
        ) : LifecycleData

        data class Closed(
            val pid: Long?,
            override val detail: String?,
        ) : LifecycleData

        companion object {
            fun from(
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
