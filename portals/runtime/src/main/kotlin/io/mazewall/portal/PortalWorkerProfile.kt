package io.mazewall.portal

import io.mazewall.portal.spi.PortalOpenFileLimit
import java.time.Duration

/**
 * Host-owned resource contract for one generated portal policy profile.
 *
 * The worker keeps the fixed fail-closed Landlock/Seccomp baseline. Profiles
 * support JVM heap, cgroup memory, CPU, Linux tasks, block I/O, and open files.
 */
public data class PortalWorkerProfile(
    public val maxHeapBytes: Long? = null,
    public val memoryMaxBytes: Long? = null,
    public val cpuLimit: PortalCpuLimit? = null,
    public val maxTasks: Int? = null,
    public val resources: PortalWorkerResourceLimits = PortalWorkerResourceLimits.none,
    public val maxConcurrencyPerWorker: Int,
) {
    /** Retains the constructor signature for profiles without explicit worker concurrency. */
    public constructor(
        maxHeapBytes: Long? = null,
        memoryMaxBytes: Long? = null,
        cpuLimit: PortalCpuLimit? = null,
        maxTasks: Int? = null,
        resources: PortalWorkerResourceLimits,
    ) : this(maxHeapBytes, memoryMaxBytes, cpuLimit, maxTasks, resources, maxConcurrencyPerWorker = 1)

    /** Retains the original constructor with a task cap. */
    public constructor(
        maxHeapBytes: Long? = null,
        memoryMaxBytes: Long? = null,
        cpuLimit: PortalCpuLimit? = null,
        maxTasks: Int?,
    ) : this(maxHeapBytes, memoryMaxBytes, cpuLimit, maxTasks, PortalWorkerResourceLimits.none)

    /** Retains the original constructor and Kotlin default-argument bridge. */
    public constructor(
        maxHeapBytes: Long? = null,
        memoryMaxBytes: Long? = null,
        cpuLimit: PortalCpuLimit? = null,
    ) : this(maxHeapBytes, memoryMaxBytes, cpuLimit, maxTasks = null)

    public constructor() : this(maxTasks = null)

    init {
        require(maxConcurrencyPerWorker in 1..MAX_CONCURRENCY_PER_WORKER) {
            "portal worker maxConcurrencyPerWorker must be in 1..$MAX_CONCURRENCY_PER_WORKER"
        }
        require(maxTasks == null || maxTasks > 0) { "portal worker maxTasks must be positive" }
        require(memoryMaxBytes == null || maxHeapBytes != null) {
            "portal worker memoryMaxBytes requires an explicit maxHeapBytes limit"
        }
        maxHeapBytes?.let { heap ->
            require(heap >= MINIMUM_HEAP_BYTES && heap % HEAP_ALIGNMENT_BYTES == 0L) {
                "portal worker maxHeapBytes must be at least $MINIMUM_HEAP_BYTES bytes and a multiple of $HEAP_ALIGNMENT_BYTES"
            }
        }
        memoryMaxBytes?.let { memory ->
            val heap = checkNotNull(maxHeapBytes)
            require(memory > 0) { "portal worker memoryMaxBytes must be positive" }
            require(memory - heap >= MINIMUM_NON_HEAP_HEADROOM_BYTES) {
                "portal worker memoryMaxBytes must leave $MINIMUM_NON_HEAP_HEADROOM_BYTES bytes of non-heap headroom"
            }
        }
    }

    public val requiresCgroup: Boolean
        get() = memoryMaxBytes != null || cpuLimit != null || maxTasks != null || resources.blockIo.isNotEmpty()

    /** Retains the original copy signature and preserves any configured task limit. */
    public fun copy(
        maxHeapBytes: Long? = this.maxHeapBytes,
        memoryMaxBytes: Long? = this.memoryMaxBytes,
        cpuLimit: PortalCpuLimit? = this.cpuLimit,
    ): PortalWorkerProfile = copy(maxHeapBytes, memoryMaxBytes, cpuLimit, maxTasks, resources, maxConcurrencyPerWorker)

    /** Retains the copy signature for profiles with a task cap. */
    public fun copy(
        maxHeapBytes: Long? = this.maxHeapBytes,
        memoryMaxBytes: Long? = this.memoryMaxBytes,
        cpuLimit: PortalCpuLimit? = this.cpuLimit,
        maxTasks: Int? = this.maxTasks,
    ): PortalWorkerProfile = copy(maxHeapBytes, memoryMaxBytes, cpuLimit, maxTasks, resources, maxConcurrencyPerWorker)

    /** Retains the copy signature for profiles with resource limits. */
    public fun copy(
        maxHeapBytes: Long? = this.maxHeapBytes,
        memoryMaxBytes: Long? = this.memoryMaxBytes,
        cpuLimit: PortalCpuLimit? = this.cpuLimit,
        maxTasks: Int? = this.maxTasks,
        resources: PortalWorkerResourceLimits = this.resources,
    ): PortalWorkerProfile = copy(maxHeapBytes, memoryMaxBytes, cpuLimit, maxTasks, resources, maxConcurrencyPerWorker)

    internal fun resourceArguments(): List<String> =
        buildList {
            resources.maxOpenFiles?.let { limit ->
                add(PortalOpenFileLimit.ARGUMENT)
                add(limit.toString())
            }
            if (requiresCgroup) add("--require-cgroup")
        }

    public companion object {
        internal const val MINIMUM_HEAP_BYTES: Long = 2L * 1024L * 1024L
        internal const val HEAP_ALIGNMENT_BYTES: Long = 1024L
        internal const val MINIMUM_NON_HEAP_HEADROOM_BYTES: Long = 32L * 1024L * 1024L
        internal const val MAX_CONCURRENCY_PER_WORKER: Int = io.mazewall.portal.spi.PortalWorkerArgs.MAX_CONCURRENCY_PER_WORKER

        /** Returns default worker profile with no optional cgroup caps. */
        @JvmStatic
        public fun defaults(): PortalWorkerProfile = PortalWorkerProfile()

        /** Creates a fluent builder for [PortalWorkerProfile]. */
        @JvmStatic
        public fun builder(): Builder = Builder()
    }

    /** Fluent Java/Kotlin builder for [PortalWorkerProfile]. */
    public class Builder internal constructor() {
        private var maxHeapBytes: Long? = null
        private var memoryMaxBytes: Long? = null
        private var cpuLimit: PortalCpuLimit? = null
        private var maxTasks: Int? = null
        private var resources: PortalWorkerResourceLimits = PortalWorkerResourceLimits.none
        private var maxConcurrencyPerWorker: Int = 1

        public fun maxHeapBytes(maxHeapBytes: Long?): Builder = apply { this.maxHeapBytes = maxHeapBytes }

        public fun memoryMaxBytes(memoryMaxBytes: Long?): Builder = apply { this.memoryMaxBytes = memoryMaxBytes }

        public fun cpuLimit(cpuLimit: PortalCpuLimit?): Builder = apply { this.cpuLimit = cpuLimit }

        public fun maxTasks(maxTasks: Int?): Builder = apply { this.maxTasks = maxTasks }

        public fun resources(resources: PortalWorkerResourceLimits): Builder = apply { this.resources = resources }

        public fun maxConcurrencyPerWorker(maxConcurrencyPerWorker: Int): Builder = apply { this.maxConcurrencyPerWorker = maxConcurrencyPerWorker }

        public fun build(): PortalWorkerProfile =
            PortalWorkerProfile(
                maxHeapBytes = maxHeapBytes,
                memoryMaxBytes = memoryMaxBytes,
                cpuLimit = cpuLimit,
                maxTasks = maxTasks,
                resources = resources,
                maxConcurrencyPerWorker = maxConcurrencyPerWorker,
            )
    }
}

/** cgroup v2 CPU quota expressed as Linux cpu.max quota and period values. */
public data class PortalCpuLimit(
    public val quota: Duration,
    public val period: Duration,
) {
    init {
        require(!quota.isZero && !quota.isNegative) { "portal worker CPU quota must be positive" }
        require(!period.isZero && !period.isNegative) { "portal worker CPU period must be positive" }
        require(quota.toNanos() % NANOS_PER_MICROSECOND == 0L) { "portal worker CPU quota must be whole microseconds" }
        require(period.toNanos() % NANOS_PER_MICROSECOND == 0L) { "portal worker CPU period must be whole microseconds" }
    }

    internal fun cpuMaxValue(): String = "${quota.toNanos() / NANOS_PER_MICROSECOND} ${period.toNanos() / NANOS_PER_MICROSECOND}"

    private companion object {
        const val NANOS_PER_MICROSECOND = 1_000L
    }
}

public class PortalWorkerProfileUnavailableException(
    profile: String,
) : PortalIsolationException("portal worker policy profile is not configured: $profile")

public class PortalCgroupUnavailableException(
    reason: String,
) : PortalIsolationException("portal worker cgroup v2 is unavailable: $reason")
