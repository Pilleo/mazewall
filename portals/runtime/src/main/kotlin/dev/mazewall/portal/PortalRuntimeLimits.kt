package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalFrame
import java.time.Duration

private val DEFAULT_IDLE_KEEP_ALIVE: Duration = Duration.ofMinutes(5)
private val DEFAULT_TIMEOUT: Duration = Duration.ofSeconds(30)

private const val DEFAULT_MAX_HANDLES_PER_WORKER: Int = 1_024
private const val MAX_HANDLES_PER_WORKER_LIMIT: Int = 65_536

private data class WorkerLifecycleLimits(
    val recyclePolicy: PortalRecyclePolicy = PortalRecyclePolicy.Reuse,
    val standbyWorkers: Int = 0,
    val minWorkers: Int = 1,
    val idleKeepAlive: Duration = DEFAULT_IDLE_KEEP_ALIVE,
    val callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults(),
    val maxHandlesPerWorker: Int = DEFAULT_MAX_HANDLES_PER_WORKER,
)

/** Immutable finite host-approved worker, admission, deadline, recycle, and protocol bounds. */
public class PortalRuntimeLimits private constructor(
    public val workers: Int,
    public val maxAdmissions: Int,
    public val callTimeout: Duration,
    public val startupTimeout: Duration,
    public val closeTimeout: Duration,
    public val maxRequestBytes: Int,
    public val maxResponseBytes: Int,
    public val maxCapabilities: Int,
    private val lifecycle: WorkerLifecycleLimits,
) {
    internal val callTimeoutMs: Long get() = callTimeout.toMillis()
    internal val startupTimeoutMs: Long get() = startupTimeout.toMillis()
    internal val closeTimeoutMs: Long get() = closeTimeout.toMillis()

    public val recyclePolicy: PortalRecyclePolicy get() = lifecycle.recyclePolicy
    public val standbyWorkers: Int get() = lifecycle.standbyWorkers
    public val minWorkers: Int get() = lifecycle.minWorkers
    public val idleKeepAlive: Duration get() = lifecycle.idleKeepAlive
    public val callbackLimits: PortalCallbackLimits get() = lifecycle.callbackLimits
    public val maxHandlesPerWorker: Int get() = lifecycle.maxHandlesPerWorker

    /** Creates default runtime limits. */
    public constructor() : this(workers = 1)

    /** Creates limits with [Duration] deadlines and default lifecycle bounds. */
    public constructor(
        workers: Int = 1,
        maxAdmissions: Int = 64,
        callTimeout: Duration = DEFAULT_TIMEOUT,
        startupTimeout: Duration = DEFAULT_TIMEOUT,
        closeTimeout: Duration = DEFAULT_TIMEOUT,
        maxRequestBytes: Int = PortalFrame.MAX_PAYLOAD,
        maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
        maxCapabilities: Int = PortalFrame.MAX_FDS,
    ) : this(
        workers = workers,
        maxAdmissions = maxAdmissions,
        callTimeout = callTimeout,
        startupTimeout = startupTimeout,
        closeTimeout = closeTimeout,
        maxRequestBytes = maxRequestBytes,
        maxResponseBytes = maxResponseBytes,
        maxCapabilities = maxCapabilities,
        lifecycle = WorkerLifecycleLimits(minWorkers = workers),
    )

    init {
        require(workers > 0 && maxAdmissions > 0) { "Portal capacity must be positive" }
        requirePositiveDuration(callTimeout, "callTimeout")
        requirePositiveDuration(startupTimeout, "startupTimeout")
        requirePositiveDuration(closeTimeout, "closeTimeout")
        require(maxRequestBytes in 1..PortalFrame.MAX_PAYLOAD && maxResponseBytes in 1..PortalFrame.MAX_PAYLOAD) { "Payload limits exceed protocol bounds" }
        require(maxCapabilities in 0..PortalFrame.MAX_FDS) { "Capability limit exceeds protocol bounds" }
        require(standbyWorkers >= 0) { "Standby worker count must be non-negative" }
        require(minWorkers in 0..workers) { "minWorkers ($minWorkers) must be in 0..$workers" }
        require(!idleKeepAlive.isZero && !idleKeepAlive.isNegative) { "idleKeepAlive must be positive: $idleKeepAlive" }
        require(maxHandlesPerWorker in 1..MAX_HANDLES_PER_WORKER_LIMIT) {
            "maxHandlesPerWorker ($maxHandlesPerWorker) must be in 1..$MAX_HANDLES_PER_WORKER_LIMIT"
        }
    }

    /** Atomically updates both [workers] and [minWorkers] so shrinking a fixed pool preserves validity. */
    internal fun withWorkerBounds(
        workers: Int,
        minWorkers: Int,
    ): PortalRuntimeLimits =
        PortalRuntimeLimits(
            workers = workers,
            maxAdmissions = maxAdmissions,
            callTimeout = callTimeout,
            startupTimeout = startupTimeout,
            closeTimeout = closeTimeout,
            maxRequestBytes = maxRequestBytes,
            maxResponseBytes = maxResponseBytes,
            maxCapabilities = maxCapabilities,
            lifecycle = lifecycle.copy(minWorkers = minWorkers),
        )

    /** Returns a mutable builder pre-populated with all fields of this instance. */
    public fun toBuilder(): Builder =
        Builder()
            .workers(workers)
            .maxAdmissions(maxAdmissions)
            .callTimeout(callTimeout)
            .startupTimeout(startupTimeout)
            .closeTimeout(closeTimeout)
            .maxRequestBytes(maxRequestBytes)
            .maxResponseBytes(maxResponseBytes)
            .maxCapabilities(maxCapabilities)
            .recyclePolicy(recyclePolicy)
            .standbyWorkers(standbyWorkers)
            .minWorkers(minWorkers)
            .idleKeepAlive(idleKeepAlive)
            .callbackLimits(callbackLimits)
            .maxHandlesPerWorker(maxHandlesPerWorker)

    /**
     * Returns a modified copy. When [workers] is shrunk below the current [minWorkers],
     * [minWorkers] clamps to `minOf(this.minWorkers, workers)` so shrinking a pool preserves
     * the `0..workers` invariant cleanly.
     */
    public fun copy(
        workers: Int = this.workers,
        maxAdmissions: Int = this.maxAdmissions,
        callTimeout: Duration = this.callTimeout,
        startupTimeout: Duration = this.startupTimeout,
        closeTimeout: Duration = this.closeTimeout,
        maxRequestBytes: Int = this.maxRequestBytes,
        maxResponseBytes: Int = this.maxResponseBytes,
        maxCapabilities: Int = this.maxCapabilities,
    ): PortalRuntimeLimits =
        PortalRuntimeLimits(
            workers = workers,
            maxAdmissions = maxAdmissions,
            callTimeout = callTimeout,
            startupTimeout = startupTimeout,
            closeTimeout = closeTimeout,
            maxRequestBytes = maxRequestBytes,
            maxResponseBytes = maxResponseBytes,
            maxCapabilities = maxCapabilities,
            lifecycle = this.lifecycle.copy(minWorkers = minOf(this.lifecycle.minWorkers, workers)),
        )

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is PortalRuntimeLimits &&
                    workers == other.workers &&
                    maxAdmissions == other.maxAdmissions &&
                    callTimeout == other.callTimeout &&
                    startupTimeout == other.startupTimeout &&
                    closeTimeout == other.closeTimeout &&
                    maxRequestBytes == other.maxRequestBytes &&
                    maxResponseBytes == other.maxResponseBytes &&
                    maxCapabilities == other.maxCapabilities &&
                    lifecycle == other.lifecycle
            )

    override fun hashCode(): Int {
        var result = workers
        result = 31 * result + maxAdmissions
        result = 31 * result + callTimeout.hashCode()
        result = 31 * result + startupTimeout.hashCode()
        result = 31 * result + closeTimeout.hashCode()
        result = 31 * result + maxRequestBytes
        result = 31 * result + maxResponseBytes
        result = 31 * result + maxCapabilities
        result = 31 * result + lifecycle.hashCode()
        return result
    }

    override fun toString(): String =
        "PortalRuntimeLimits(workers=$workers, maxAdmissions=$maxAdmissions, callTimeout=$callTimeout, " +
            "startupTimeout=$startupTimeout, closeTimeout=$closeTimeout, maxRequestBytes=$maxRequestBytes, " +
            "maxResponseBytes=$maxResponseBytes, maxCapabilities=$maxCapabilities, recyclePolicy=$recyclePolicy, " +
            "standbyWorkers=$standbyWorkers, minWorkers=$minWorkers, idleKeepAlive=$idleKeepAlive, " +
            "callbackLimits=$callbackLimits, maxHandlesPerWorker=$maxHandlesPerWorker)"

    public companion object {
        /** Returns default runtime limits. */
        @JvmStatic
        public fun defaults(): PortalRuntimeLimits = PortalRuntimeLimits()

        /** Creates a fluent builder for [PortalRuntimeLimits]. */
        @JvmStatic
        public fun builder(): Builder = Builder()

        private fun requirePositiveDuration(
            value: Duration,
            name: String,
        ) {
            require(!value.isZero && !value.isNegative && value.toMillis() > 0L) {
                "Portal deadline $name must be at least 1ms: $value"
            }
        }
    }

    /** Fluent Java/Kotlin builder for [PortalRuntimeLimits]. */
    public class Builder internal constructor() {
        private var workers: Int = 1
        private var maxAdmissions: Int = 64
        private var callTimeout: Duration = DEFAULT_TIMEOUT
        private var startupTimeout: Duration = DEFAULT_TIMEOUT
        private var closeTimeout: Duration = DEFAULT_TIMEOUT
        private var maxRequestBytes: Int = PortalFrame.MAX_PAYLOAD
        private var maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD
        private var maxCapabilities: Int = PortalFrame.MAX_FDS
        private var recyclePolicy: PortalRecyclePolicy = PortalRecyclePolicy.Reuse
        private var standbyWorkers: Int = 0
        private var minWorkers: Int? = null
        private var idleKeepAlive: Duration = DEFAULT_IDLE_KEEP_ALIVE
        private var callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults()
        private var maxHandlesPerWorker: Int = DEFAULT_MAX_HANDLES_PER_WORKER

        public fun workers(workers: Int): Builder = apply { this.workers = workers }

        public fun maxAdmissions(maxAdmissions: Int): Builder = apply { this.maxAdmissions = maxAdmissions }

        public fun callTimeout(callTimeout: Duration): Builder = apply { this.callTimeout = callTimeout }

        public fun startupTimeout(startupTimeout: Duration): Builder = apply { this.startupTimeout = startupTimeout }

        public fun closeTimeout(closeTimeout: Duration): Builder = apply { this.closeTimeout = closeTimeout }

        public fun maxRequestBytes(maxRequestBytes: Int): Builder = apply { this.maxRequestBytes = maxRequestBytes }

        public fun maxResponseBytes(maxResponseBytes: Int): Builder = apply { this.maxResponseBytes = maxResponseBytes }

        public fun maxCapabilities(maxCapabilities: Int): Builder = apply { this.maxCapabilities = maxCapabilities }

        public fun recyclePolicy(recyclePolicy: PortalRecyclePolicy): Builder = apply { this.recyclePolicy = recyclePolicy }

        public fun standbyWorkers(standbyWorkers: Int): Builder = apply { this.standbyWorkers = standbyWorkers }

        public fun minWorkers(minWorkers: Int): Builder = apply { this.minWorkers = minWorkers }

        public fun idleKeepAlive(idleKeepAlive: Duration): Builder = apply { this.idleKeepAlive = idleKeepAlive }

        public fun callbackLimits(callbackLimits: PortalCallbackLimits): Builder = apply { this.callbackLimits = callbackLimits }

        public fun maxHandlesPerWorker(maxHandlesPerWorker: Int): Builder = apply { this.maxHandlesPerWorker = maxHandlesPerWorker }

        public fun build(): PortalRuntimeLimits =
            PortalRuntimeLimits(
                workers = workers,
                maxAdmissions = maxAdmissions,
                callTimeout = callTimeout,
                startupTimeout = startupTimeout,
                closeTimeout = closeTimeout,
                maxRequestBytes = maxRequestBytes,
                maxResponseBytes = maxResponseBytes,
                maxCapabilities = maxCapabilities,
                lifecycle =
                    WorkerLifecycleLimits(
                        recyclePolicy = recyclePolicy,
                        standbyWorkers = standbyWorkers,
                        minWorkers = minWorkers ?: workers,
                        idleKeepAlive = idleKeepAlive,
                        callbackLimits = callbackLimits,
                        maxHandlesPerWorker = maxHandlesPerWorker,
                    ),
            )
    }
}
