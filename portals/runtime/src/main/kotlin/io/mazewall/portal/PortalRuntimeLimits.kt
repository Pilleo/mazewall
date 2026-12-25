package io.mazewall.portal

import io.mazewall.portal.spi.PortalFrame

/** Immutable finite host-approved worker, admission, deadline and protocol bounds. */
public class PortalRuntimeLimits private constructor(
    public val workers: Int,
    public val maxAdmissions: Int,
    public val callTimeoutMs: Long,
    public val startupTimeoutMs: Long,
    public val closeTimeoutMs: Long,
    public val maxRequestBytes: Int,
    public val maxResponseBytes: Int,
    public val maxCapabilities: Int,
    public val recyclePolicy: PortalRecyclePolicy,
    public val standbyWorkers: Int,
) {
    /** Creates default runtime limits. */
    public constructor() : this(workers = 1)

    /** Creates limits with default [PortalRecyclePolicy.Reuse] and zero standby workers. */
    public constructor(
        workers: Int = 1,
        maxAdmissions: Int = 64,
        callTimeoutMs: Long = 30_000L,
        startupTimeoutMs: Long = 30_000L,
        closeTimeoutMs: Long = 30_000L,
        maxRequestBytes: Int = PortalFrame.MAX_PAYLOAD,
        maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
        maxCapabilities: Int = PortalFrame.MAX_FDS,
    ) : this(
        workers = workers,
        maxAdmissions = maxAdmissions,
        callTimeoutMs = callTimeoutMs,
        startupTimeoutMs = startupTimeoutMs,
        closeTimeoutMs = closeTimeoutMs,
        maxRequestBytes = maxRequestBytes,
        maxResponseBytes = maxResponseBytes,
        maxCapabilities = maxCapabilities,
        recyclePolicy = PortalRecyclePolicy.Reuse,
        standbyWorkers = 0,
    )

    init {
        require(workers > 0 && maxAdmissions > 0) { "Portal capacity must be positive" }
        require(callTimeoutMs > 0L && startupTimeoutMs > 0L && closeTimeoutMs > 0L) { "Portal deadlines must be positive" }
        require(maxRequestBytes in 1..PortalFrame.MAX_PAYLOAD && maxResponseBytes in 1..PortalFrame.MAX_PAYLOAD) { "Payload limits exceed protocol bounds" }
        require(maxCapabilities in 0..PortalFrame.MAX_FDS) { "Capability limit exceeds protocol bounds" }
        require(standbyWorkers >= 0) { "Standby worker count must be non-negative" }
    }

    /** Returns a copy using the supplied deterministic worker [policy]. */
    public fun withRecyclePolicy(policy: PortalRecyclePolicy): PortalRuntimeLimits =
        PortalRuntimeLimits(
            workers,
            maxAdmissions,
            callTimeoutMs,
            startupTimeoutMs,
            closeTimeoutMs,
            maxRequestBytes,
            maxResponseBytes,
            maxCapabilities,
            policy,
            standbyWorkers,
        )

    /** Returns a copy keeping [count] pre-warmed standby workers ready for replacement. */
    public fun withStandbyWorkers(count: Int): PortalRuntimeLimits =
        PortalRuntimeLimits(
            workers,
            maxAdmissions,
            callTimeoutMs,
            startupTimeoutMs,
            closeTimeoutMs,
            maxRequestBytes,
            maxResponseBytes,
            maxCapabilities,
            recyclePolicy,
            count,
        )

    public operator fun component1(): Int = workers

    public operator fun component2(): Int = maxAdmissions

    public operator fun component3(): Long = callTimeoutMs

    public operator fun component4(): Long = startupTimeoutMs

    public operator fun component5(): Long = closeTimeoutMs

    public operator fun component6(): Int = maxRequestBytes

    public operator fun component7(): Int = maxResponseBytes

    public operator fun component8(): Int = maxCapabilities

    public fun copy(
        workers: Int = this.workers,
        maxAdmissions: Int = this.maxAdmissions,
        callTimeoutMs: Long = this.callTimeoutMs,
        startupTimeoutMs: Long = this.startupTimeoutMs,
        closeTimeoutMs: Long = this.closeTimeoutMs,
        maxRequestBytes: Int = this.maxRequestBytes,
        maxResponseBytes: Int = this.maxResponseBytes,
        maxCapabilities: Int = this.maxCapabilities,
    ): PortalRuntimeLimits =
        PortalRuntimeLimits(
            workers = workers,
            maxAdmissions = maxAdmissions,
            callTimeoutMs = callTimeoutMs,
            startupTimeoutMs = startupTimeoutMs,
            closeTimeoutMs = closeTimeoutMs,
            maxRequestBytes = maxRequestBytes,
            maxResponseBytes = maxResponseBytes,
            maxCapabilities = maxCapabilities,
            recyclePolicy = this.recyclePolicy,
            standbyWorkers = this.standbyWorkers,
        )

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is PortalRuntimeLimits &&
                    workers == other.workers &&
                    maxAdmissions == other.maxAdmissions &&
                    callTimeoutMs == other.callTimeoutMs &&
                    startupTimeoutMs == other.startupTimeoutMs &&
                    closeTimeoutMs == other.closeTimeoutMs &&
                    maxRequestBytes == other.maxRequestBytes &&
                    maxResponseBytes == other.maxResponseBytes &&
                    maxCapabilities == other.maxCapabilities &&
                    recyclePolicy == other.recyclePolicy &&
                    standbyWorkers == other.standbyWorkers
            )

    override fun hashCode(): Int {
        var result = workers
        result = 31 * result + maxAdmissions
        result = 31 * result + callTimeoutMs.hashCode()
        result = 31 * result + startupTimeoutMs.hashCode()
        result = 31 * result + closeTimeoutMs.hashCode()
        result = 31 * result + maxRequestBytes
        result = 31 * result + maxResponseBytes
        result = 31 * result + maxCapabilities
        result = 31 * result + recyclePolicy.hashCode()
        result = 31 * result + standbyWorkers
        return result
    }

    override fun toString(): String =
        "PortalRuntimeLimits(workers=$workers, maxAdmissions=$maxAdmissions, callTimeoutMs=$callTimeoutMs, " +
            "startupTimeoutMs=$startupTimeoutMs, closeTimeoutMs=$closeTimeoutMs, maxRequestBytes=$maxRequestBytes, " +
            "maxResponseBytes=$maxResponseBytes, maxCapabilities=$maxCapabilities, recyclePolicy=$recyclePolicy, " +
            "standbyWorkers=$standbyWorkers)"
}
