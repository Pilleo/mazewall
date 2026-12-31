package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/** Immutable specification for a BPF-filtered `futex` contention budget check (Feature 5). */
@MazewallExperimental
@ApiStatus.Experimental
public class ContentionBudgetSpec private constructor(
    public val scopeName: String,
    public val workers: Int,
    public val warmupIterations: Int,
    public val measuredIterations: Int,
    public val maxFutexWaits: Long,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
) {
    @MazewallExperimental
    @ApiStatus.Experimental
    public class Builder internal constructor() {
        private var scopeName: String = DEFAULT_SCOPE_NAME
        private var workers: Int = DEFAULT_WORKERS
        private var warmupIterations: Int = DEFAULT_WARMUP_ITERATIONS
        private var measuredIterations: Int = DEFAULT_MEASURED_ITERATIONS
        private var maxFutexWaits: Long = DEFAULT_MAX_FUTEX_WAITS
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX

        public fun scopeName(name: String): Builder =
            apply {
                require(name.isNotBlank()) { "scopeName must not be blank" }
                this.scopeName = name
            }

        public fun workers(count: Int): Builder =
            apply {
                require(count >= 1) { "workers must be >= 1" }
                this.workers = count
            }

        public fun warmupIterations(count: Int): Builder =
            apply {
                require(count >= 0) { "warmupIterations must be >= 0" }
                this.warmupIterations = count
            }

        public fun measuredIterations(count: Int): Builder =
            apply {
                require(count >= 1) { "measuredIterations must be >= 1" }
                this.measuredIterations = count
            }

        public fun maxFutexWaits(limit: Long): Builder =
            apply {
                require(limit >= 0L) { "maxFutexWaits must be >= 0" }
                this.maxFutexWaits = limit
            }

        public fun onUnsupportedPlatform(policy: OnUnsupportedPlatform): Builder = apply { this.onUnsupportedPlatform = policy }

        public fun build(): ContentionBudgetSpec =
            ContentionBudgetSpec(
                scopeName = scopeName,
                workers = workers,
                warmupIterations = warmupIterations,
                measuredIterations = measuredIterations,
                maxFutexWaits = maxFutexWaits,
                onUnsupportedPlatform = onUnsupportedPlatform,
            )
    }

    public companion object {
        private const val DEFAULT_SCOPE_NAME = "contention-budget"
        private const val DEFAULT_WORKERS = 4
        private const val DEFAULT_WARMUP_ITERATIONS = 2
        private const val DEFAULT_MEASURED_ITERATIONS = 1
        private const val DEFAULT_MAX_FUTEX_WAITS = 0L

        @JvmStatic
        public fun builder(): Builder = Builder()

        @JvmStatic
        @JvmOverloads
        public fun create(
            workers: Int = DEFAULT_WORKERS,
            warmupIterations: Int = DEFAULT_WARMUP_ITERATIONS,
            measuredIterations: Int = DEFAULT_MEASURED_ITERATIONS,
            maxFutexWaits: Long,
            scopeName: String = DEFAULT_SCOPE_NAME,
            onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
        ): ContentionBudgetSpec =
            Builder()
                .scopeName(scopeName)
                .workers(workers)
                .warmupIterations(warmupIterations)
                .measuredIterations(measuredIterations)
                .maxFutexWaits(maxFutexWaits)
                .onUnsupportedPlatform(onUnsupportedPlatform)
                .build()
    }
}

/** Snapshot of contended `futex` wait counts and wall/CPU timings from a measured worker burst. */
@MazewallExperimental
@ApiStatus.Experimental
public class ContentionBudgetResult internal constructor(
    public val futexWaitCount: Long,
    perWorkerFutexWaits: Map<Int, Long>,
    public val totalWallTimeNanos: Long,
    public val totalCpuTimeNanos: Long,
) {
    /** Immutable map from worker OS `tid` to counted `FUTEX_WAIT`/`FUTEX_WAIT_BITSET`/`futex_waitv` entries. */
    public val perWorkerFutexWaits: Map<Int, Long> = java.util.Map.copyOf(perWorkerFutexWaits)

    /** Best-effort off-CPU estimate (`max(0, totalWallTimeNanos - totalCpuTimeNanos)`). */
    public val estimatedOffCpuNanos: Long = (totalWallTimeNanos - totalCpuTimeNanos).coerceAtLeast(0L)
}
