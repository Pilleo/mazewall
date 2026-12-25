package io.mazewall.profiler.jvmtiebpf.stress

import kotlin.random.Random

/** Timing and paired comparisons over completed benchmark samples. */
internal object TierEMatchedMeasurements {
    internal fun timingAccounting(
        elapsedNanos: Long,
        workloadDurationsNanos: List<Long>,
    ): TimingAccounting {
        val workloadNanos = workloadDurationsNanos.sum()
        require(elapsedNanos >= workloadNanos) { "fork elapsed time cannot be shorter than measured workload" }
        return TimingAccounting(workloadNanos, elapsedNanos - workloadNanos)
    }

    internal data class TimingAccounting(
        val workloadNanos: Long,
        val lifecycleOverheadNanos: Long,
    )

    internal fun operationsPerSecond(
        operations: Long,
        workloadNanos: Long,
    ): Double {
        require(operations >= 0) { "operations must not be negative" }
        if (operations == 0L && workloadNanos == 0L) return 0.0
        require(workloadNanos > 0) { "workload duration must be positive" }
        return operations.toDouble() * 1_000_000_000.0 / workloadNanos
    }

    internal fun addedNanosPerProfiledOperation(
        candidateWorkloadNanos: Long,
        baselineWorkloadNanos: Long,
        operations: Long,
    ): Double? = if (operations == 0L) null else (candidateWorkloadNanos - baselineWorkloadNanos).toDouble() / operations

    internal fun estimatedSingleCoreFraction(
        profiledOperationsPerSecond: Double,
        addedNanosPerProfiledOperation: Double,
    ): Double = profiledOperationsPerSecond * addedNanosPerProfiledOperation / 1_000_000_000.0

    internal fun medianDouble(values: List<Double>): Double =
        values.sorted().let { sorted ->
        if (sorted.size % 2 ==
        0
        ) {
            (sorted[sorted.size / 2 - 1] + sorted[sorted.size / 2]) / 2.0
        } else {
            sorted[sorted.size / 2]
        }
    }

    internal fun pairedMedianInterval(values: List<Pair<Long, Long>>): PairedInterval {
        require(values.isNotEmpty()) { "paired benchmark has no samples" }
        val deltas = values.map { (baseline, candidate) -> candidate - baseline }
        val interval = bootstrapMedianInterval(deltas)
        return PairedInterval(median(deltas), interval.first, interval.second)
    }

    internal fun directPairedEffect(
        leftByFork: Map<Int, Long>,
        rightByFork: Map<Int, Long>,
    ): PairedInterval {
        val values = leftByFork.keys.intersect(rightByFork.keys).sorted().map { fork ->
            leftByFork.getValue(fork) to rightByFork.getValue(fork)
        }
        return pairedMedianInterval(values)
    }

    internal data class PairedInterval(
        val medianDeltaNanos: Long,
        val lowNanos: Long,
        val highNanos: Long,
    )

    internal fun bootstrapMedianInterval(values: List<Long>): Pair<Long, Long> {
        require(values.isNotEmpty()) { "paired benchmark has no samples" }
        val random = Random(0)
        val medians = List(1_000) {
            median(List(values.size) { values[random.nextInt(values.size)] })
        }
        return percentile(medians, 2.5) to percentile(medians, 97.5)
    }

    internal fun median(values: List<Long>): Long = values.sorted().let { sorted -> if (sorted.size % 2 == 0) (sorted[sorted.size / 2 - 1] + sorted[sorted.size / 2]) / 2 else sorted[sorted.size / 2] }

    internal fun percentile(
        values: List<Long>,
        percentile: Double,
    ): Long = values.sorted().let { it[(kotlin.math.ceil(it.size * percentile / 100.0).toInt() - 1).coerceIn(0, it.lastIndex)] }
}
