package dev.mazewall.sim

import java.util.SplittableRandom
import java.util.concurrent.atomic.AtomicLong

/**
 * Deterministic thread-safe monotonic nanosecond clock for simulation tests.
 */
public class SimulatedMonotonicClock(
    initialNanos: Long = DEFAULT_START_NANOS,
) {
    private val current = AtomicLong(initialNanos)

    public fun nowNanos(): Long = current.get()

    public fun advanceNanos(deltaNanos: Long): Long {
        require(deltaNanos >= 0L) { "Monotonic clock cannot move backwards: $deltaNanos" }
        return current.addAndGet(deltaNanos)
    }

    public fun advanceMillis(deltaMillis: Long): Long = advanceNanos(deltaMillis * NANOS_PER_MILLI)

    public companion object {
        public const val DEFAULT_START_NANOS: Long = 1_000_000_000_000L
        private const val NANOS_PER_MILLI: Long = 1_000_000L
    }
}

/**
 * Seeded deterministic PRNG wrapper for reproducible kernel simulation schedules.
 */
public class SimulatedRng(
    public val seed: Long,
) {
    private val random = SplittableRandom(seed)

    public fun nextBoolean(): Boolean = random.nextBoolean()

    public fun nextInt(bound: Int): Int = random.nextInt(bound)

    public fun nextInt(
        origin: Int,
        bound: Int,
    ): Int = random.nextInt(origin, bound)

    public fun nextLong(
        origin: Long,
        bound: Long,
    ): Long = random.nextLong(origin, bound)

    public fun nextDouble(): Double = random.nextDouble()

    public fun chance(probability: Double): Boolean = probability > 0.0 && random.nextDouble() < probability
}
