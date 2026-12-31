package dev.mazewall.sim

/**
 * Immutable fault-injection profile sampled from a deterministic simulation seed.
 */
public data class SimulatedFaultProfile(
    val eintrRate: Double = 0.0,
    val eagainRate: Double = 0.0,
    val traceeDeathRate: Double = 0.0,
    val spuriousPollWakeRate: Double = 0.0,
    val clockStepMillis: Long = 1L,
    val recycleFdsAggressively: Boolean = false,
    val maxPollSteps: Int = 200,
) {
    public companion object {
        public val CLEAN: SimulatedFaultProfile = SimulatedFaultProfile()

        public fun fromSeed(rng: SimulatedRng): SimulatedFaultProfile =
            SimulatedFaultProfile(
                eintrRate = rng.nextDouble() * 0.25,
                eagainRate = rng.nextDouble() * 0.20,
                traceeDeathRate = rng.nextDouble() * 0.15,
                spuriousPollWakeRate = rng.nextDouble() * 0.20,
                clockStepMillis = rng.nextLong(0L, 15L),
                recycleFdsAggressively = rng.nextBoolean(),
                maxPollSteps = 128,
            )
    }
}
