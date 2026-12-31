package dev.mazewall.landlock

/**
 * Narrow internal witness proving Landlock evaluation preceded Seccomp installation (ADR-001).
 *
 * Constructed only inside [Landlock] / `ContainedExecutors` after ruleset enforcement completes
 * or when Landlock is not applicable to the installation scope.
 */
internal class LandlockOrderProof private constructor() {
    internal companion object {
        private val WITNESS: LandlockOrderProof = LandlockOrderProof()

        internal fun applied(): LandlockOrderProof = WITNESS

        internal fun notApplicable(): LandlockOrderProof = WITNESS
    }
}
