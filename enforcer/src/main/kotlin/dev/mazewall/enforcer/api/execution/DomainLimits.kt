package dev.mazewall.enforcer.api.execution

import java.util.Objects

/** Finite platform workers and admitted invocations, including queued and still-running work. */
public class DomainLimits(
    public val workers: Int,
    public val maxAdmissions: Int,
) {
    init {
        require(workers > 0) { "Worker count must be positive" }
        require(maxAdmissions > 0) { "Admission count must be positive" }
        require(maxAdmissions >= workers) { "maxAdmissions ($maxAdmissions) must be >= workers ($workers)" }
        require(maxAdmissions <= MAX_ADMISSIONS_LIMIT) { "maxAdmissions ($maxAdmissions) must be <= $MAX_ADMISSIONS_LIMIT" }
    }

    override fun equals(other: Any?): Boolean = this === other || (other is DomainLimits && workers == other.workers && maxAdmissions == other.maxAdmissions)

    override fun hashCode(): Int = Objects.hash(workers, maxAdmissions)

    override fun toString(): String = "DomainLimits(workers=$workers, maxAdmissions=$maxAdmissions)"

    /** Fluent step builder enforcing `maxAdmissions >= workers && maxAdmissions <= 65_536`. */
    public class Builder internal constructor(
        private val workers: Int,
    ) {
        init {
            require(workers > 0) { "Worker count must be positive" }
            require(workers <= MAX_ADMISSIONS_LIMIT) { "Worker count ($workers) must be <= $MAX_ADMISSIONS_LIMIT" }
        }

        public fun maxInFlight(maxInFlight: Int): DomainLimits = DomainLimits(workers, maxInFlight)
    }

    public companion object {
        public const val MAX_ADMISSIONS_LIMIT: Int = 65_536

        @JvmStatic
        public fun workers(count: Int): Builder = Builder(count)
    }
}
