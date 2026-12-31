package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Filesystem write strictness derived from `JVM_EFFECT_FS_WRITE_MUTATE` reachability.
 */
@Serializable
public enum class WriteProfile {
    /** Mutating writes are unreachable across the entire process lifecycle. */
    W0,

    /** Mutating writes are limited to Phase-0 startup scratch directories and dropped in Stage K1. */
    W1,

    /** Mutating writes remain reachable in steady state and rely on explicit writable path allows. */
    W2,
}
