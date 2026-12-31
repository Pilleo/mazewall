package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Runtime environment profile handling enforced at generation and runtime startup.
 */
@Serializable
public enum class ProfilePolicy {
    CONFIG_ONLY,
    STRICT,
}
