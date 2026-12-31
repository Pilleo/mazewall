package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Target execution runtime modeled by SBoB companion metadata.
 */
@Serializable
public enum class RuntimeKind {
    HOTSPOT_AOT,
    GRAALVM_NATIVE,
}
