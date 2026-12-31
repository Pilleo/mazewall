package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Isolation mechanism used when enforcing scoped entrypoint capability subgraphs.
 */
@Serializable
public enum class ExecutionModel {
    DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
    CALLER_THREAD_FLOOR_ONLY,
}
