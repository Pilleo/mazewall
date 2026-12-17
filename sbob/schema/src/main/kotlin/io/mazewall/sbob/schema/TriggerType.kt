package io.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Entrypoint trigger category recorded under `scopedEntrypoints` in `sbob-jvm.yaml`.
 */
@Serializable
public enum class TriggerType {
    WEB_ENDPOINT,
    MESSAGE_LISTENER,
    SPRING_AI_TOOL,
    SBOB_SCOPE,
}
