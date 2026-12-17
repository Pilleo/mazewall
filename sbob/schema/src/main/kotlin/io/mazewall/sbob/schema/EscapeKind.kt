package io.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Waived dynamic escape hatch category in `sbob-waivers.yaml`.
 */
@Serializable
public enum class EscapeKind {
    DYNAMIC_CLASS_FOR_NAME,
    JNI_NATIVE_SUMMARY,
    FFI_DOWNCALL,
}
