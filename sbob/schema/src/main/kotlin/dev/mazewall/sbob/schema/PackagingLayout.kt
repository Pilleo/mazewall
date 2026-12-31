package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Deployment packaging layout enforced at build and startup verification time.
 */
@Serializable
public enum class PackagingLayout {
    FAT_JAR,
    EXTRACTED_LAUNCHER,
    CLASSPATH_DIR,
    NATIVE_BINARY,
}
